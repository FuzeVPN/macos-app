// SPDX-License-Identifier: MPL-2.0
//
// Objective-C++ bridge between the packet tunnel provider and the OpenVPN 3
// Core engine (FZOpenVPNCore.cpp, reached only through FZOpenVPNEngine.hpp so
// that the Core, Asio and OpenSSL headers never meet the Objective-C ones).
//
// It provides the engine's Platform services:
//  * tunnel settings: every tun_builder_establish hands a plan, already
//    checked against the activation contract, to the Swift settings handler
//    and waits for its answer, until the session is stopped;
//  * packet path: the provider's packet flow on one side, Core's end of an
//    AF_UNIX SOCK_DGRAM socketpair on the other. Core frames packets with the
//    4-byte address family prefix of OPENVPN_PLATFORM_MAC (tun_prefix), in
//    network byte order. IPv6 is dropped in both directions when the tunnel
//    does not carry it (block-ipv6, IPv4 only);
//  * transport sockets bound to the physical interface (IP_BOUND_IF);
//  * DNS questions of the provider itself (split-tunnel domains): the
//    provider's sockets cannot enter its own tunnel, so a question built by
//    the engine (fuzeengine.h) is handed to Core as if the system had sent
//    it, and its reply is taken out of the packet path before the packet
//    flow;
//  * the gate of the split-tunnel domains (fuzeengine.h): with one, every
//    packet passes through it in both directions, except those exchanges;
//  * peer health and unexpected-end notifications.
//
// Every C++ exception is caught here: none crosses into Swift. Secrets (the
// private key, the profile) are zeroed in place; nothing is logged.

#import "FZOpenVPNClient.h"

#if FUZE_WITH_OPENVPN

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "FZOpenVPNEngine.hpp"
#include "FZSplitTunnelPolicy.hpp"
#include "fuzeengine.h"

namespace {

using fuzevpn::ovpn::ActivationInput;
using fuzevpn::ovpn::OpenVpnBridgeSession;
using fuzevpn::ovpn::SecureErase;
using fuzevpn::ovpn::SecureZero;
using fuzevpn::ovpn::SettingsContext;
using fuzevpn::ovpn::TunPlan;

// The settings handler has its own bound, counted from the turn of the
// settings among those asked before them. This one only covers an answer that
// never comes.
constexpr auto kSettingsAnswerBound = std::chrono::seconds(60);
constexpr int64_t kSettingsWaitSliceMs = 100;
constexpr size_t kPrefixBytes = 4;
// Largest datagram Core may write: 64 KiB packet plus the prefix.
constexpr size_t kBridgeBufferBytes = 65536 + kPrefixBytes;
// Packets handed to the packet flow in one writePackets call.
constexpr NSUInteger kWriteBatch = 64;
// Datagrams read per readiness event before yielding the queue.
constexpr int kReadsPerEvent = 256;
constexpr size_t kMaximumKeyBytes = 64 * 1024;
// A DNS question of the provider: 512-byte message, IPv6 and UDP headers.
constexpr size_t kDnsQuestionBytes = 512 + 40 + 8;
constexpr uint32_t kDnsExchangeMaximumMs = 5000;
constexpr size_t kMaximumDnsExchanges = 16;

// NSString of a C string from the engine; `fallback` for NULL or invalid
// UTF-8 (never nil, which a dictionary literal would refuse).
NSString *Name(const char *text, NSString *fallback) {
    if (text == nullptr) return fallback;
    NSString *result = [NSString stringWithUTF8String:text];
    return result != nil ? result : fallback;
}

NSDictionary<NSString *, NSString *> *AttemptFields(
    const std::optional<fuzevpn::ovpn::AttemptRecord> &attempt) {
    if (!attempt) return nil;
    return @{
        @"stage" : Name(fuzevpn::ovpn::OpenVpnDiagnosticStageName(attempt->state.stage), @"starting"),
        @"last_event" : Name(attempt->state.last_event, @"none"),
        @"first_error" : Name(attempt->state.first_error, @"none"),
        @"last_error" : Name(attempt->state.last_error, @"none"),
        @"failure_before_stop" : Name(attempt->failure, @"none"),
        @"reconnects" : [NSString stringWithFormat:@"%u", attempt->state.reconnects],
        @"engine_connect_ms" : [NSString stringWithFormat:@"%llu",
                                static_cast<unsigned long long>(attempt->connect_ms)],
    };
}

// UTF-8 bytes of `value`, embedded NUL characters included, so that the
// validators reject them exactly as on Windows. Empty for nil or for a
// string that does not convert completely.
std::string Text(NSString *value) {
    std::string result;
    if (value == nil || value.length == 0) return result;
    const NSUInteger maximum = [value maximumLengthOfBytesUsingEncoding:NSUTF8StringEncoding];
    if (maximum == 0) return result;
    result.resize(maximum);
    NSUInteger used = 0;
    NSRange remaining = NSMakeRange(0, 0);
    const BOOL converted = [value getBytes:result.data()
                                 maxLength:maximum
                                usedLength:&used
                                  encoding:NSUTF8StringEncoding
                                   options:0
                                     range:NSMakeRange(0, value.length)
                            remainingRange:&remaining];
    if (!converted || remaining.length != 0 || used > maximum) {
        SecureErase(&result);
        return result;
    }
    result.resize(used);
    return result;
}

// Strings of an array; false when an item is not a string.
bool TextList(NSArray *values, std::vector<std::string> *result) {
    result->clear();
    if (values == nil) return true;
    result->reserve(values.count);
    for (id item in values) {
        if (![item isKindOfClass:[NSString class]]) return false;
        result->push_back(Text((NSString *)item));
    }
    return true;
}

// Windows Activation(): the fields the Swift decoder accepted, re-checked
// where the C++ side owns the rule (split-tunnel policy).
bool ConvertActivation(FZOpenVPNActivation *source, ActivationInput *target) {
    if (source == nil || target == nullptr) return false;
    target->certificate_pem = Text(source.certificatePem);
    target->ca_certificate_pem = Text(source.caCertificatePem);
    target->tls_crypt_v2_client_key = Text(source.tlsCryptV2ClientKey);
    target->endpoint = Text(source.endpoint);
    target->address = Text(source.address);
    target->server_name = Text(source.serverName);
    if (!TextList(source.addresses, &target->addresses) || !TextList(source.allowedIps, &target->allowed_ips) ||
        !TextList(source.ciphers, &target->ciphers) || !TextList(source.dns, &target->dns))
        return false;
    if (target->addresses.empty()) target->addresses.push_back(target->address);
    target->ipv6_enabled = source.ipv6Enabled == YES;
    target->remote_cert_tls_server = source.remoteCertTlsServer == YES;
    target->protection.kill_switch = source.killSwitch == YES;
    target->protection.dns_protection = source.dnsProtection == YES;
    target->protection.web_rtc_protection = source.webRtcProtection == YES;
    target->protection.ipv4_only = source.ipv4Only == YES;
    std::vector<std::string> ranges;
    std::vector<std::string> domains;
    if (!TextList(source.splitTunnelRoutes, &ranges) || !TextList(source.splitTunnelDomains, &domains)) return false;
    return fuzevpn::DecodeSplitTunnelPolicy(Text(source.splitTunnelMode), ranges, domains,
                                            source.splitTunnelLan == YES, &target->protection.split);
}

// Socket options of both ends of the bridge. The buffers bound the size of
// one AF_UNIX datagram on macOS (net.local.dgram.maxdgram is 2 KiB), so they
// are raised well above the largest tunnel MTU.
void ConfigureBridgeSocket(int descriptor) {
    (void)fcntl(descriptor, F_SETFD, FD_CLOEXEC);
    for (int size : {1 << 20, 1 << 18, 1 << 16}) {
        if (setsockopt(descriptor, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)) == 0) break;
    }
    for (int size : {1 << 20, 1 << 18, 1 << 16}) {
        if (setsockopt(descriptor, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size)) == 0) break;
    }
    int one = 1;
    (void)setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
}

bool SetNonBlocking(int descriptor) {
    const int flags = fcntl(descriptor, F_GETFL);
    return flags >= 0 && fcntl(descriptor, F_SETFL, flags | O_NONBLOCK) == 0;
}

// Offset of the UDP header of an unfragmented IPv4 or IPv6 UDP packet
// (no IPv6 extension header), or 0. A cheap filter only: the engine checks
// the whole packet.
size_t UdpOffset(const uint8_t *packet, size_t length) {
    if (packet == nullptr || length == 0) return 0;
    size_t offset = 0;
    switch (packet[0] >> 4) {
        case 4:
            if (length < 20 || packet[9] != IPPROTO_UDP || (packet[6] & 0x3f) != 0 || packet[7] != 0) return 0;
            offset = static_cast<size_t>(packet[0] & 0x0f) * 4;
            if (offset < 20) return 0;
            break;
        case 6:
            if (length < 40 || packet[6] != IPPROTO_UDP) return 0;
            offset = 40;
            break;
        default:
            return 0;
    }
    return length >= offset + 8 ? offset : 0;
}

// Packet path between the packet flow and Core. Owned through a shared
// pointer: pending packet-flow reads and dispatch handlers hold weak
// references only.
class PacketBridge final : public std::enable_shared_from_this<PacketBridge> {
  public:
    explicit PacketBridge(NEPacketTunnelFlow *flow)
        : flow_(flow),
          queue_(dispatch_queue_create("com.fuzevpn.mac.tunnel.openvpn.bridge", DISPATCH_QUEUE_SERIAL)),
          buffer_(kBridgeBufferBytes),
          outbound_(kBridgeBufferBytes) {}

    ~PacketBridge() { Detach(true); }

    PacketBridge(const PacketBridge &) = delete;
    PacketBridge &operator=(const PacketBridge &) = delete;

    void SetDropIpv6(bool drop) { drop_ipv6_.store(drop); }

    // Gate of the split-tunnel domains, negative for none.
    void SetSplitGate(int32_t gate) { split_gate_.store(gate); }

    // New socketpair for Core; Core owns (and closes) the returned end.
    int Attach(uint64_t generation) {
        Detach(false);
        int pair[2] = {-1, -1};
        if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) != 0) return -1;
        const int local = pair[0];
        const int core = pair[1];
        ConfigureBridgeSocket(local);
        ConfigureBridgeSocket(core);
        if (!SetNonBlocking(local)) {
            close(local);
            close(core);
            return -1;
        }
        dispatch_source_t source =
            dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, static_cast<uintptr_t>(local), 0, queue_);
        if (source == nil) {
            close(local);
            close(core);
            return -1;
        }
        std::weak_ptr<PacketBridge> weak = weak_from_this();
        dispatch_source_set_cancel_handler(source, ^{
            close(local);
        });
        {
            std::lock_guard<std::mutex> lock(mutex_);
            fd_ = local;
            source_ = source;
            const uint64_t socket = session_.Attach(generation);
            dispatch_source_set_event_handler(source, ^{
                if (auto bridge = weak.lock()) bridge->DrainCore(local, socket);
            });
            dispatch_resume(source);
            NSArray<NSData *> *packets = held_packets_;
            NSArray<NSNumber *> *protocols = held_protocols_;
            held_packets_ = nil;
            held_protocols_ = nil;
            if (packets != nil) ForwardLocked(packets, protocols);
        }
        ReadFromSystem();
        return core;
    }

    // Idempotent. A pending packet-flow read cannot be cancelled and takes one
    // more batch: kept for the next attach while Core reconnects, lost when
    // the session is over.
    void Detach(bool session_over, std::optional<uint64_t> expected_socket = std::nullopt) {
        dispatch_source_t source = nil;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (expected_socket && !session_.CurrentSocket(*expected_socket)) return;
            session_.Detach(session_over);
            if (session_over) {
                held_packets_ = nil;
                held_protocols_ = nil;
            }
            for (DnsExchange *exchange : exchanges_) exchange->cancelled = true;
            exchange_cv_.notify_all();
            if (fd_ < 0) return;
            fd_ = -1;
            source = source_;
            source_ = nil;
        }
        if (source != nil) dispatch_source_cancel(source);
    }

    // One outstanding packet-flow read at a time; the loop stops when the
    // bridge is detached and restarts with the next attach. Register under
    // the detach lock; always process the completion asynchronously.
    void ReadFromSystem() {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto session = session_.BeginRead();
        if (!session) return;
        std::weak_ptr<PacketBridge> weak = weak_from_this();
        dispatch_queue_t queue = queue_;
        [flow_ readPacketsWithCompletionHandler:^(NSArray<NSData *> *packets, NSArray<NSNumber *> *protocols) {
            dispatch_async(queue, ^{
                auto bridge = weak.lock();
                if (bridge && bridge->DeliverToCore(*session, packets, protocols)) bridge->ReadFromSystem();
            });
        }];
    }

    // False when the bridge is detached: the packets that follow wait in the
    // system.
    bool DeliverToCore(uint64_t session, NSArray<NSData *> *packets, NSArray<NSNumber *> *protocols) {
        std::lock_guard<std::mutex> lock(mutex_);
        switch (session_.CompleteRead(session)) {
            case OpenVpnBridgeSession::Batch::discard:
                // A successor attached while this old read was in flight.
                // Start its first read, never forward this batch to it.
                return fd_ >= 0;
            case OpenVpnBridgeSession::Batch::hold:
                held_packets_ = packets;
                held_protocols_ = protocols;
                return false;
            case OpenVpnBridgeSession::Batch::forward:
                ForwardLocked(packets, protocols);
                return true;
        }
    }

    // One question of the provider to Core, then its reply (`reply`), or
    // false without one by `timeout_ms`. Never on the bridge queue, which
    // delivers the reply.
    bool ExchangeDns(const uint8_t *question, size_t length, int protocol, uint64_t generation, uint32_t timeout_ms,
                     std::vector<uint8_t> *reply) {
        if (question == nullptr || length == 0 || reply == nullptr) return false;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        DnsExchange exchange{question, length, {}, false};
        std::unique_lock<std::mutex> lock(mutex_);
        if (!session_.CurrentEngine(generation) || (protocol == AF_INET6 && drop_ipv6_.load()) ||
            exchanges_.size() >= kMaximumDnsExchanges) return false;
        exchanges_.push_back(&exchange);
        if (SendLocked(question, length, protocol)) {
            exchange_cv_.wait_until(lock, deadline, [&exchange] {
                return exchange.cancelled || !exchange.reply.empty();
            });
        }
        exchanges_.erase(std::find(exchanges_.begin(), exchanges_.end(), &exchange));
        if (exchange.cancelled) return false;
        *reply = std::move(exchange.reply);
        return !reply->empty();
    }

    // Core to system, on the bridge queue: strip the prefix, check it
    // against the IP version, batch the packets into the packet flow.
    void DrainCore(int descriptor, uint64_t socket) {
        @autoreleasepool {
            const bool drop_ipv6 = drop_ipv6_.load();
            const int32_t gate = split_gate_.load();
            NSMutableArray<NSData *> *packets = [NSMutableArray arrayWithCapacity:kWriteBatch];
            NSMutableArray<NSNumber *> *protocols = [NSMutableArray arrayWithCapacity:kWriteBatch];
            bool closed = false;
            for (int reads = 0; reads < kReadsPerEvent; ++reads) {
                const ssize_t received = recv(descriptor, buffer_.data(), buffer_.size(), 0);
                if (received < 0) {
                    if (errno == EINTR) continue;
                    if (errno != EAGAIN && errno != EWOULDBLOCK) closed = errno != ENOBUFS && errno != ENOMEM;
                    break;
                }
                if (received == 0) {
                    // Core never writes an empty datagram: its end is gone.
                    closed = true;
                    break;
                }
                if (static_cast<size_t>(received) <= kPrefixBytes) continue;
                // A cancelled dispatch source can still deliver a queued
                // event. Serialize every gate operation and write with
                // detach, including a flush after the final datagram.
                std::lock_guard<std::mutex> lock(mutex_);
                if (!session_.CurrentSocket(socket)) return;
                uint32_t prefix = 0;
                std::memcpy(&prefix, buffer_.data(), sizeof(prefix));
                const uint32_t family = ntohl(prefix);
                uint8_t *packet = buffer_.data() + kPrefixBytes;
                size_t length = static_cast<size_t>(received) - kPrefixBytes;
                const unsigned version = packet[0] >> 4;
                int protocol = 0;
                if (family == AF_INET && version == 4) {
                    protocol = AF_INET;
                } else if (family == AF_INET6 && version == 6 && !drop_ipv6) {
                    protocol = AF_INET6;
                } else {
                    continue;
                }
                // The reply to the provider's own question stays here.
                if (!exchanges_.empty() && TakeDnsReply(packet, length)) continue;
                if (gate >= 0) {
                    // Rewritten in place, stopped, or kept until its route is
                    // set (SplitDomainRoutes.follow delivers it then).
                    const int32_t passed = fuze_split_inbound(gate, packet, length);
                    if (passed <= 0) continue;
                    length = static_cast<size_t>(passed);
                }
                // In include mode an IPv4 first fragment may also release
                // earlier pieces. Copy the original before reusing its
                // buffer. An exclude gate can hand back DNS replies too.
                const bool first_fragment = gate >= 0 && protocol == AF_INET && length >= 20 &&
                                            (packet[6] & 0x3f) == 0x20 && packet[7] == 0;
                for (int piece = 0;; ++piece) {
                    [packets addObject:[NSData dataWithBytes:packet length:length]];
                    [protocols addObject:@(protocol)];
                    if (packets.count >= kWriteBatch) {
                        [flow_ writePackets:packets withProtocols:protocols];
                        packets = [NSMutableArray arrayWithCapacity:kWriteBatch];
                        protocols = [NSMutableArray arrayWithCapacity:kWriteBatch];
                    }
                    if (!first_fragment || piece >= kReadsPerEvent) break;
                    const int32_t taken = fuze_split_take(gate, packet, buffer_.size() - kPrefixBytes);
                    if (taken <= 0) break;
                    const unsigned released = packet[0] >> 4;
                    if (released != 4 && (released != 6 || drop_ipv6)) break;
                    protocol = released == 4 ? AF_INET : AF_INET6;
                    length = static_cast<size_t>(taken);
                }
            }
            if (packets.count > 0) {
                std::lock_guard<std::mutex> lock(mutex_);
                if (!session_.CurrentSocket(socket)) return;
                [flow_ writePackets:packets withProtocols:protocols];
            }
            if (closed) Detach(false, socket);
        }
    }

  private:
    // System to Core, with `mutex_` held and the bridge attached: prefix, then
    // one datagram per packet. A full or congested bridge drops the packet, as
    // a congested link would.
    void ForwardLocked(NSArray<NSData *> *packets, NSArray<NSNumber *> *protocols) {
        const bool drop_ipv6 = drop_ipv6_.load();
        const int32_t gate = split_gate_.load();
        const NSUInteger count = MIN(packets.count, protocols.count);
        for (NSUInteger index = 0; index < count; ++index) {
            NSData *packet = packets[index];
            const int protocol = protocols[index].intValue;
            const NSUInteger length = packet.length;
            if (length == 0 || length > kBridgeBufferBytes - kPrefixBytes) continue;
            const unsigned version = static_cast<const uint8_t *>(packet.bytes)[0] >> 4;
            if (protocol == AF_INET) {
                if (version != 4) continue;
            } else if (protocol == AF_INET6) {
                if (version != 6 || drop_ipv6) continue;
            } else {
                continue;
            }
            if (gate < 0) {
                (void)SendLocked(packet.bytes, length, protocol);
                continue;
            }
            // The gate may rewrite the packet: it works on a copy.
            std::memcpy(outbound_.data(), packet.bytes, length);
            const int32_t passed = fuze_split_outbound(gate, outbound_.data(), length);
            if (passed > 0) (void)SendLocked(outbound_.data(), static_cast<size_t>(passed), protocol);
        }
    }

    // One prefixed datagram to Core, with `mutex_` held and the bridge
    // attached. False when it was not sent.
    bool SendLocked(const void *packet, size_t length, int protocol) {
        uint32_t prefix = htonl(static_cast<uint32_t>(protocol));
        struct iovec parts[2];
        parts[0].iov_base = &prefix;
        parts[0].iov_len = sizeof(prefix);
        parts[1].iov_base = const_cast<void *>(packet);
        parts[1].iov_len = length;
        struct msghdr message;
        std::memset(&message, 0, sizeof(message));
        message.msg_iov = parts;
        message.msg_iovlen = 2;
        ssize_t sent = -1;
        while ((sent = sendmsg(fd_, &message, 0)) < 0 && errno == EINTR) {
        }
        return sent >= 0;
    }

    // A question of the provider without its reply yet. The thread that asks
    // owns both.
    struct DnsExchange {
        const uint8_t *question;
        size_t length;
        std::vector<uint8_t> reply;
        bool cancelled;
    };

    // Bridge queue: true when `packet` answers an exchange in progress. UDP
    // from port 53 to the question's source port is checked here; the engine
    // checks the addresses, the ports and the DNS ID.
    bool TakeDnsReply(const uint8_t *packet, size_t length) {
        try {
            const size_t udp = UdpOffset(packet, length);
            if (udp == 0 || packet[udp] != 0 || packet[udp + 1] != 53) return false;
            for (DnsExchange *exchange : exchanges_) {
                if (exchange->cancelled) continue;
                const size_t asked = UdpOffset(exchange->question, exchange->length);
                if (!exchange->reply.empty() || asked == 0 ||
                    std::memcmp(packet + udp + 2, exchange->question + asked, 2) != 0)
                    continue;
                std::vector<uint8_t> payload(length);
                const int32_t taken = fuze_dns_packet_reply(exchange->question, exchange->length, packet, length,
                                                            payload.data(), payload.size());
                if (taken <= 0) continue;
                payload.resize(static_cast<size_t>(taken));
                exchange->reply = std::move(payload);
                exchange_cv_.notify_all();
                return true;
            }
            return false;
        } catch (...) {
            return false;
        }
    }

    NEPacketTunnelFlow *flow_;
    dispatch_queue_t queue_;
    // Bridge queue only.
    std::vector<uint8_t> buffer_;
    std::atomic<bool> drop_ipv6_{true};
    std::atomic<int32_t> split_gate_{-1};
    std::mutex mutex_;
    // Under `mutex_`: a packet on its way to Core that the gate may rewrite.
    std::vector<uint8_t> outbound_;
    int fd_ = -1;
    dispatch_source_t source_ = nil;
    OpenVpnBridgeSession session_;
    // The batch read since Core started to reconnect.
    NSArray<NSData *> *held_packets_ = nil;
    NSArray<NSNumber *> *held_protocols_ = nil;
    // Under the same mutex as the socket they use; detach wakes all waiters.
    std::condition_variable exchange_cv_;
    std::vector<DnsExchange *> exchanges_;
};

}  // namespace

// ---------------------------------------------------------------------------
// Value objects.

NS_ASSUME_NONNULL_BEGIN

@interface FZOpenVPNTunnelPlan ()
- (instancetype)initWithIPv4Address:(NSString *)ipv4Address
                   ipv4PrefixLength:(NSInteger)ipv4PrefixLength
                        ipv6Address:(nullable NSString *)ipv6Address
                   ipv6PrefixLength:(NSInteger)ipv6PrefixLength
                        carriesIPv6:(BOOL)carriesIPv6
                                mtu:(NSInteger)mtu;
@end

@implementation FZOpenVPNTunnelPlan

- (instancetype)initWithIPv4Address:(NSString *)ipv4Address
                   ipv4PrefixLength:(NSInteger)ipv4PrefixLength
                        ipv6Address:(nullable NSString *)ipv6Address
                   ipv6PrefixLength:(NSInteger)ipv6PrefixLength
                        carriesIPv6:(BOOL)carriesIPv6
                                mtu:(NSInteger)mtu {
    self = [super init];
    if (self) {
        _ipv4Address = [ipv4Address copy];
        _ipv4PrefixLength = ipv4PrefixLength;
        _ipv6Address = [ipv6Address copy];
        _ipv6PrefixLength = ipv6PrefixLength;
        _carriesIPv6 = carriesIPv6;
        _mtu = mtu;
    }
    return self;
}

@end

@implementation FZOpenVPNActivation

- (instancetype)init {
    self = [super init];
    if (self) {
        _certificatePem = @"";
        _caCertificatePem = @"";
        _tlsCryptV2ClientKey = @"";
        _endpoint = @"";
        _address = @"";
        _serverName = @"";
        _addresses = @[];
        _allowedIps = @[];
        _ciphers = @[];
        _dns = @[];
        _ipv6Enabled = NO;
        _remoteCertTlsServer = NO;
        // Windows ProtectionOptions defaults.
        _killSwitch = YES;
        _dnsProtection = YES;
        _webRtcProtection = YES;
        _ipv4Only = NO;
        _splitTunnelMode = @"off";
        _splitTunnelRoutes = @[];
        _splitTunnelDomains = @[];
        _splitTunnelLan = NO;
    }
    return self;
}

@end

@interface FZOpenVPNOutcome ()
- (instancetype)initWithSucceeded:(BOOL)succeeded
                             code:(NSString *)code
                            stage:(nullable NSString *)stage
                   attemptStarted:(BOOL)attemptStarted
                          attempt:(nullable NSDictionary<NSString *, NSString *> *)attempt;
@end

@implementation FZOpenVPNOutcome

- (instancetype)initWithSucceeded:(BOOL)succeeded
                             code:(NSString *)code
                            stage:(nullable NSString *)stage
                   attemptStarted:(BOOL)attemptStarted
                          attempt:(nullable NSDictionary<NSString *, NSString *> *)attempt {
    self = [super init];
    if (self) {
        _succeeded = succeeded;
        _code = [code copy];
        _stage = [stage copy];
        _attemptStarted = attemptStarted;
        _attempt = [attempt copy];
    }
    return self;
}

@end

NS_ASSUME_NONNULL_END

// ---------------------------------------------------------------------------
// Platform services of the engine.

namespace {

class BridgePlatform final : public fuzevpn::ovpn::Platform {
  public:
    BridgePlatform(NEPacketTunnelFlow *flow, FZOpenVPNSettingsHandler settings, FZOpenVPNHealthHandler health,
                   FZOpenVPNEndHandler end, FZOpenVPNInterfaceIndexProvider index)
        : bridge_(std::make_shared<PacketBridge>(flow)),
          // ARC copies the blocks into the heap when it retains them.
          settings_(settings),
          health_(health),
          end_(end),
          index_(index) {}

    ~BridgePlatform() override { bridge_->Detach(true); }

    bool ApplyTunnelSettings(const TunPlan &plan, const SettingsContext &context,
                             const std::function<bool()> &abandoned) override {
        if (settings_ == nil || plan.addresses4.empty()) return false;
        const auto &ipv4 = plan.addresses4.front();
        const bool carries_ipv6 =
            context.ipv6_enabled && !context.ipv4_only && !plan.block_ipv6 && !plan.addresses6.empty();
        NSString *ipv6_address = nil;
        NSInteger ipv6_prefix = 0;
        if (carries_ipv6) {
            ipv6_address = Name(plan.addresses6.front().address.c_str(), nil);
            ipv6_prefix = plan.addresses6.front().prefix_length;
        }
        NSString *ipv4_address = Name(ipv4.address.c_str(), nil);
        if (ipv4_address == nil || (carries_ipv6 && ipv6_address == nil)) return false;
        FZOpenVPNTunnelPlan *description =
            [[FZOpenVPNTunnelPlan alloc] initWithIPv4Address:ipv4_address
                                            ipv4PrefixLength:ipv4.prefix_length
                                                 ipv6Address:ipv6_address
                                            ipv6PrefixLength:ipv6_prefix
                                                 carriesIPv6:carries_ipv6 ? YES : NO
                                                         mtu:plan.mtu > 0 ? plan.mtu : 1500];
        // The drop rule is in force before the bridge of these settings
        // carries its first packet.
        bridge_->SetDropIpv6(!carries_ipv6);
        dispatch_semaphore_t done = dispatch_semaphore_create(0);
        auto applied = std::make_shared<std::atomic<bool>>(false);
        settings_(description, ^(BOOL accepted) {
            applied->store(accepted == YES);
            dispatch_semaphore_signal(done);
        });
        const auto limit = std::chrono::steady_clock::now() + kSettingsAnswerBound;
        const int64_t slice = kSettingsWaitSliceMs * static_cast<int64_t>(NSEC_PER_MSEC);
        while (dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, slice)) != 0) {
            if (abandoned() || std::chrono::steady_clock::now() >= limit) return false;
        }
        return applied->load();
    }

    void ProtectSocket(int descriptor, bool ipv6) override {
        if (index_ == nil || descriptor < 0) return;
        const uint32_t index = index_();
        if (index == 0) return;
        unsigned int value = index;
        // A failure keeps the default route of the provider's own sockets,
        // which never enters its tunnel.
        if (ipv6) {
#ifdef IPV6_BOUND_IF
            (void)setsockopt(descriptor, IPPROTO_IPV6, IPV6_BOUND_IF, &value, sizeof(value));
#endif
        } else {
#ifdef IP_BOUND_IF
            (void)setsockopt(descriptor, IPPROTO_IP, IP_BOUND_IF, &value, sizeof(value));
#endif
        }
    }

    int AttachPacketBridge(uint64_t generation) override { return bridge_->Attach(generation); }

    bool ExchangeDns(const uint8_t *question, size_t length, int protocol, uint64_t generation, uint32_t timeout_ms,
                     std::vector<uint8_t> *reply) {
        return bridge_->ExchangeDns(question, length, protocol, generation, timeout_ms, reply);
    }

    void SetSplitGate(int32_t gate) { bridge_->SetSplitGate(gate); }

    void DetachPacketBridge(bool session_over) override { bridge_->Detach(session_over); }

    void PeerHealthChanged(bool healthy) override {
        if (health_ != nil) health_(healthy ? YES : NO);
    }

    void EngineEnded(const std::string &code, std::uint64_t generation) override {
        if (end_ == nil) return;
        end_(Name(code.c_str(), @"openvpn_connection_failed"), generation);
    }

  private:
    std::shared_ptr<PacketBridge> bridge_;
    FZOpenVPNSettingsHandler settings_;
    FZOpenVPNHealthHandler health_;
    FZOpenVPNEndHandler end_;
    FZOpenVPNInterfaceIndexProvider index_;
};

}  // namespace

// ---------------------------------------------------------------------------
// Client.

@implementation FZOpenVPNClient {
    std::unique_ptr<BridgePlatform> _platform;
    std::unique_ptr<fuzevpn::ovpn::Engine> _engine;
}

- (instancetype)initWithPacketFlow:(NEPacketTunnelFlow *)packetFlow
                   settingsHandler:(FZOpenVPNSettingsHandler)settingsHandler
                     healthHandler:(FZOpenVPNHealthHandler)healthHandler
                        endHandler:(FZOpenVPNEndHandler)endHandler
            interfaceIndexProvider:(FZOpenVPNInterfaceIndexProvider)interfaceIndexProvider {
    self = [super init];
    if (self) {
        _platform = std::make_unique<BridgePlatform>(packetFlow, settingsHandler, healthHandler, endHandler,
                                                     interfaceIndexProvider);
        _engine = std::make_unique<fuzevpn::ovpn::Engine>(*_platform);
    }
    return self;
}

- (void)dealloc {
    // Core stops (and stops using the platform) before the platform goes.
    try {
        _engine.reset();
    } catch (...) {
    }
    _platform.reset();
}

- (FZOpenVPNOutcome *)connectWithActivation:(FZOpenVPNActivation *)activation
                              privateKeyPem:(NSMutableData *)privateKeyPem
                            cancelRequested:(BOOL (^)(void))cancelRequested
                                   willStop:(void (^)(void))willStop
                                  willStart:(BOOL (^)(void))willStart {
    std::string key;
    try {
        const NSUInteger length = privateKeyPem.length;
        if (length > 0 && length <= kMaximumKeyBytes) {
            key.reserve(length);
            key.assign(static_cast<const char *>(privateKeyPem.bytes), length);
        }
    } catch (...) {
        SecureErase(&key);
    }
    if (privateKeyPem.length > 0) {
        SecureZero(privateKeyPem.mutableBytes, privateKeyPem.length);
        privateKeyPem.length = 0;
    }

    try {
        ActivationInput input;
        if (!ConvertActivation(activation, &input)) {
            SecureErase(&key);
            return [[FZOpenVPNOutcome alloc] initWithSucceeded:NO
                                                          code:@"openvpn_profile_rejected"
                                                         stage:nil
                                                attemptStarted:NO
                                                       attempt:nil];
        }
        BOOL (^cancel)(void) = cancelRequested;
        void (^before_stop)(void) = willStop;
        BOOL (^start)(void) = willStart;
        const std::function<bool()> cancel_requested = [cancel]() -> bool {
            return cancel != nil && cancel() == YES;
        };
        const std::function<bool()> will_start = [start]() -> bool {
            return start == nil || start() == YES;
        };
        const auto will_stop = [before_stop] { if (before_stop != nil) before_stop(); };
        const fuzevpn::ovpn::Outcome outcome = _engine->Connect(input, &key, cancel_requested, will_stop, will_start);
        SecureErase(&key);
        NSString *code = outcome.succeeded ? @"" : Name(outcome.code.c_str(), @"openvpn_connection_failed");
        NSString *stage = outcome.stage.empty() ? nil : Name(outcome.stage.c_str(), nil);
        return [[FZOpenVPNOutcome alloc] initWithSucceeded:outcome.succeeded ? YES : NO
                                                      code:code
                                                     stage:stage
                                            attemptStarted:outcome.attempt_started ? YES : NO
                                                   attempt:AttemptFields(outcome.attempt)];
    } catch (...) {
        // Exception text may contain profile material: only the stage leaves.
        SecureErase(&key);
        return [[FZOpenVPNOutcome alloc] initWithSucceeded:NO
                                                      code:@"openvpn_connection_failed"
                                                     stage:@"openvpn_native_exception"
                                            attemptStarted:YES
                                                   attempt:nil];
    }
}

- (NSString *)stop {
    try {
        std::string code;
        if (_engine->Stop(&code)) return nil;
        return Name(code.empty() ? nullptr : code.c_str(), @"openvpn_stop_timeout");
    } catch (...) {
        return @"openvpn_stop_timeout";
    }
}

- (NSString *)stopGeneration:(uint64_t)generation {
    try {
        std::string code;
        if (_engine->StopGeneration(generation, &code)) return nil;
        return Name(code.empty() ? nullptr : code.c_str(), @"openvpn_stop_timeout");
    } catch (...) {
        return @"openvpn_stop_timeout";
    }
}

- (BOOL)isConnected {
    try {
        return _engine->Connected() ? YES : NO;
    } catch (...) {
        return NO;
    }
}

- (BOOL)isRunning {
    try {
        return _engine->Running() ? YES : NO;
    } catch (...) {
        // Unknown: report running so that nobody skips the stop.
        return YES;
    }
}

- (uint64_t)generation {
    return _engine->Generation();
}

- (BOOL)trafficStatisticsReceived:(int64_t *)received sent:(int64_t *)sent {
    if (received == NULL || sent == NULL) return NO;
    try {
        std::int64_t in = 0;
        std::int64_t out = 0;
        if (!_engine->TrafficStatistics(&in, &out)) return NO;
        *received = in;
        *sent = out;
        return YES;
    } catch (...) {
        return NO;
    }
}

- (void)reconnectTransport {
    try {
        _engine->ReconnectTransport();
    } catch (...) {
    }
}

- (BOOL)reapplyTunnelSettings {
    try {
        return _engine->ReapplySettings() ? YES : NO;
    } catch (...) {
        return NO;
    }
}

- (void)useSplitGate:(int32_t)handle {
    _platform->SetSplitGate(handle);
}

- (NSData *)exchangeTunnelDns:(NSData *)query
                       source:(NSString *)source
                     resolver:(NSString *)resolver
                   generation:(uint64_t)generation
                    timeoutMs:(uint32_t)timeoutMs {
    const NSUInteger length = query.length;
    const char *source_text = source.UTF8String;
    const char *resolver_text = resolver.UTF8String;
    if (length < 12 || length > 512 || timeoutMs == 0 || source_text == nullptr || resolver_text == nullptr) return nil;
    uint8_t packet[kDnsQuestionBytes];
    const int32_t built = fuze_dns_packet_build(source_text, resolver_text, static_cast<const uint8_t *>(query.bytes),
                                                length, packet, sizeof(packet));
    if (built <= 0) return nil;
    const int protocol = (packet[0] >> 4) == 6 ? AF_INET6 : AF_INET;
    try {
        std::vector<uint8_t> reply;
        if (!_platform->ExchangeDns(packet, static_cast<size_t>(built), protocol, generation,
                                    MIN(timeoutMs, kDnsExchangeMaximumMs), &reply) ||
            reply.empty())
            return nil;
        return [NSData dataWithBytes:reply.data() length:reply.size()];
    } catch (...) {
        return nil;
    }
}

- (uint32_t)reconnects {
    try {
        return _engine->Reconnects();
    } catch (...) {
        return 0;
    }
}

@end

#endif  // FUZE_WITH_OPENVPN

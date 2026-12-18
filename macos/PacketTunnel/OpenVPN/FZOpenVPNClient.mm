// SPDX-License-Identifier: MPL-2.0
//
// Objective-C++ bridge between the packet tunnel provider and the OpenVPN 3
// Core engine (FZOpenVPNCore.cpp, reached only through FZOpenVPNEngine.hpp so
// that the Core, Asio and OpenSSL headers never meet the Objective-C ones).
//
// It provides the engine's Platform services:
//  * tunnel settings: every tun_builder_establish hands a plan, already
//    checked against the activation contract, to the Swift settings handler
//    and waits at most 10 s for the system's answer;
//  * packet path: the provider's packet flow on one side, Core's end of an
//    AF_UNIX SOCK_DGRAM socketpair on the other. Core frames packets with the
//    4-byte address family prefix of OPENVPN_PLATFORM_MAC (tun_prefix), in
//    network byte order. IPv6 is dropped in both directions when the tunnel
//    does not carry it (block-ipv6, IPv4 only);
//  * transport sockets bound to the physical interface (IP_BOUND_IF);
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

#include <atomic>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "FZOpenVPNEngine.hpp"
#include "FZSplitTunnelPolicy.hpp"

namespace {

using fuzevpn::ovpn::ActivationInput;
using fuzevpn::ovpn::SecureErase;
using fuzevpn::ovpn::SecureZero;
using fuzevpn::ovpn::SettingsContext;
using fuzevpn::ovpn::TunPlan;

constexpr int64_t kSettingsWaitSeconds = 10;
constexpr size_t kPrefixBytes = 4;
// Largest datagram Core may write: 64 KiB packet plus the prefix.
constexpr size_t kBridgeBufferBytes = 65536 + kPrefixBytes;
// Packets handed to the packet flow in one writePackets call.
constexpr NSUInteger kWriteBatch = 64;
// Datagrams read per readiness event before yielding the queue.
constexpr int kReadsPerEvent = 256;
constexpr size_t kMaximumKeyBytes = 64 * 1024;

// NSString of a C string from the engine; `fallback` for NULL or invalid
// UTF-8 (never nil, which a dictionary literal would refuse).
NSString *Name(const char *text, NSString *fallback) {
    if (text == nullptr) return fallback;
    NSString *result = [NSString stringWithUTF8String:text];
    return result != nil ? result : fallback;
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

// Packet path between the packet flow and Core. Owned through a shared
// pointer: pending packet-flow reads and dispatch handlers hold weak
// references only.
class PacketBridge final : public std::enable_shared_from_this<PacketBridge> {
  public:
    explicit PacketBridge(NEPacketTunnelFlow *flow)
        : flow_(flow),
          queue_(dispatch_queue_create("com.fuzevpn.mac.tunnel.openvpn.bridge", DISPATCH_QUEUE_SERIAL)),
          buffer_(kBridgeBufferBytes) {}

    ~PacketBridge() { Detach(); }

    PacketBridge(const PacketBridge &) = delete;
    PacketBridge &operator=(const PacketBridge &) = delete;

    void SetDropIpv6(bool drop) { drop_ipv6_.store(drop); }

    // New socketpair for Core; Core owns (and closes) the returned end.
    int Attach() {
        Detach();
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
        dispatch_source_set_event_handler(source, ^{
            if (auto bridge = weak.lock()) bridge->DrainCore(local);
        });
        dispatch_source_set_cancel_handler(source, ^{
            close(local);
        });
        dispatch_resume(source);
        bool start_reading = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            fd_ = local;
            source_ = source;
            if (!reading_) {
                reading_ = true;
                start_reading = true;
            }
        }
        if (start_reading) ReadFromSystem();
        return core;
    }

    // Idempotent. Pending packet-flow reads end the read loop by themselves.
    void Detach() {
        dispatch_source_t source = nil;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (fd_ < 0) return;
            fd_ = -1;
            source = source_;
            source_ = nil;
        }
        if (source != nil) dispatch_source_cancel(source);
    }

    // The members below are called from blocks and dispatch handlers.
    void DetachIf(int descriptor) {
        dispatch_source_t source = nil;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (fd_ != descriptor) return;
            fd_ = -1;
            source = source_;
            source_ = nil;
        }
        if (source != nil) dispatch_source_cancel(source);
    }

    // One outstanding packet-flow read at a time; the loop stops when the
    // bridge is detached and restarts with the next attach.
    void ReadFromSystem() {
        std::weak_ptr<PacketBridge> weak = weak_from_this();
        [flow_ readPacketsWithCompletionHandler:^(NSArray<NSData *> *packets, NSArray<NSNumber *> *protocols) {
            auto bridge = weak.lock();
            if (!bridge) return;
            if (bridge->DeliverToCore(packets, protocols)) bridge->ReadFromSystem();
        }];
    }

    // System to Core: prefix, then one datagram per packet. A full or
    // congested bridge drops the packet, as a congested link would.
    bool DeliverToCore(NSArray<NSData *> *packets, NSArray<NSNumber *> *protocols) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (fd_ < 0) {
            reading_ = false;
            return false;
        }
        const bool drop_ipv6 = drop_ipv6_.load();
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
            uint32_t prefix = htonl(static_cast<uint32_t>(protocol));
            struct iovec parts[2];
            parts[0].iov_base = &prefix;
            parts[0].iov_len = sizeof(prefix);
            parts[1].iov_base = const_cast<void *>(packet.bytes);
            parts[1].iov_len = length;
            struct msghdr message;
            std::memset(&message, 0, sizeof(message));
            message.msg_iov = parts;
            message.msg_iovlen = 2;
            while (sendmsg(fd_, &message, 0) < 0 && errno == EINTR) {
            }
        }
        return true;
    }

    // Core to system, on the bridge queue: strip the prefix, check it
    // against the IP version, batch the packets into the packet flow.
    void DrainCore(int descriptor) {
        @autoreleasepool {
            const bool drop_ipv6 = drop_ipv6_.load();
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
                uint32_t prefix = 0;
                std::memcpy(&prefix, buffer_.data(), sizeof(prefix));
                const uint32_t family = ntohl(prefix);
                const uint8_t *packet = buffer_.data() + kPrefixBytes;
                const size_t length = static_cast<size_t>(received) - kPrefixBytes;
                const unsigned version = packet[0] >> 4;
                int protocol = 0;
                if (family == AF_INET && version == 4) {
                    protocol = AF_INET;
                } else if (family == AF_INET6 && version == 6 && !drop_ipv6) {
                    protocol = AF_INET6;
                } else {
                    continue;
                }
                [packets addObject:[NSData dataWithBytes:packet length:length]];
                [protocols addObject:@(protocol)];
                if (packets.count >= kWriteBatch) {
                    [flow_ writePackets:packets withProtocols:protocols];
                    packets = [NSMutableArray arrayWithCapacity:kWriteBatch];
                    protocols = [NSMutableArray arrayWithCapacity:kWriteBatch];
                }
            }
            if (packets.count > 0) [flow_ writePackets:packets withProtocols:protocols];
            if (closed) DetachIf(descriptor);
        }
    }

  private:
    NEPacketTunnelFlow *flow_;
    dispatch_queue_t queue_;
    // Bridge queue only.
    std::vector<uint8_t> buffer_;
    std::atomic<bool> drop_ipv6_{true};
    std::mutex mutex_;
    int fd_ = -1;
    dispatch_source_t source_ = nil;
    bool reading_ = false;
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
                                mtu:(NSInteger)mtu
                          strictDNS:(BOOL)strictDNS;
@end

@implementation FZOpenVPNTunnelPlan

- (instancetype)initWithIPv4Address:(NSString *)ipv4Address
                   ipv4PrefixLength:(NSInteger)ipv4PrefixLength
                        ipv6Address:(nullable NSString *)ipv6Address
                   ipv6PrefixLength:(NSInteger)ipv6PrefixLength
                        carriesIPv6:(BOOL)carriesIPv6
                                mtu:(NSInteger)mtu
                          strictDNS:(BOOL)strictDNS {
    self = [super init];
    if (self) {
        _ipv4Address = [ipv4Address copy];
        _ipv4PrefixLength = ipv4PrefixLength;
        _ipv6Address = [ipv6Address copy];
        _ipv6PrefixLength = ipv6PrefixLength;
        _carriesIPv6 = carriesIPv6;
        _mtu = mtu;
        _strictDNS = strictDNS;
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
                   attemptStarted:(BOOL)attemptStarted;
@end

@implementation FZOpenVPNOutcome

- (instancetype)initWithSucceeded:(BOOL)succeeded
                             code:(NSString *)code
                            stage:(nullable NSString *)stage
                   attemptStarted:(BOOL)attemptStarted {
    self = [super init];
    if (self) {
        _succeeded = succeeded;
        _code = [code copy];
        _stage = [stage copy];
        _attemptStarted = attemptStarted;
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

    ~BridgePlatform() override { bridge_->Detach(); }

    bool ApplyTunnelSettings(const TunPlan &plan, const SettingsContext &context) override {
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
                                                         mtu:plan.mtu > 0 ? plan.mtu : 1500
                                                   strictDNS:plan.strict_dns ? YES : NO];
        // The drop rule is in force before the bridge of these settings
        // carries its first packet.
        bridge_->SetDropIpv6(!carries_ipv6);
        dispatch_semaphore_t done = dispatch_semaphore_create(0);
        auto applied = std::make_shared<std::atomic<bool>>(false);
        settings_(description, ^(BOOL accepted) {
            applied->store(accepted == YES);
            dispatch_semaphore_signal(done);
        });
        const dispatch_time_t limit =
            dispatch_time(DISPATCH_TIME_NOW, kSettingsWaitSeconds * static_cast<int64_t>(NSEC_PER_SEC));
        if (dispatch_semaphore_wait(done, limit) != 0) return false;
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

    int AttachPacketBridge() override { return bridge_->Attach(); }

    void DetachPacketBridge() override { bridge_->Detach(); }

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
                                                attemptStarted:NO];
        }
        BOOL (^cancel)(void) = cancelRequested;
        BOOL (^start)(void) = willStart;
        const std::function<bool()> cancel_requested = [cancel]() -> bool {
            return cancel != nil && cancel() == YES;
        };
        const std::function<bool()> will_start = [start]() -> bool {
            return start == nil || start() == YES;
        };
        const fuzevpn::ovpn::Outcome outcome = _engine->Connect(input, &key, cancel_requested, will_start);
        SecureErase(&key);
        NSString *code = outcome.succeeded ? @"" : Name(outcome.code.c_str(), @"openvpn_connection_failed");
        NSString *stage = outcome.stage.empty() ? nil : Name(outcome.stage.c_str(), nil);
        return [[FZOpenVPNOutcome alloc] initWithSucceeded:outcome.succeeded ? YES : NO
                                                      code:code
                                                     stage:stage
                                            attemptStarted:outcome.attempt_started ? YES : NO];
    } catch (...) {
        // Exception text may contain profile material: only the stage leaves.
        SecureErase(&key);
        return [[FZOpenVPNOutcome alloc] initWithSucceeded:NO
                                                      code:@"openvpn_connection_failed"
                                                     stage:@"openvpn_native_exception"
                                            attemptStarted:YES];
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

- (void)reapplyTunnelSettings {
    try {
        _engine->ReapplySettings();
    } catch (...) {
    }
}

- (NSDictionary<NSString *, id> *)diagnostics {
    try {
        const fuzevpn::ovpn::EngineDiagnostics value = _engine->Diagnostics();
        return @{
            @"stage" : Name(fuzevpn::ovpn::OpenVpnDiagnosticStageName(value.attempt.stage), @"unknown"),
            @"last_event" : Name(value.attempt.last_event, @"none"),
            @"first_error" : Name(value.attempt.first_error, @"none"),
            @"last_error" : Name(value.attempt.last_error, @"none"),
            @"tun_failure" : Name(value.tun_failure, @"none"),
            @"reconnects" : @(value.attempt.reconnects),
            @"connected" : @(value.connected ? YES : NO),
            @"running" : @(value.running ? YES : NO),
        };
    } catch (...) {
        return @{};
    }
}

@end

#endif  // FUZE_WITH_OPENVPN

// SPDX-License-Identifier: MPL-2.0
#ifndef FUZEVPN_MACOS_OPENVPN_ENGINE_HPP
#define FUZEVPN_MACOS_OPENVPN_ENGINE_HPP

// Interface between the Objective-C++ bridge (FZOpenVPNClient.mm: Network
// Extension settings, packet pump, argument decoding) and the OpenVPN 3 Core
// translation unit (FZOpenVPNCore.cpp: the ClientAPI client, the connect
// sequence, profile validation). Only standard C++ types cross it, so the
// Core, Asio and OpenSSL headers never meet the Objective-C headers.

#if FUZE_WITH_OPENVPN

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "FZOpenVPNFailure.hpp"
#include "FZSplitTunnelPolicy.hpp"

namespace fuzevpn::ovpn {

// Protected by the packet bridge mutex. The system permits one outstanding
// read, which cannot be cancelled. It may span a transport reconnect but
// never a session change. Core writes belong to a single socketpair.
class OpenVpnBridgeSession {
  public:
    enum class Batch { discard, hold, forward };

    std::uint64_t Attach(std::uint64_t generation) {
        attached_ = true;
        generation_ = generation;
        return ++socket_;
    }

    void Detach(bool session_over) {
        attached_ = false;
        if (session_over) ++session_;
    }

    bool CurrentSocket(std::uint64_t socket) const { return attached_ && socket == socket_; }
    bool CurrentEngine(std::uint64_t generation) const { return attached_ && generation == generation_; }

    std::optional<std::uint64_t> BeginRead() {
        if (!attached_ || reading_) return std::nullopt;
        reading_ = true;
        return session_;
    }

    Batch CompleteRead(std::uint64_t session) {
        if (!std::exchange(reading_, false) || session != session_) return Batch::discard;
        return attached_ ? Batch::forward : Batch::hold;
    }

  private:
    std::uint64_t socket_ = 0;
    std::uint64_t generation_ = 0;
    std::uint64_t session_ = 0;
    bool attached_ = false;
    bool reading_ = false;
};

// Zeroes memory in a way the optimizer cannot drop.
inline void SecureZero(void *data, std::size_t size) noexcept {
    volatile unsigned char *bytes = static_cast<volatile unsigned char *>(data);
    while (size--) *bytes++ = 0;
}

// Wipes the whole allocation of `value`, including bytes left past size() by
// an earlier shrink, then empties it.
inline void SecureErase(std::string *value) noexcept {
    if (!value) return;
    value->resize(value->capacity());
    if (!value->empty()) SecureZero(value->data(), value->size());
    value->clear();
}

inline void SecureEraseAll(std::vector<std::string> *values) noexcept {
    if (!values) return;
    for (auto &value : *values) SecureErase(&value);
    values->clear();
}

// Protection options of prepareConnection and importAndConnect. Defaults are
// those of the Windows ProtectionOptions (absent flags keep protections on).
struct ProtectionOptions {
    bool kill_switch = true;
    bool dns_protection = true;
    bool web_rtc_protection = true;
    bool ipv4_only = false;
    fuzevpn::SplitTunnelPolicy split;
};

// Decoded importAndConnect arguments (Windows OpenVpnActivationInput). The
// remote key material is wiped whenever an instance is destroyed.
struct ActivationInput {
    std::string certificate_pem;
    std::string ca_certificate_pem;
    std::string tls_crypt_v2_client_key;
    std::string endpoint;
    std::string address;
    std::string server_name;
    std::vector<std::string> addresses;
    std::vector<std::string> allowed_ips;
    std::vector<std::string> ciphers;
    std::vector<std::string> dns;
    bool ipv6_enabled = false;
    bool remote_cert_tls_server = false;
    ProtectionOptions protection;

    ActivationInput() = default;
    ActivationInput(const ActivationInput &) = default;
    ActivationInput &operator=(const ActivationInput &) = default;
    ~ActivationInput() { Wipe(); }

    void Wipe() noexcept {
        SecureErase(&certificate_pem);
        SecureErase(&ca_certificate_pem);
        SecureErase(&tls_crypt_v2_client_key);
        SecureErase(&endpoint);
        SecureErase(&address);
        SecureErase(&server_name);
        SecureEraseAll(&addresses);
        SecureEraseAll(&allowed_ips);
        SecureEraseAll(&ciphers);
        SecureEraseAll(&dns);
    }
};

// Accumulated tun_builder_* state of one (re)connection.
struct TunAddress {
    std::string address;
    int prefix_length = 0;
};

struct TunRoute {
    std::string address;
    int prefix_length = 0;
    bool ipv6 = false;
};

struct TunPlan {
    std::string remote_address;
    bool remote_ipv6 = false;
    std::vector<TunAddress> addresses4;
    std::vector<TunAddress> addresses6;
    bool reroute_ipv4 = false;
    bool reroute_ipv6 = false;
    unsigned int reroute_flags = 0;
    std::vector<TunRoute> included;
    std::vector<TunRoute> excluded;
    // Every plain resolver address, in priority order.
    std::vector<std::string> dns_servers;
    // Addresses of the first (highest priority) server, for the contract.
    std::vector<std::string> dns_primary;
    int mtu = 0;
    bool block_ipv4 = false;
    bool block_ipv6 = false;
};

// Local policy the settings are built with, never taken from PUSH_REPLY.
struct SettingsContext {
    fuzevpn::SplitTunnelPolicy split;
    bool ipv4_only = false;
    bool ipv6_enabled = false;
    std::string endpoint;
    std::vector<std::string> vpn_dns;
};

// Services of the Objective-C++ side, called from Core's worker thread or
// from the thread that calls into Engine.
class Platform {
  public:
    virtual ~Platform() = default;
    // Builds and applies the tunnel settings, and waits for the system's
    // answer; `abandoned` is polled and ends the wait (false).
    virtual bool ApplyTunnelSettings(const TunPlan &plan, const SettingsContext &context,
                                     const std::function<bool()> &abandoned) = 0;
    // Binds a transport socket of Core to the physical interface.
    virtual void ProtectSocket(int descriptor, bool ipv6) = 0;
    // New packet bridge for the settings last applied; Core's descriptor or -1.
    virtual int AttachPacketBridge(std::uint64_t generation) = 0;
    // Stops the packet bridge, for good or until Core has reconnected.
    // Idempotent.
    virtual void DetachPacketBridge(bool session_over) = 0;
    // Core reconnecting (false) or connected again (true) after a success.
    virtual void PeerHealthChanged(bool healthy) = 0;
    // Unexpected end of a committed attempt, or a rejected push even
    // during startup or stop. Called on the worker before it is joined.
    virtual void EngineEnded(const std::string &code, std::uint64_t generation) = 0;
};

// What Core did until the attempt succeeded or failed. Fixed vocabulary.
struct AttemptRecord {
    OpenVpnDiagnosticSnapshot state;
    // Last failure or progress code, "none" on success.
    const char *failure = "none";
    std::uint64_t connect_ms = 0;
};

struct Outcome {
    bool succeeded = false;
    std::string code;
    // Optional "stage" detail of the error.
    std::string stage;
    // Whether the previous engine was stopped for this attempt.
    bool attempt_started = false;
    // Empty when Core was not started.
    std::optional<AttemptRecord> attempt;
};

class Engine {
  public:
    struct Impl;

    explicit Engine(Platform &platform);
    ~Engine();
    Engine(const Engine &) = delete;
    Engine &operator=(const Engine &) = delete;

    // Windows RunOpenVpnConnectAttempt on the macOS machine. Blocks for at
    // most the 25 s connection deadline plus two 20 s stop bounds.
    // `private_key_pem` is consumed and wiped. An invalid profile leaves the
    // previous engine running. `will_stop` runs after validation, before
    // detaching the old bridge. `will_start` follows a confirmed stop
    // (the Windows PrepareProtection step). Returning false fails with
    // network_protection_failed.
    Outcome Connect(const ActivationInput &activation, std::string *private_key_pem,
                    const std::function<bool()> &cancel_requested, const std::function<void()> &will_stop,
                    const std::function<bool()> &will_start);

    // Full stop of the engine (20 s bound). False with openvpn_stop_timeout.
    bool Stop(std::string *failure_code);
    // Stop of attempt `attempt` only: true without doing anything when
    // another attempt replaced it.
    bool StopGeneration(std::uint64_t attempt, std::string *failure_code);

    bool Connected() const;
    bool Running() const;
    bool TrafficStatistics(std::int64_t *received, std::int64_t *sent) const;
    // Queue reconnect(0) for this worker, including while Core is already
    // reconnecting (network change, wake).
    void ReconnectTransport();
    // Re-applies the settings of the established tunnel (split-tunnel
    // domains learned new addresses) and waits. False without a tunnel, or
    // when the update was refused: the previous settings stay.
    bool ReapplySettings();
    std::uint64_t Generation() const;
    // Reconnections of the current or last attempt.
    std::uint32_t Reconnects() const;

  private:
    std::unique_ptr<Impl> impl_;
};

}  // namespace fuzevpn::ovpn

#endif  // FUZE_WITH_OPENVPN
#endif  // FUZEVPN_MACOS_OPENVPN_ENGINE_HPP

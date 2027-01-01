// SPDX-License-Identifier: MPL-2.0
#ifndef FUZEVPN_MACOS_OPENVPN_FAILURE_HPP
#define FUZEVPN_MACOS_OPENVPN_FAILURE_HPP

// Failure classification, connection state and diagnostics of an OpenVPN
// attempt. Ports of the Windows runner headers openvpn_attempt_failure.h,
// openvpn_connection_state.h, openvpn_worker_completion.h and
// openvpn_diagnostic_state.h. The Windows command/postcondition evidence is
// replaced by the macOS TunApplyFailure recorded in tun_builder_establish.
// Portable C++ without Core headers; only the clock of Wait is of macOS.

#if FUZE_WITH_OPENVPN

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <initializer_list>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include <time.h>

namespace fuzevpn::ovpn {

// Stops while the Mac sleeps, unlike steady_clock there.
inline std::chrono::nanoseconds AwakeTime() {
    return std::chrono::nanoseconds(clock_gettime_nsec_np(CLOCK_UPTIME_RAW));
}

// A local pull-filter rejection is delivered as CLIENT_RESTART with this
// prefix. A server asking for a normal restart must retain its retry.
inline const char *OpenVpnRejectedPush(std::string_view name, std::string_view detail) {
    constexpr std::string_view prefix = "rejected pushed option: ";
    if (name != "CLIENT_RESTART" || !detail.starts_with(prefix)) return nullptr;
    detail.remove_prefix(prefix.size());
    if (detail == "cipher" || detail.starts_with("cipher ")) return "openvpn_profile_crypto_failed";
    return "openvpn_profile_rejected";
}

// A local refusal invalidates a cached activation even if another request
// has begun stopping this worker, or the initial wait was cancelled. For
// other failures Connect handles its own errors and Stop stays silent.
inline bool ReportOpenVpnWorkerEnd(bool committed, bool stopping, const char *rejected_option) {
    return rejected_option != nullptr || (committed && !stopping);
}

// Map a Core event name (or terminal status name) to a public failure code.
// The detail text is only searched, never retained. Rule order and strings
// are those of the Windows ClassifyOpenVpnCoreEvent, after the refusal of a
// data channel cipher (DataCipherFilters) and the server's own refusals.
inline const char *ClassifyOpenVpnCoreEvent(std::string_view name, std::string_view detail = {}) {
    const auto contains = [](std::string_view text, std::string_view part) {
        return text.find(part) != std::string_view::npos;
    };
    if (const char *rejection = OpenVpnRejectedPush(name, detail)) return rejection;
    // Sent inside the secure session, which is therefore established. The
    // detail is the server's text: the rules below would read it as a local
    // error.
    if (name == "AUTH_FAILED")
        return "openvpn_auth_failed";
    if (name == "CLIENT_HALT" || name == "CLIENT_RESTART")
        return "openvpn_client_halted";
    if (contains(detail, "dco_compatibility"))
        return "openvpn_dco_profile_incompatible";
    if (contains(detail, "cannot acquire TAP handle") || contains(detail, "DeviceIoControl(") ||
        contains(detail, "no device handle"))
        return "openvpn_adapter_failed";
    if (contains(detail, "tls-crypt") || contains(detail, "static key"))
        return "openvpn_profile_crypto_failed";
    if (contains(detail, "private key") || contains(detail, "PEM"))
        return "openvpn_local_identity_mismatch";
    // With OpenSSL, Core emits TLS_ALERT_* only for an alert the server sent,
    // that is its verdict while verifying our chain. A local failure to verify
    // the server certificate is CERT_VERIFY_FAIL.
    if (name == "TLS_ALERT_CERTIFICATE_EXPIRED")
        return "openvpn_certificate_expired";
    if (name == "TLS_ALERT_BAD_CERTIFICATE" || name == "TLS_ALERT_CERTIFICATE_REQUIRED" ||
        name == "TLS_ALERT_CERTIFICATE_REVOKED" || name == "TLS_ALERT_UNKNOWN_CA" ||
        name == "TLS_ALERT_UNSUPPORTED_CERTIFICATE" ||
        (name == "TLS_ALERT_MISC" &&
         (contains(detail, "[certificate unknown]") || contains(detail, "[access denied]"))))
        return "openvpn_client_certificate_rejected";
    if (name == "SSL_CA_MD_TOO_WEAK" || name == "SSL_CA_KEY_TOO_SMALL")
        return "openvpn_certificate_validation_failed";
    if (contains(name, "CERT") || contains(name, "VERIFY"))
        return "openvpn_certificate_validation_failed";
    if (contains(name, "AUTH") || contains(name, "TLS"))
        return "openvpn_tls_handshake_failed";
    if (contains(name, "TUN") || contains(name, "DCO"))
        return "openvpn_adapter_failed";
    if (name == "ERR_INVALID_CONFIG" || name == "ERR_INVALID_OPTION_VAL" || name == "UNUSED_OPTIONS_ERROR")
        return "openvpn_client_config_failed";
    if (name == "ERR_INVALID_OPTION_CRYPTO")
        return "openvpn_profile_crypto_failed";
    if (name == "TRANSPORT_ERROR" || name == "UDP_CONNECT_ERROR")
        return "openvpn_transport_failed";
    return "openvpn_connection_failed";
}

// What tun_builder_establish refused or failed to apply. Replaces the Windows
// first failed command and postcondition bits.
enum class TunApplyFailure { none, addresses, routes, dns, settings_apply };

// Classify the evidence of a failed wait. nullptr preserves the code already
// recorded (a specific Core error). macOS has no DCO peer: a tunnel that was
// opened but never connected means the server stopped answering.
inline const char *ClassifyOpenVpnAttemptFailure(std::string_view progress, TunApplyFailure tun) {
    switch (tun) {
    case TunApplyFailure::dns:
        return "openvpn_dns_configuration_failed";
    case TunApplyFailure::addresses:
    case TunApplyFailure::routes:
    case TunApplyFailure::settings_apply:
        return "openvpn_network_configuration_failed";
    case TunApplyFailure::none:
        break;
    }
    if (progress == "openvpn_transport_started") return "openvpn_no_server_response";
    if (progress == "openvpn_adapter_opened") return "openvpn_no_server_response";
    if (progress == "openvpn_connection_failed") return "openvpn_core_stalled";
    return nullptr;
}

// Caller provides synchronization. CONNECTED counts only once the tunnel
// settings of the attempt are applied (protection_ready).
struct OpenVpnConnectionState {
    bool connected = false;
    // Settles the initial wait. A running Core may retry a transport error,
    // but must stop after a local rejection, including on a later handshake.
    bool terminal = false;
    const char *rejected_option = nullptr;

    // The health notification comes from the same transition as Connected()
    // and the statistics gate. A delayed RECONNECTING is not another loss.
    std::optional<bool> Event(std::string_view name, bool error, bool fatal, bool protection_ready = true,
                              std::string_view detail = {}) {
        if (rejected_option) return std::nullopt;
        const bool previous = connected;
        rejected_option = OpenVpnRejectedPush(name, detail);
        if (name == "CONNECTED") {
            connected = protection_ready && !error && !fatal;
            terminal = !connected;
        } else if (name == "CLIENT_RESTART" || name == "RECONNECTING" || name == "DISCONNECTED" || name == "PAUSE" ||
                   name == "RESUME" || error || fatal) {
            connected = false;
        }
        if (name == "DISCONNECTED" || rejected_option || (error && name != "CLIENT_RESTART") || fatal)
            terminal = true;
        if (previous != connected) return connected;
        return std::nullopt;
    }
    void Complete() {
        connected = false;
        terminal = true;
    }

    // `maximum` counts the time awake, like the waits of the application: an
    // attempt interrupted by a sleep keeps the rest of it.
    template <class WorkerFailed>
    bool Wait(std::unique_lock<std::mutex> &lock, std::condition_variable &ready,
              const std::function<bool()> &cancel_requested, bool *cancelled, WorkerFailed worker_failed,
              std::chrono::steady_clock::duration maximum, std::chrono::steady_clock::duration slice,
              const std::function<std::chrono::nanoseconds()> &awake = AwakeTime) const {
        if (cancelled) *cancelled = false;
        const auto settled = [&] { return connected || terminal || worker_failed(); };
        const auto deadline = awake() + maximum;
        while (true) {
            // CONNECTED may have woken this wait after a cancellation
            // arrived during the same slice. Cancellation wins.
            if (cancel_requested && cancel_requested()) {
                if (cancelled) *cancelled = true;
                return false;
            }
            if (settled()) return connected && !worker_failed();
            const auto now = awake();
            if (now >= deadline) return false;
            const auto remaining = deadline - now;
            ready.wait_for(lock, remaining < slice ? remaining : slice, settled);
        }
    }
};

// One exchange per Core client. Only the reactor thread touches the live
// Core counters and requests a reconnect from Core. Other threads read a
// complete pair of counters or leave a coalesced wake request for that worker.
class OpenVpnWorkerMailbox {
  public:
    void Publish(std::int64_t received, std::int64_t sent) {
        std::lock_guard<std::mutex> lock(mutex_);
        received_ = received < 0 ? 0 : received;
        sent_ = sent < 0 ? 0 : sent;
    }

    void Read(std::int64_t *received, std::int64_t *sent) const {
        std::lock_guard<std::mutex> lock(mutex_);
        *received = received_;
        *sent = sent_;
    }

    void RequestReconnect() {
        std::lock_guard<std::mutex> lock(mutex_);
        reconnect_ = true;
    }

    bool TakeReconnect() {
        std::lock_guard<std::mutex> lock(mutex_);
        return std::exchange(reconnect_, false);
    }

  private:
    mutable std::mutex mutex_;
    std::int64_t received_ = 0;
    std::int64_t sent_ = 0;
    bool reconnect_ = false;
};

// Publishes completion of the Core worker even when Core or its completion
// callback throws, so the owner can always join the thread.
class OpenVpnWorkerCompletion {
  public:
    template <typename Work, typename Complete>
    void Run(std::mutex &state_mutex, std::condition_variable &ready, Work &&work,
             Complete &&complete) noexcept {
        bool failed = false;
        try {
            auto result = std::forward<Work>(work)();
            std::forward<Complete>(complete)(result);
        } catch (...) {
            failed = true;
        }
        {
            // Share the waiter's mutex so completion cannot fall between its
            // final predicate check and wait, losing the only notification.
            std::lock_guard<std::mutex> lock(state_mutex);
            failed_.store(failed, std::memory_order_release);
            finished_.store(true, std::memory_order_release);
        }
        ready.notify_all();
    }
    bool finished() const noexcept { return finished_.load(std::memory_order_acquire); }
    bool failed() const noexcept { return failed_.load(std::memory_order_acquire); }

  private:
    std::atomic<bool> finished_{false};
    std::atomic<bool> failed_{false};
};

// openvpn_client_certificate_rejected is a code for Dart only. The closed
// support vocabulary calls that server verdict certificate_invalid.
inline std::string_view OpenVpnDiagnosticCode(std::string_view code) {
    return code == "openvpn_client_certificate_rejected" ? std::string_view("certificate_invalid") : code;
}

inline const char *SafeOpenVpnFailure(std::string_view value) {
    value = OpenVpnDiagnosticCode(value);
    for (const char *known : {
             "none",
             "openvpn_connection_failed", "openvpn_transport_started", "openvpn_adapter_opened",
             "openvpn_adapter_failed", "openvpn_transport_failed", "openvpn_profile_crypto_failed",
             "openvpn_profile_rejected",
             "openvpn_local_identity_mismatch", "openvpn_local_identity_failed",
             "openvpn_certificate_validation_failed", "openvpn_certificate_expired",
             "certificate_invalid", "openvpn_tls_handshake_failed", "openvpn_auth_failed",
             "openvpn_client_halted", "openvpn_client_config_failed",
             "openvpn_dns_configuration_failed", "openvpn_network_configuration_failed",
             "openvpn_dco_profile_incompatible", "network_protection_failed",
             "openvpn_stop_timeout", "openvpn_cleanup_failed"}) {
        if (value == known) return known;
    }
    return "other";
}

// Fixed-vocabulary attempt diagnostics. Every retained string points to a
// literal: raw Core events, messages, endpoints and keys are never stored.
struct OpenVpnDiagnosticSnapshot {
    std::uint32_t reconnects = 0;
    unsigned stage = 0;
    const char *last_event = "none";
    const char *first_error = "none";
    const char *last_error = "none";
};

inline const char *OpenVpnDiagnosticStageName(unsigned stage) {
    constexpr const char *stages[] = {"starting", "adapter_open", "peer_ready", "packet_received",
                                      "tls_active", "assign_ip", "add_routes", "connected"};
    return stages[stage < 8 ? stage : 0];
}

class OpenVpnDiagnosticState {
  public:
    void Event(std::string_view value) {
        const char *name = nullptr;
        for (const char *known : {"RESOLVE", "WAIT", "WAIT_PROXY", "CONNECTING", "GET_CONFIG",
                                  "ASSIGN_IP", "ADD_ROUTES", "CONNECTED", "RECONNECTING", "AUTH_PENDING",
                                  "DISCONNECTED", "PAUSE", "RESUME", "TRANSPORT_ERROR", "TUN_ERROR",
                                  "AUTH_FAILED", "CERT_VERIFY_FAIL", "TLS_ALERT_HANDSHAKE_FAILURE",
                                  "TUN_SETUP_FAILED", "TUN_IFACE_CREATE", "CONNECTION_TIMEOUT",
                                  "CLIENT_SETUP"}) {
            if (value == known) {
                name = known;
                break;
            }
        }
        if (!name) return;
        std::lock_guard<std::mutex> lock(mutex_);
        state_.last_event = name;
        if (value == "CONNECTING") Stage(3);
        else if (value == "GET_CONFIG" || value == "AUTH_PENDING") Stage(4);
        else if (value == "ASSIGN_IP") Stage(5);
        else if (value == "ADD_ROUTES") Stage(6);
        else if (value == "CONNECTED") Stage(7);
        else if (value == "RECONNECTING" && state_.reconnects < 1000000) ++state_.reconnects;
    }
    void Log(std::string_view value) {
        unsigned stage = 0;
        if (value.rfind("Connecting to ", 0) == 0) stage = 2;
        else if (value == "Session is ACTIVE" || value == "Session is ACTIVE\n") stage = 4;
        if (!stage) return;
        std::lock_guard<std::mutex> lock(mutex_);
        Stage(stage);
    }
    void AdapterOpened() {
        std::lock_guard<std::mutex> lock(mutex_);
        Stage(1);
    }
    void Failure(std::string_view value) {
        const char *safe = SafeOpenVpnFailure(value);
        if (std::string_view(safe) == "other" || value == "openvpn_transport_started" ||
            value == "openvpn_adapter_opened") return;
        std::lock_guard<std::mutex> lock(mutex_);
        if (std::string_view(state_.first_error) == "none") state_.first_error = safe;
        state_.last_error = safe;
    }
    OpenVpnDiagnosticSnapshot Snapshot() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return state_;
    }

  private:
    void Stage(unsigned value) {
        if (value > state_.stage) state_.stage = value;
    }
    mutable std::mutex mutex_;
    OpenVpnDiagnosticSnapshot state_;
};

}  // namespace fuzevpn::ovpn

#endif  // FUZE_WITH_OPENVPN
#endif  // FUZEVPN_MACOS_OPENVPN_FAILURE_HPP

// SPDX-License-Identifier: MPL-2.0
//
// OpenVPN 3 Core inside the packet tunnel extension. This translation unit
// compiles the Core client API (client/ovpncli.cpp, single translation unit,
// as upstream intends) together with the FuzeVPN engine built on it: the
// tun-builder callbacks that turn PUSH_REPLY into the plan of the macOS
// tunnel settings, the activation contract check, and the Windows connect
// sequence (RunOpenVpnConnectAttempt, Client::Wait, Stop) of
// windows/runner/openvpn_core_module.cpp and openvpn_connect_sequence.h.
//
// It is plain C++ on purpose: Objective-C identifiers (Protocol, id, nil,
// YES/NO) never meet the Core, Asio and OpenSSL headers. The Network
// Extension side lives in FZOpenVPNClient.mm and is reached only through the
// Platform interface of FZOpenVPNEngine.hpp.

#if FUZE_WITH_OPENVPN

#include <client/ovpncli.cpp>
#include <openvpn/crypto/data_epoch.cpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "FZActivationContract.hpp"
#include "FZOpenVPNEngine.hpp"
#include "FZOpenVPNFailure.hpp"
#include "FZOpenVPNProfile.hpp"
#include "FZSplitTunnelPolicy.hpp"

namespace fuzevpn::ovpn {
namespace {

// Windows constants (openvpn-channel spec 7.1).
constexpr auto kConnectionDeadline = std::chrono::seconds(25);
constexpr auto kStopBound = std::chrono::seconds(20);
constexpr auto kWaitSlice = std::chrono::milliseconds(100);

// Progress markers are not a reason a running engine ended.
bool IsProgressCode(std::string_view code) {
    return code.empty() || code == "none" || code == "openvpn_transport_started" ||
           code == "openvpn_adapter_opened";
}

bool ValidHostText(const std::string &address, bool ipv6) {
    if (address.empty() || address.size() > 45 || address.find('\0') != std::string::npos) return false;
    unsigned char bytes[16];
    return inet_pton(ipv6 ? AF_INET6 : AF_INET, address.c_str(), bytes) == 1;
}

}  // namespace

// Defined below; one per attempt.
class CoreClient;

struct Engine::Impl {
    explicit Impl(Platform &platform_arg) : platform(platform_arg) {}

    Platform &platform;

    // One Connect or Stop at a time (Windows core_mutex).
    std::mutex connect_mutex;

    // Guards the client, its stop token and the worker handle for the status
    // readers; never held while waiting for Core.
    mutable std::mutex client_mutex;
    std::unique_ptr<openvpn::Stop> stop_token;
    std::unique_ptr<CoreClient> client;
    std::thread worker;

    // Last failure code (Windows SetFailure / OpenVpnCoreFailureCode).
    mutable std::mutex failure_mutex;
    std::string failure_code = "openvpn_connection_failed";

    // Diagnostics of the current or last attempt.
    mutable std::mutex diagnostics_mutex;
    std::shared_ptr<OpenVpnDiagnosticState> diagnostics = std::make_shared<OpenVpnDiagnosticState>();

    // Lifecycle of the running attempt. `lifecycle_mutex` orders the commit
    // against the end of the worker, so an engine that dies while the attempt
    // commits is either failed by Connect or reported by WorkerEnded.
    std::mutex lifecycle_mutex;
    std::atomic<std::uint64_t> generation{0};
    std::atomic<bool> committed{false};
    std::atomic<bool> stopping{false};
    bool worker_ended = false;
    std::atomic<int> tun_failure{static_cast<int>(TunApplyFailure::none)};

    // Settings of the current attempt; also serializes every apply.
    std::mutex settings_mutex;
    ActivationNetworkContract contract;
    SettingsContext context;
    TunPlan applied_plan;
    bool established = false;
    std::uint64_t established_generation = 0;

    void SetFailure(const char *code) {
        {
            std::lock_guard<std::mutex> lock(failure_mutex);
            failure_code = code;
        }
        if (auto state = Diagnostics()) state->Failure(code);
    }

    std::string Failure() const {
        std::lock_guard<std::mutex> lock(failure_mutex);
        return failure_code;
    }

    std::shared_ptr<OpenVpnDiagnosticState> Diagnostics() const {
        std::lock_guard<std::mutex> lock(diagnostics_mutex);
        return diagnostics;
    }

    Outcome Connect(const ActivationInput &activation, std::string *private_key_pem,
                    const std::function<bool()> &cancel_requested, const std::function<void()> &will_stop,
                    const std::function<bool()> &will_start);
    bool StopLocked(std::string *code);
    std::string AttemptFailure(bool worker_exception);

    // Core worker thread callbacks.
    int Establish(const TunPlan &plan, std::uint64_t attempt);
    bool ApplySettings(const TunPlan &plan);
    void Teardown();
    bool EstablishedFor(std::uint64_t attempt);
    void PeerHealth(std::uint64_t attempt, bool healthy);
    void WorkerEnded(std::uint64_t attempt, const char *rejected_option) noexcept;

    bool ExclusionsMatch(const TunPlan &plan) const;
};

// The OpenVPN 3 client of one attempt (Windows Client in
// openvpn_core_module.cpp, without DCO, WFP and NRPT).
class CoreClient final : public openvpn::ClientAPI::OpenVPNClient {
  public:
    CoreClient(Engine::Impl &impl, openvpn::Stop *stop_token, std::uint64_t attempt, std::string endpoint,
           std::vector<std::string> data_ciphers, std::shared_ptr<OpenVpnDiagnosticState> diagnostics)
        : impl_(impl),
          stop_token_(stop_token),
          attempt_(attempt),
          endpoint_(std::move(endpoint)),
          data_ciphers_(std::move(data_ciphers)),
          diagnostics_(std::move(diagnostics)) {}

    ~CoreClient() override {
        // After the worker has been joined, release the timer while its
        // Asio service still exists. ClientState deletes the io_context in
        // its destructor body, before its clock_tick member is destroyed.
        // This also covers a setup failure before the first CONNECTED.
        state->clock_tick.reset();
        SecureErase(&endpoint_);
    }

    // ---- OpenVPNClient ----

    bool pause_on_connection_timeout() override { return false; }

    // Core runs this callback on connect()'s single reactor thread. Reading
    // transport_stats() or even calling reconnect() from a status or wake
    // queue would race Core's counters, packet timestamp and session halt.
    void clock_tick() override {
        if (impl_.stopping.load() || !impl_.committed.load() || connection_.rejected_option) return;
        if (mailbox_.TakeReconnect()) reconnect(0);
        if (connection_.connected) PublishTraffic();
    }

    bool socket_protect(openvpn_io::detail::socket_type socket, std::string, bool ipv6) override {
        // The provider's own sockets bypass the tunnel by Network Extension
        // design; the socket is only bound to the physical interface, like
        // the provider's other outer sockets. Also a progress marker.
        try {
            impl_.platform.ProtectSocket(static_cast<int>(socket), ipv6);
        } catch (...) {
        }
        impl_.SetFailure("openvpn_transport_started");
        return true;
    }

    void event(const openvpn::ClientAPI::Event &event) override {
        // Core cancels its tick before DISCONNECTED. If the timer had already
        // expired, Asio can still deliver a successful completion; detach
        // its target so that completion cannot re-arm a dead session.
        if (event.name == "DISCONNECTED" && state->clock_tick) state->clock_tick->detach_from_parent();
        // Only this reactor thread writes the connection state. A rejection
        // outlives DISCONNECTED and any event already queued before stop().
        if (connection_.rejected_option) return;
        diagnostics_->Event(event.name);
        bool protection_ready = true;
        if (event.name == "CONNECTED") {
            // The connection counts only once this attempt's tunnel settings
            // are applied (Windows AcceptOpenVpnConnected).
            protection_ready = impl_.EstablishedFor(attempt_);
            if (protection_ready) PublishTraffic();
            else impl_.SetFailure("network_protection_failed");
        }
        std::optional<bool> health;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            health = connection_.Event(event.name, event.error, event.fatal, protection_ready, event.info);
            if (connection_.rejected_option) impl_.SetFailure(connection_.rejected_option);
            else if (event.error || event.fatal) impl_.SetFailure(ClassifyOpenVpnCoreEvent(event.name, event.info));
        }
        condition_.notify_all();
        if (health.has_value()) impl_.PeerHealth(attempt_, *health);
        // A refused push arrives as a retryable CLIENT_RESTART. Cancel
        // Core's scheduled retry even after the initial Wait has returned.
        if (!protection_ready || connection_.rejected_option) stop();
    }

    void acc_event(const openvpn::ClientAPI::AppCustomControlMessageEvent &) override {}

    void log(const openvpn::ClientAPI::LogInfo &log) override {
        diagnostics_->Log(log.text);
        // Keep only a fixed progress category. The raw line is never retained
        // because it may contain endpoint or profile details.
        if (log.text.find("Contacting ") != std::string::npos ||
            log.text.find("UDP link remote") != std::string::npos) {
            impl_.SetFailure("openvpn_transport_started");
        }
    }

    // The key is inline in the profile: external PKI is never used.
    void external_pki_cert_request(openvpn::ClientAPI::ExternalPKICertRequest &request) override {
        request.error = true;
        request.errorText = "external PKI is not used";
    }
    void external_pki_sign_request(openvpn::ClientAPI::ExternalPKISignRequest &request) override {
        request.error = true;
        request.errorText = "external PKI is not used";
    }

    // ---- TunBuilderBase (openvpn-channel spec 13.3) ----

    bool tun_builder_new() override {
        plan_ = TunPlan{};
        return true;
    }

    bool tun_builder_set_layer(int layer) override { return layer == 3; }

    bool tun_builder_set_remote_address(const std::string &address, bool ipv6) override {
        plan_.remote_address = address;
        plan_.remote_ipv6 = ipv6;
        // The transport may only reach the authorized IPv4 endpoint.
        return !ipv6 && address == endpoint_;
    }

    bool tun_builder_add_address(const std::string &address, int prefix_length, const std::string &, bool ipv6,
                                 bool) override {
        if (!ValidHostText(address, ipv6) || prefix_length < 0 || prefix_length > (ipv6 ? 128 : 32))
            return false;
        (ipv6 ? plan_.addresses6 : plan_.addresses4).push_back(TunAddress{address, prefix_length});
        return true;
    }

    bool tun_builder_set_route_metric_default(int) override { return true; }

    bool tun_builder_reroute_gw(bool ipv4, bool ipv6, unsigned int flags) override {
        plan_.reroute_ipv4 = ipv4;
        plan_.reroute_ipv6 = ipv6;
        plan_.reroute_flags = flags;
        return true;
    }

    bool tun_builder_add_route(const std::string &address, int prefix_length, int, bool ipv6) override {
        if (!ValidHostText(address, ipv6) || prefix_length < 0 || prefix_length > (ipv6 ? 128 : 32)) return false;
        plan_.included.push_back(TunRoute{address, prefix_length, ipv6});
        return true;
    }

    bool tun_builder_exclude_route(const std::string &address, int prefix_length, int, bool ipv6) override {
        if (!ValidHostText(address, ipv6) || prefix_length < 0 || prefix_length > (ipv6 ? 128 : 32)) return false;
        plan_.excluded.push_back(TunRoute{address, prefix_length, ipv6});
        return true;
    }

    // Plain resolvers only (no DoT/DoH, no DNSSEC requirement, port 53).
    // Search and split domains are never applied. A refusal leaves the plan
    // without resolvers, which the activation contract then rejects.
    bool tun_builder_set_dns_options(const openvpn::DnsOptions &dns) override {
        using Server = openvpn::DnsServer;
        std::vector<std::string> all;
        std::vector<std::string> primary;
        bool first = true;
        for (const auto &entry : dns.servers) {
            const Server &server = entry.second;
            if (server.transport != Server::Transport::Unset && server.transport != Server::Transport::Plain)
                return false;
            if (server.dnssec != Server::Security::Unset && server.dnssec != Server::Security::No) return false;
            std::vector<std::string> addresses;
            for (const auto &address : server.addresses) {
                if (address.port != 0 && address.port != 53) return false;
                const bool ipv6 = address.address.find(':') != std::string::npos;
                if (!ValidHostText(address.address, ipv6)) return false;
                addresses.push_back(address.address);
            }
            if (first) {
                primary = addresses;
                first = false;
            }
            all.insert(all.end(), addresses.begin(), addresses.end());
        }
        plan_.dns_servers = std::move(all);
        plan_.dns_primary = std::move(primary);
        return true;
    }

    bool tun_builder_set_mtu(int mtu) override {
        if (mtu < 576 || mtu > 9000) return false;
        if (!plan_.addresses6.empty() && mtu < 1280) return false;
        plan_.mtu = mtu;
        return true;
    }

    bool tun_builder_set_session_name(const std::string &) override { return true; }

    // Pushed proxies and WINS servers are accepted and never applied.
    bool tun_builder_add_proxy_bypass(const std::string &) override { return true; }
    bool tun_builder_set_proxy_auto_config_url(const std::string &) override { return true; }
    bool tun_builder_set_proxy_http(const std::string &, int) override { return true; }
    bool tun_builder_set_proxy_https(const std::string &, int) override { return true; }
    bool tun_builder_add_wins_server(const std::string &) override { return true; }

    bool tun_builder_set_allow_family(int af, bool allow) override {
        if (af == AF_INET) plan_.block_ipv4 = !allow;
        else if (af == AF_INET6) plan_.block_ipv6 = !allow;
        return true;
    }

    int tun_builder_establish() override { return impl_.Establish(plan_, attempt_); }

    bool tun_builder_persist() override { return false; }

    std::vector<std::string> tun_builder_get_local_networks(bool) override { return {}; }

    void tun_builder_establish_lite() override {}

    void tun_builder_teardown(bool) override { impl_.Teardown(); }

    // ---- attempt control ----

    void RunWorker() noexcept {
        worker_completion_.Run(
            mutex_, condition_, [this] { return connect(); },
            [this](const openvpn::ClientAPI::Status &status) { Complete(status); });
        impl_.WorkerEnded(attempt_, connection_.rejected_option);
    }

    // Windows Client::Wait / WaitForOpenVpnAttempt.
    bool Wait(const std::function<bool()> &cancel_requested, bool *cancelled) {
        std::unique_lock<std::mutex> lock(mutex_);
        return connection_.Wait(lock, condition_, cancel_requested, cancelled,
                                [this] { return worker_completion_.failed(); }, kConnectionDeadline, kWaitSlice);
    }

    bool Connected() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return connection_.connected && !worker_completion_.failed();
    }

    bool RejectedPush() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return connection_.rejected_option != nullptr;
    }

    bool TrafficStatistics(std::int64_t *received, std::int64_t *sent) const {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!connection_.connected || worker_completion_.failed()) return false;
        mailbox_.Read(received, sent);
        return true;
    }

    // The periodic tick follows the clock of the Mac, which can go back by
    // hours: an extra one serves the request at once, on the same thread.
    // The caller holds client_mutex and the attempt is committed, so Core's
    // loop exists. It goes only after the worker is joined, and a tick it
    // never ran goes with it.
    void RequestReconnect() {
        mailbox_.RequestReconnect();
        openvpn_io::post(*state->io_context(), [this] { clock_tick(); });
    }

    bool WorkerFailed() const noexcept { return worker_completion_.failed(); }
    bool WorkerFinished() const noexcept { return worker_completion_.finished(); }

    bool WaitForCompletion(std::chrono::seconds maximum) {
        std::unique_lock<std::mutex> lock(mutex_);
        return condition_.wait_for(lock, maximum, [this] { return worker_completion_.finished(); });
    }

  protected:
    // Stop token owned outside the client: a stop requested before Core
    // attaches its session still ends connect() (OpenVPNClient::stop() is a
    // no-op until then).
    openvpn::Stop *get_async_stop() override { return stop_token_; }

    // The algorithms Core announces to the server (IV_CIPHERS) and accepts
    // are a table of the process, which connect() has just reset: only the
    // ciphers of the activation remain, without adding one Core left out. One
    // session runs at a time, and nothing is sent before this returns.
    void connect_pre_run() override {
        namespace algs = openvpn::CryptoAlgs;
        std::list<algs::Type> allowed;
        for (const auto &name : data_ciphers_) {
            const algs::Type type = algs::lookup(name);
            if (algs::get(type).dc_cipher()) allowed.push_back(type);
        }
        algs::allow_dc_algs(allowed);
    }

  private:
    void PublishTraffic() {
        const auto stats = transport_stats();
        mailbox_.Publish(stats.bytesIn, stats.bytesOut);
    }

    void Complete(const openvpn::ClientAPI::Status &status) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!connection_.terminal && status.error)
            impl_.SetFailure(ClassifyOpenVpnCoreEvent(status.status, status.message));
        connection_.Complete();
    }

    Engine::Impl &impl_;
    openvpn::Stop *const stop_token_;
    const std::uint64_t attempt_;
    std::string endpoint_;
    const std::vector<std::string> data_ciphers_;
    std::shared_ptr<OpenVpnDiagnosticState> diagnostics_;
    // Core worker thread only.
    TunPlan plan_;
    mutable std::mutex mutex_;
    std::condition_variable condition_;
    OpenVpnConnectionState connection_;
    OpenVpnWorkerMailbox mailbox_;
    OpenVpnWorkerCompletion worker_completion_;
};

// ---------------------------------------------------------------------------
// Connect sequence (Windows RunOpenVpnConnectAttempt with the macOS machine:
// no protection preparation or driver step; the provider owns standby).

Outcome Engine::Impl::Connect(const ActivationInput &activation, std::string *private_key_pem,
                              const std::function<bool()> &cancel_requested,
                              const std::function<void()> &will_stop,
                              const std::function<bool()> &will_start) {
    std::lock_guard<std::mutex> connect_lock(connect_mutex);
    Outcome outcome;
    const auto fail = [&](const std::string &code) {
        SetFailure(code.c_str());
        outcome.succeeded = false;
        outcome.code = code;
        return outcome;
    };

    SetFailure("openvpn_connection_failed");
    profile::PreparedProfile prepared;
    if (const char *code = profile::PrepareProfile(activation, private_key_pem, &prepared)) return fail(code);
    // The profile is built only once everything is valid; the previous
    // session is then stopped completely before anything new starts.
    profile::BuildProfile(activation, &prepared);
    if (cancel_requested && cancel_requested()) return fail("connection_cancelled");
    outcome.attempt_started = true;
    // The previous session stops while the platform still holds its options:
    // one that reconnects at this moment would otherwise establish with those
    // of the new attempt. Nothing leaves in between, its settings stay in
    // force until the standby replaces them.
    std::string stop_code;
    if (will_stop) will_stop();
    if (!StopLocked(&stop_code)) {
        // Swift restores standby with the previous protection. A failed
        // stop cannot hand the session over to the new options.
        outcome.code = stop_code;
        return outcome;
    }
    if (will_start && !will_start()) return fail("network_protection_failed");

    // StartAttempt. The code in the absence of any other is not an error that
    // the new diagnostics should hold.
    SetFailure("openvpn_connection_failed");
    {
        std::lock_guard<std::mutex> lock(diagnostics_mutex);
        diagnostics = std::make_shared<OpenVpnDiagnosticState>();
    }
    tun_failure.store(static_cast<int>(TunApplyFailure::none));
    const std::uint64_t attempt = generation.fetch_add(1) + 1;
    {
        std::lock_guard<std::mutex> lock(lifecycle_mutex);
        committed.store(false);
        stopping.store(false);
        worker_ended = false;
    }
    {
        std::lock_guard<std::mutex> lock(settings_mutex);
        contract = prepared.contract;
        context = SettingsContext{};
        context.split = activation.protection.split;
        context.ipv4_only = activation.protection.ipv4_only;
        context.ipv6_enabled = activation.ipv6_enabled;
        context.endpoint = activation.endpoint;
        context.vpn_dns = activation.dns;
        applied_plan = TunPlan{};
        established = false;
        established_generation = 0;
    }

    auto token = std::make_unique<openvpn::Stop>();
    auto candidate = std::make_unique<CoreClient>(*this, token.get(), attempt, activation.endpoint,
                                                  prepared.data_ciphers, Diagnostics());
    openvpn::ClientAPI::Config config;
    config.content = std::move(prepared.text);
    profile::Erase(&prepared.text);
    config.protoVersionOverride = 4;
    config.compressionMode = "no";
    config.dco = false;
    config.tlsVersionMinOverride = "tls_1_2";
    config.tlsCertProfileOverride = "preferred";
    // Core never gives up by itself, as on Windows: the 25 s deadline above
    // ends a first attempt, and a session that was established retries until
    // the network returns or a stop is requested.
    config.connTimeout = 0;
    // Refresh the status snapshot and service a coalesced network change
    // on Core's own reactor, including between two connection attempts.
    config.clockTickMS = 500;
    config.tunPersist = false;
    config.allowLocalLanAccess = false;
    config.googleDnsFallback = false;
    openvpn::ClientAPI::EvalConfig eval;
    try {
        eval = candidate->eval_config(config);
    } catch (...) {
        eval.error = true;
    }
    // eval_config keeps its own parsed options; wipe this inline copy of the
    // keys now instead of for the tunnel lifetime.
    profile::Erase(&config.content);
    if (eval.error || !eval.autologin) {
        candidate.reset();
        token.reset();
        return fail("openvpn_profile_rejected");
    }

    // Both the previous stop and applying standby can take several seconds.
    // A cancellation during either must not start another worker.
    if (cancel_requested && cancel_requested()) return fail("connection_cancelled");
    CoreClient *const connecting = candidate.get();
    const auto started = std::chrono::steady_clock::now();
    // Taken before a failed attempt is stopped, whose events would replace
    // those of the failure.
    const auto record = [&](std::string_view failure) {
        AttemptRecord attempt_record;
        if (auto state = Diagnostics()) attempt_record.state = state->Snapshot();
        attempt_record.failure = SafeOpenVpnFailure(failure);
        attempt_record.connect_ms = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started)
                .count());
        outcome.attempt = attempt_record;
    };
    {
        std::lock_guard<std::mutex> lock(client_mutex);
        stop_token = std::move(token);
        client = std::move(candidate);
        try {
            worker = std::thread([connecting] { connecting->RunWorker(); });
        } catch (...) {
            client.reset();
            stop_token.reset();
            return fail("openvpn_connection_failed");
        }
    }

    bool cancelled = false;
    bool connected = connecting->Wait(cancel_requested, &cancelled);
    if (connected) {
        // A transient loss after the first handshake leaves Core its retry.
        // A refused push, even before stop() completes, ends the attempt.
        std::lock_guard<std::mutex> lock(lifecycle_mutex);
        if (cancel_requested && cancel_requested()) {
            connected = false;
            cancelled = true;
        } else if (worker_ended || connecting->WorkerFinished() || connecting->RejectedPush()) connected = false;
        else committed.store(true);
    }
    if (!connected) {
        const bool worker_exception = connecting->WorkerFailed();
        if (worker_exception) SetFailure("openvpn_connection_failed");
        record(Failure());
        const std::string failure = AttemptFailure(worker_exception);
        // The worker is stopped; the standby the provider keeps (fail closed)
        // is retained until the explicit disconnect, cancelled or not.
        if (!StopLocked(&stop_code)) {
            outcome.code = stop_code;
            return outcome;
        }
        return fail(cancelled ? std::string("connection_cancelled") : failure);
    }
    record("none");
    outcome.succeeded = true;
    outcome.code.clear();
    return outcome;
}

std::string Engine::Impl::AttemptFailure(bool worker_exception) {
    const std::string progress = Failure();
    const auto tun = static_cast<TunApplyFailure>(tun_failure.load());
    const char *classified = worker_exception ? nullptr : ClassifyOpenVpnAttemptFailure(progress, tun);
    return classified ? std::string(classified) : progress;
}

// Windows Stop(): every stop waits for the worker; a stop that cannot be
// confirmed keeps the worker and the client (never detached).
bool Engine::Impl::StopLocked(std::string *code) {
    {
        std::lock_guard<std::mutex> lock(lifecycle_mutex);
        stopping.store(true);
    }
    // The provider may finish its shutdown before Core returns. Stop
    // reading the packet flow immediately, even if the worker has to stay
    // owned after a timeout. Establish cannot attach after this point.
    platform.DetachPacketBridge(true);
    CoreClient *running = nullptr;
    {
        std::lock_guard<std::mutex> lock(client_mutex);
        running = client.get();
        if (running) running->stop();
        if (stop_token) stop_token->stop();
    }
    if (worker.joinable()) {
        if (!running || !running->WaitForCompletion(kStopBound)) {
            SetFailure("openvpn_stop_timeout");
            if (code) *code = "openvpn_stop_timeout";
            return false;
        }
        worker.join();
    }
    std::unique_ptr<CoreClient> finished;
    std::unique_ptr<openvpn::Stop> finished_token;
    {
        std::lock_guard<std::mutex> lock(client_mutex);
        finished = std::move(client);
        finished_token = std::move(stop_token);
    }
    // The client goes before its stop token.
    finished.reset();
    finished_token.reset();
    {
        std::lock_guard<std::mutex> lock(settings_mutex);
        established = false;
        established_generation = 0;
        applied_plan = TunPlan{};
    }
    {
        std::lock_guard<std::mutex> lock(lifecycle_mutex);
        committed.store(false);
        stopping.store(false);
        worker_ended = false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Core worker callbacks.

bool Engine::Impl::ExclusionsMatch(const TunPlan &plan) const {
    // Exclusions come only from the local split policy, as the profile
    // directs (exclude-mode ranges minus the VPN resolvers). A pushed
    // net_gateway route is never honoured.
    std::vector<std::string> expected;
    std::vector<std::string> actual;
    if (context.split.mode == fuzevpn::SplitTunnelMode::exclude) {
        for (const auto &prefix : fuzevpn::SubtractIpPrefixes(context.split.prefixes,
                                                              fuzevpn::SplitTunnelHostPrefixes(context.vpn_dns))) {
            if (prefix.ipv6 && !context.ipv6_enabled) continue;
            expected.push_back(fuzevpn::FormatIpPrefix(prefix));
        }
    }
    for (const auto &route : plan.excluded) {
        fuzevpn::IpPrefix prefix;
        if (!fuzevpn::ParseIpPrefix(route.address + "/" + std::to_string(route.prefix_length), &prefix))
            return false;
        actual.push_back(fuzevpn::FormatIpPrefix(prefix));
    }
    std::sort(expected.begin(), expected.end());
    expected.erase(std::unique(expected.begin(), expected.end()), expected.end());
    std::sort(actual.begin(), actual.end());
    actual.erase(std::unique(actual.begin(), actual.end()), actual.end());
    return expected == actual;
}

int Engine::Impl::Establish(const TunPlan &plan, std::uint64_t attempt) {
    std::lock_guard<std::mutex> lock(settings_mutex);
    if (attempt != generation.load() || stopping.load()) return -1;
    established = false;

    // 1. Activation contract (Windows activation_contract_met with the
    //    pushed_configuration of tun/win/client/tunsetup.hpp), before any
    //    setting is applied.
    NetworkPostcondition pushed;
    std::vector<unsigned> prefixes;
    if (!plan.addresses4.empty()) {
        pushed.addresses.push_back(plan.addresses4.front().address);
        prefixes.push_back(static_cast<unsigned>(plan.addresses4.front().prefix_length));
    }
    if (!plan.block_ipv6 && !plan.addresses6.empty()) {
        pushed.addresses.push_back(plan.addresses6.front().address);
        prefixes.push_back(static_cast<unsigned>(plan.addresses6.front().prefix_length));
    }
    if (plan.reroute_ipv4) pushed.routes = {"0.0.0.0/1", "128.0.0.0/1"};
    if (plan.reroute_ipv6 && !plan.block_ipv6) {
        pushed.routes.emplace_back("::/1");
        pushed.routes.emplace_back("8000::/1");
    }
    for (const auto &route : plan.included) {
        if (route.ipv6 && plan.block_ipv6) continue;
        const std::string text = route.address + "/" + std::to_string(route.prefix_length);
        std::string address;
        unsigned prefix = 0;
        if (CanonicalActivationAddress(text, route.ipv6, &address, &prefix))
            pushed.routes.push_back(address + "/" + std::to_string(prefix));
        else
            pushed.routes.push_back(text);
    }
    for (const auto &server : plan.dns_primary) {
        if (server.find(':') != std::string::npos && plan.block_ipv6) continue;
        pushed.dns.push_back(server);
    }
    const unsigned failures = ActivationNetworkContractFailures(contract, pushed, prefixes);
    if (failures != 0) {
        const auto failure = (failures & kContractAddresses) ? TunApplyFailure::addresses
                             : (failures & kContractRoutes)  ? TunApplyFailure::routes
                                                             : TunApplyFailure::dns;
        tun_failure.store(static_cast<int>(failure));
        return -1;
    }
    // 2. macOS addition: the exclusions are exactly the profile's.
    if (!ExclusionsMatch(plan)) {
        tun_failure.store(static_cast<int>(TunApplyFailure::routes));
        return -1;
    }
    // 3. Tunnel settings.
    if (!ApplySettings(plan)) {
        tun_failure.store(static_cast<int>(TunApplyFailure::settings_apply));
        return -1;
    }
    // 4. Packet bridge: Core receives its end of a datagram socketpair.
    int descriptor = -1;
    try {
        // The stop may have begun while the system applied the settings.
        // Serialize the last check and attach with StopLocked setting
        // stopping, including a stop that times out and detaches the bridge.
        std::lock_guard<std::mutex> lifecycle(lifecycle_mutex);
        if (stopping.load()) return -1;
        descriptor = platform.AttachPacketBridge(attempt);
    } catch (...) {
        descriptor = -1;
    }
    if (descriptor < 0) {
        SetFailure("openvpn_adapter_failed");
        return -1;
    }
    applied_plan = plan;
    established = true;
    established_generation = attempt;
    SetFailure("openvpn_adapter_opened");
    if (auto state = Diagnostics()) state->AdapterOpened();
    return descriptor;
}

// Blocks until the system answers. A stop ends the wait: it must not outlast
// kStopBound, and the caller holds settings_mutex.
bool Engine::Impl::ApplySettings(const TunPlan &plan) {
    try {
        return platform.ApplyTunnelSettings(plan, context, [this] { return stopping.load(); });
    } catch (...) {
        return false;
    }
}

void Engine::Impl::Teardown() {
    try {
        platform.DetachPacketBridge(false);
    } catch (...) {
    }
    std::lock_guard<std::mutex> lock(settings_mutex);
    established = false;
}

bool Engine::Impl::EstablishedFor(std::uint64_t attempt) {
    std::lock_guard<std::mutex> lock(settings_mutex);
    return established && established_generation == attempt;
}

void Engine::Impl::PeerHealth(std::uint64_t attempt, bool healthy) {
    {
        std::lock_guard<std::mutex> lock(lifecycle_mutex);
        if (attempt != generation.load() || !committed.load() || stopping.load()) return;
    }
    try {
        platform.PeerHealthChanged(healthy);
    } catch (...) {
    }
}

void Engine::Impl::WorkerEnded(std::uint64_t attempt, const char *rejected_option) noexcept {
    bool notify = false;
    {
        std::lock_guard<std::mutex> lock(lifecycle_mutex);
        if (attempt != generation.load()) return;
        worker_ended = true;
        // StopLocked joins this worker before the next will_start(). A
        // rejection has to reach the controller before that join returns.
        notify = ReportOpenVpnWorkerEnd(committed.load(), stopping.load(), rejected_option);
    }
    if (!notify) return;
    try {
        std::string code = rejected_option ? std::string(rejected_option) : Failure();
        if (IsProgressCode(code)) code = "openvpn_connection_failed";
        // Nothing reads the tunnel any more: stop pumping into a dead Core.
        platform.DetachPacketBridge(true);
        platform.EngineEnded(code, attempt);
    } catch (...) {
        // The controller still learns of the end through isEngineRunning.
    }
}

// ---------------------------------------------------------------------------
// Engine.

Engine::Engine(Platform &platform) : impl_(std::make_unique<Impl>(platform)) {}

Engine::~Engine() {
    try {
        std::lock_guard<std::mutex> lock(impl_->connect_mutex);
        std::string code;
        impl_->StopLocked(&code);
    } catch (...) {
    }
    try {
        // A stop that could not be confirmed: never detach a user of the
        // client, wait for the worker instead.
        if (impl_->worker.joinable()) impl_->worker.join();
        std::unique_ptr<CoreClient> finished;
        std::unique_ptr<openvpn::Stop> finished_token;
        {
            std::lock_guard<std::mutex> lock(impl_->client_mutex);
            finished = std::move(impl_->client);
            finished_token = std::move(impl_->stop_token);
        }
        finished.reset();
        finished_token.reset();
    } catch (...) {
    }
}

Outcome Engine::Connect(const ActivationInput &activation, std::string *private_key_pem,
                        const std::function<bool()> &cancel_requested, const std::function<void()> &will_stop,
                        const std::function<bool()> &will_start) {
    return impl_->Connect(activation, private_key_pem, cancel_requested, will_stop, will_start);
}

bool Engine::Stop(std::string *failure_code) {
    std::lock_guard<std::mutex> lock(impl_->connect_mutex);
    return impl_->StopLocked(failure_code);
}

bool Engine::StopGeneration(std::uint64_t attempt, std::string *failure_code) {
    std::lock_guard<std::mutex> lock(impl_->connect_mutex);
    if (impl_->generation.load() != attempt) return true;
    return impl_->StopLocked(failure_code);
}

bool Engine::Connected() const {
    std::lock_guard<std::mutex> lock(impl_->client_mutex);
    return impl_->client && impl_->committed.load() && !impl_->stopping.load() && impl_->client->Connected();
}

bool Engine::Running() const {
    std::lock_guard<std::mutex> lock(impl_->client_mutex);
    return impl_->client != nullptr;
}

bool Engine::TrafficStatistics(std::int64_t *received, std::int64_t *sent) const {
    if (!received || !sent) return false;
    std::lock_guard<std::mutex> lock(impl_->client_mutex);
    return impl_->client && impl_->committed.load() && !impl_->stopping.load() &&
           impl_->client->TrafficStatistics(received, sent);
}

void Engine::ReconnectTransport() {
    std::lock_guard<std::mutex> lock(impl_->client_mutex);
    if (impl_->client && impl_->committed.load() && !impl_->stopping.load()) impl_->client->RequestReconnect();
}

bool Engine::ReapplySettings() {
    std::lock_guard<std::mutex> lock(impl_->settings_mutex);
    // A refused update keeps the previous settings (and routes).
    return impl_->established && impl_->ApplySettings(impl_->applied_plan);
}

std::uint64_t Engine::Generation() const { return impl_->generation.load(); }

std::uint32_t Engine::Reconnects() const {
    const auto state = impl_->Diagnostics();
    return state ? state->Snapshot().reconnects : 0;
}

}  // namespace fuzevpn::ovpn

#endif  // FUZE_WITH_OPENVPN

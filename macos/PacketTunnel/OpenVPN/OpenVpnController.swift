// SPDX-License-Identifier: MPL-2.0
//
// OpenVPN engine controller: every `openvpn.*` method that reaches the
// provider (openvpn-channel spec 13.2): prepareConnection, importAndConnect,
// reconnect, disconnect, suspendForMigration, deleteProfile, cancelConnect,
// trafficStatistics and isConnected. getOrCreateCsr and renewCsr never leave
// the application, which owns the identities (DESIGN.md 2.3): the private
// key arrives only in the `secret` of importAndConnect and reconnect and is
// zeroed once OpenVPN 3 Core holds its own copy.
//
// The connect sequence is the Windows RunOpenVpnConnectAttempt
// (FZOpenVPNCore.cpp): profile validation, then the standby of the new
// protection options (fail closed), then the stop of the previous session,
// then Core with its 25 s deadline. A failed, timed-out or cancelled attempt
// keeps the standby; only disconnect releases the session.
//
// Tunnel settings: Core validates PUSH_REPLY against the activation
// contract, then this controller builds the settings with the shared
// RoutePlanner (split tunnel, LAN, IPv4 only, learned domain routes), as the
// WireGuard family does.
//
// Without OpenVPN 3 Core in the build (FUZE_OPENVPN = NO), every method still
// answers: importAndConnect fails with openvpn_connection_failed (stage
// not_built), reconnect answers false, the status methods report nothing,
// and prepare, disconnect, suspend and delete keep their session behaviour.
//
// The provider's dispatcher runs the broker steps around every request
// before this controller sees it: the server authorization gate (with
// resolver sanitization), the OpenVPN versus AmneziaWG exclusion, the
// protection options and standby of prepareConnection, the stop of a
// WireGuard-family engine before importAndConnect, the connect cancellation
// token, the family-checked cancelConnect and the restore record. The
// controller repeats only the cheap checks, so that it stays correct for a
// request the dispatcher did not prepare.
//
// Threading: connect-class requests arrive on the provider's serial work
// queue; trafficStatistics and isConnected on its concurrent status queue.
// State shared with Core's callbacks is guarded by `lock`.

import Foundation
import NetworkExtension
import os

// MARK: - Arguments

/// importAndConnect arguments (Windows Activation(), openvpn_tunnel.cpp):
/// required strings and lists must have the right type, optional lists may
/// be absent, flags default when absent or not a bool, and a malformed
/// split-tunnel argument rejects the request.
struct OpenVpnActivationArguments: Equatable {
    var certificatePem: String
    var caCertificatePem: String
    var tlsCryptV2ClientKey: String
    var endpoint: String
    var address: String
    var serverName: String
    var addresses: [String]
    var allowedIps: [String]
    var ciphers: [String]
    var dns: [String]
    var ipv6Enabled: Bool
    var remoteCertTlsServer: Bool
    var protection: SessionProtection

    static func decode(_ arguments: ArgumentMap) -> OpenVpnActivationArguments? {
        guard let certificatePem = arguments.string("certificatePem"),
              let caCertificatePem = arguments.string("caCertificatePem"),
              let tlsCryptV2ClientKey = arguments.string("tlsCryptV2ClientKey"),
              let endpoint = arguments.string("endpoint"),
              let address = arguments.string("address"),
              let serverName = arguments.string("serverName"),
              let ciphers = arguments.stringList("ciphers"),
              let dns = arguments.stringList("dns") else {
            return nil
        }
        var addresses: [String] = []
        if arguments.has("addresses") {
            guard let list = arguments.stringList("addresses") else { return nil }
            addresses = list
        }
        var allowedIps: [String] = []
        if arguments.has("allowedIps") {
            guard let list = arguments.stringList("allowedIps") else { return nil }
            allowedIps = list
        }
        if addresses.isEmpty { addresses = [address] }
        guard let protection = SessionProtection.decode(arguments) else { return nil }
        return OpenVpnActivationArguments(
            certificatePem: certificatePem,
            caCertificatePem: caCertificatePem,
            tlsCryptV2ClientKey: tlsCryptV2ClientKey,
            endpoint: endpoint,
            address: address,
            serverName: serverName,
            addresses: addresses,
            allowedIps: allowedIps,
            ciphers: ciphers,
            dns: dns,
            ipv6Enabled: arguments.bool("ipv6Enabled", default: false),
            remoteCertTlsServer: arguments.bool("remoteCertTlsServer", default: false),
            protection: protection
        )
    }

    /// Full-tunnel routes of the unrouted-ranges report (openvpn_tunnel.cpp).
    var fullTunnel: [String] {
        ipv6Enabled ? ["0.0.0.0/0", "::/0"] : ["0.0.0.0/0"]
    }
}

/// `{user, account, csr, device}` of the identity whose key a request
/// carries (Windows VpnReconnectBinding).
struct OpenVpnIdentityBinding: Equatable {
    var user: String
    var account: String
    var csr: String
    var device: String

    init?(_ value: JSONValue?) {
        guard let map = value?.objectValue,
              let user = map["user"]?.stringValue, user.utf8.count <= 256,
              let account = map["account"]?.stringValue, account.utf8.count <= 256,
              let csr = map["csr"]?.stringValue, csr.utf8.count <= 16 * 1024,
              let device = map["device"]?.stringValue, device.utf8.count <= 256 else {
            return nil
        }
        self.user = user
        self.account = account
        self.csr = csr
        self.device = device
    }

    /// Matches: every field non-empty and equal.
    func matches(_ other: OpenVpnIdentityBinding) -> Bool {
        !user.isEmpty && !account.isEmpty && !csr.isEmpty && !device.isEmpty && self == other
    }
}

/// Secret of importAndConnect and reconnect: `{"privateKeyPem", "binding"}`.
/// The key is held as bytes so that it can be wiped.
struct OpenVpnSecret {
    static let maximumKeyBytes = 64 * 1024

    private(set) var privateKeyPem: [UInt8]
    let binding: OpenVpnIdentityBinding?

    init?(_ secret: JSONValue?) {
        guard let map = secret?.objectValue, let key = map["privateKeyPem"]?.stringValue,
              !key.isEmpty, key.utf8.count <= OpenVpnSecret.maximumKeyBytes else {
            return nil
        }
        privateKeyPem = Array(key.utf8)
        binding = OpenVpnIdentityBinding(map["binding"])
    }

    /// Moves the key into the buffer that the bridge consumes (and zeroes);
    /// this copy is wiped at once.
    mutating func takePrivateKey() -> NSMutableData {
        let data = privateKeyPem.withUnsafeBytes { raw in
            NSMutableData(bytes: raw.baseAddress, length: raw.count)
        }
        wipe()
        return data
    }

    mutating func wipe() {
        SecureMemory.wipe(&privateKeyPem)
    }
}

/// Error replies with the Windows messages.
enum OpenVpnReply {
    static let operationFailed = "OpenVPN operation failed."
    static let shutdownUnconfirmed = "OpenVPN could not confirm tunnel shutdown."

    static func error(_ code: String, stage: String? = nil, message: String = operationFailed) -> TunnelError {
        TunnelError(code, message: message, details: stage.map { ["stage": JSONValue.string($0)] })
    }

    /// A provider error (code and details kept) with an OpenVPN message.
    static func error(_ error: TunnelError, message: String = operationFailed) -> TunnelError {
        var copy = error
        copy.message = message
        return copy
    }

    static var tunnelActive: TunnelError {
        TunnelError("tunnel_active", message: "Stop the AmneziaWG tunnel before connecting OpenVPN.")
    }

    /// importAndConnect of a build without OpenVPN 3 Core.
    static var notBuilt: TunnelError {
        error("openvpn_connection_failed", stage: "not_built")
    }
}

/// Bounded wait for an asynchronous completion.
private final class OpenVpnWaitSlot<Value> {
    private let semaphore = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var value: Value?
    private var filled = false

    func fill(_ newValue: Value) {
        lock.lock()
        let first = !filled
        if first {
            filled = true
            value = newValue
        }
        lock.unlock()
        if first { semaphore.signal() }
    }

    /// The value, or nil after `timeout` seconds.
    func wait(timeout: TimeInterval) -> Value?? {
        guard semaphore.wait(timeout: .now() + timeout) == .success else { return nil }
        lock.lock()
        defer { lock.unlock() }
        return .some(value)
    }
}

// MARK: - Controller

final class OpenVpnController: EngineController {
    /// In-memory reconnect cache (Windows reconnect_cache): the activation of
    /// the last successful connect and the identity it used.
    struct ReconnectCache {
        var arguments: OpenVpnActivationArguments
        var binding: OpenVpnIdentityBinding
    }

    /// The attempt whose settings Core establishes.
    struct Attempt {
        var arguments: OpenVpnActivationArguments
        /// Told apart from every other attempt of the controller.
        var serial: UInt64
        var committed = false
    }

    /// Standby wait for another host than the provider (which bounds its own).
    static let settingsTimeout: TimeInterval = 21
    /// Network changes are coalesced before Core reconnects its transport.
    static let transportReconnectDelay: TimeInterval = 1

    let methodPrefix = TunnelMethod.openvpnPrefix
    /// cancelConnect is not listed: the provider answers it with its
    /// family-checked token, which a controller-level request would bypass.
    let concurrentMethods: Set<String> = [
        TunnelMethod.openvpn("trafficStatistics"),
        TunnelMethod.openvpn("isConnected"),
    ]

    unowned let host: TunnelHost

    let lock = NSLock()
    private let log = Logger(subsystem: TunnelLog.subsystem, category: "openvpn")
    private let fallbackCancellation = ConnectCancellation()
    private let fallbackOptions = SessionOptionsStore(SessionProtection.failClosed)

    // Guarded by `lock`.
    private var reconnectCache: ReconnectCache?
    private var attempt: Attempt?
    private var attemptSerial: UInt64 = 0
    private var committedGeneration: UInt64?
    /// End of a Core session reported while its connect is in progress:
    /// before the controller's commit, or during the domain lookup after it.
    private var pendingEnd: (code: String, generation: UInt64)?
    private var connectedAt: UInt64 = 0
    private var reconnectCount = 0
    private var diagnosticPhase = "unknown"
    private var transportReconnect: DispatchWorkItem?
    /// Tunnel addresses of the session's DNS questions (split-tunnel
    /// domains), from the settings Core last applied.
    private var tunnelDnsSource: TunnelDnsSource?
    #if FUZE_WITH_OPENVPN
    private var clientStorage: FZOpenVPNClient?
    #endif

    private struct TunnelDnsSource {
        var ipv4: String
        var ipv6: String?
    }

    init(host: TunnelHost) {
        self.host = host
    }

    // MARK: Provider services

    // The provider is the only host in production. The fallbacks keep the
    // controller usable with another host (tests): no other engine, own
    // options and cancellation, no split-tunnel domain resolution.
    private var provider: PacketTunnelProvider? { host as? PacketTunnelProvider }

    private var cancellation: ConnectCancellation { provider?.cancellation ?? fallbackCancellation }

    private var options: SessionOptionsStore { provider?.options ?? fallbackOptions }

    private var domainRoutes: SplitDomainRoutes? { provider?.domainRoutes }

    /// Closes the gate of the split-tunnel domains and forgets the learned
    /// routes and the session's DNS source.
    private func clearDomainRoutes() {
        clearDomainRoutes(ifGate: domainRoutes?.gate)
    }

    private func clearDomainRoutes(ifGate gate: Int32?) {
        lock.lock()
        tunnelDnsSource = nil
        lock.unlock()
        domainRoutes?.clear(ifGate: gate)
    }

    private var isAmneziaWgRunning: Bool { provider?.wireGuard?.isAmneziaWgRunning ?? false }

    private var isWireGuardFamilyRunning: Bool { provider?.wireGuard?.isEngineRunning ?? false }

    /// The OpenVPN side may change the session: it owns it, or nobody does.
    private var ownsSession: Bool {
        guard let provider = provider else { return true }
        let owner = provider.currentOwner
        return (owner == .openvpn || owner == .none) && !isWireGuardFamilyRunning
    }

    // MARK: EngineController

    var isEngineRunning: Bool {
        #if FUZE_WITH_OPENVPN
        return existingClient()?.isRunning ?? false
        #else
        return false
        #endif
    }

    func handle(_ request: TunnelRequest, reply: @escaping (TunnelReply) -> Void) {
        let name = String(request.method.dropFirst(methodPrefix.count))
        switch name {
        case "prepareConnection":
            reply(prepareConnection(request))
        case "importAndConnect":
            reply(importAndConnect(request))
        case "reconnect":
            reply(reconnect(request))
        case "disconnect":
            reply(disconnect(request))
        case "suspendForMigration":
            reply(suspendForMigration(request))
        case "deleteProfile":
            reply(deleteProfile(request))
        case "cancelConnect":
            // Reached only without the provider, whose token is shared by
            // every engine family.
            let cancelled = provider == nil && fallbackCancellation.request()
            reply(.success(request.id, .object(["cancelled": .bool(cancelled)])))
        case "trafficStatistics":
            reply(.success(request.id, trafficStatistics()))
        case "isConnected":
            reply(.success(request.id, .bool(isConnected)))
        default:
            reply(.failure(request.id, TunnelError("invalid_request", details: ["stage": .string("unknown_method")])))
        }
    }

    func stopEngine(completion: @escaping () -> Void) {
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else {
                completion()
                return
            }
            let wasRunning = self.isEngineRunning
            // The provider waits a limited time: a WireGuard tunnel may have
            // opened its own gate when Core has stopped.
            let gate = self.domainRoutes?.gate
            if self.stopCore() != nil {
                self.log.error("openvpn stop_unconfirmed")
            }
            if wasRunning {
                self.clearDomainRoutes(ifGate: gate)
                self.host.updatePeerHealth(nil)
            }
            completion()
        }
    }

    func systemWillSleep(completion: @escaping () -> Void) {
        // The session survives sleep; Core reconnects its transport on wake.
        completion()
    }

    func systemDidWake() {
        scheduleTransportReconnect()
    }

    func defaultPathDidChange() {
        scheduleTransportReconnect()
    }

    func diagnosticSnapshot() -> [String: JSONValue] {
        lock.lock()
        var result: [String: JSONValue] = [
            "phase": .string(diagnosticPhase),
            "reconnect_count": .int(Int64(min(reconnectCount, 1_000_000))),
        ]
        let since = connectedAt
        let committed = committedGeneration != nil
        lock.unlock()
        #if FUZE_WITH_OPENVPN
        guard let client = existingClient() else {
            result["protocol"] = .string("unknown")
            return result
        }
        let values = client.diagnostics
        for key in ["stage", "last_event", "first_error", "last_error", "tun_failure"] {
            if let text = values[key] as? String, LocalTrace.isIdentifier(text) {
                result[key] = .string(text)
            }
        }
        if let reconnects = values["reconnects"] as? NSNumber {
            result["core_reconnects"] = .int(min(reconnects.int64Value, 1_000_000))
        }
        let running = (values["running"] as? NSNumber)?.boolValue ?? false
        result["protocol"] = .string(running ? "openvpn" : "unknown")
        if committed && client.isConnected {
            let limit: UInt64 = 604_800_000
            let duration = MonotonicClock.nowMs() &- since
            if since != 0 && duration <= limit { result["connection_duration_ms"] = .int(Int64(duration)) }
            var received: Int64 = 0
            var sent: Int64 = 0
            if client.trafficStatistics(received: &received, sent: &sent) {
                result["bytes_received"] = .int(max(0, received))
                result["bytes_sent"] = .int(max(0, sent))
            }
        }
        #else
        _ = since
        _ = committed
        result["protocol"] = .string("unknown")
        result["stage"] = .string("not_built")
        #endif
        return result
    }

    // MARK: Status

    private var isConnected: Bool {
        #if FUZE_WITH_OPENVPN
        guard let client = existingClient(), client.isConnected else { return false }
        return (provider?.currentPhase ?? .tunnel) == .tunnel
        #else
        return false
        #endif
    }

    /// `{received, sent}` while connected, else null.
    private func trafficStatistics() -> JSONValue {
        #if FUZE_WITH_OPENVPN
        guard let client = existingClient() else { return .null }
        var received: Int64 = 0
        var sent: Int64 = 0
        guard client.trafficStatistics(received: &received, sent: &sent) else { return .null }
        return .object(["received": .int(max(0, received)), "sent": .int(max(0, sent))])
        #else
        return .null
        #endif
    }

    // MARK: prepareConnection

    /// Windows PrepareNetworkProtection. The provider stores the options and
    /// arms the standby when the session is idle (an engine up keeps its
    /// settings; the next connect carries its own options). Nothing here is
    /// engine-specific: the arguments are checked again and accepted.
    private func prepareConnection(_ request: TunnelRequest) -> TunnelReply {
        guard let arguments = ArgumentMap(request.args), SessionProtection.decode(arguments) != nil else {
            return .failure(request.id, OpenVpnReply.error("invalid_configuration"))
        }
        if isAmneziaWgRunning { return .failure(request.id, OpenVpnReply.tunnelActive) }
        return .success(request.id)
    }

    // MARK: importAndConnect

    /// The arguments are those the provider's server authorization gate
    /// accepted (and sanitized).
    private func importAndConnect(_ request: TunnelRequest) -> TunnelReply {
        if isAmneziaWgRunning { return .failure(request.id, OpenVpnReply.tunnelActive) }
        guard let map = ArgumentMap(request.args), let arguments = OpenVpnActivationArguments.decode(map) else {
            return .failure(request.id, OpenVpnReply.error("openvpn_profile_rejected"))
        }
        #if FUZE_WITH_OPENVPN
        guard var secret = OpenVpnSecret(request.secret) else {
            return .failure(request.id, OpenVpnReply.error("openvpn_local_identity_failed"))
        }
        let binding = secret.binding
        let key = secret.takePrivateKey()
        if let error = runConnect(arguments, key: key) {
            return .failure(request.id, error)
        }
        lock.lock()
        // Commit: the reconnect cache follows the last successful connect.
        reconnectCache = binding.map { ReconnectCache(arguments: arguments, binding: $0) }
        lock.unlock()
        return .success(request.id, arguments.protection.split.connectReply(fullTunnel: arguments.fullTunnel))
        #else
        _ = arguments
        return .failure(request.id, OpenVpnReply.notBuilt)
        #endif
    }

    // MARK: reconnect

    /// OpenVpnCoreReconnect: `false` (a success) without a cache, a secret
    /// or a matching identity binding; then the cached activation, with the
    /// IPv4-only override, through the same sequence. Server authorization is
    /// not re-run (Windows checks it for importAndConnect only).
    private func reconnect(_ request: TunnelRequest) -> TunnelReply {
        if isAmneziaWgRunning { return .failure(request.id, OpenVpnReply.tunnelActive) }
        #if FUZE_WITH_OPENVPN
        let ipv4Only = ArgumentMap(request.args)?.values["ipv4Only"]?.boolValue
        lock.lock()
        let cache = reconnectCache
        lock.unlock()
        var secret = OpenVpnSecret(request.secret)
        guard var cached = cache, let binding = secret?.binding, cached.binding.matches(binding),
              let key = secret?.takePrivateKey() else {
            secret?.wipe()
            lock.lock()
            reconnectCache = nil
            lock.unlock()
            return .success(request.id, .bool(false))
        }
        if let ipv4Only = ipv4Only { cached.arguments.protection.ipv4Only = ipv4Only }
        if let error = runConnect(cached.arguments, key: key) {
            return .failure(request.id, error)
        }
        lock.lock()
        reconnectCache = cached
        reconnectCount += 1
        lock.unlock()
        return .success(request.id, .bool(true))
        #else
        return .success(request.id, .bool(false))
        #endif
    }

    // MARK: disconnect, suspendForMigration, deleteProfile

    /// OpenVpnCoreDisconnect: drop the cache, stop Core, release the session
    /// to an unowned standby. The application then stops the tunnel. (The
    /// provider deletes the restore record after disconnect, suspend and
    /// deleteProfile.)
    private func disconnect(_ request: TunnelRequest) -> TunnelReply {
        lock.lock()
        reconnectCache = nil
        lock.unlock()
        let owned = ownsSession
        if let code = stopCore() {
            return .failure(request.id, OpenVpnReply.error(code, message: OpenVpnReply.shutdownUnconfirmed))
        }
        guard owned else { return .success(request.id) }
        clearDomainRoutes()
        host.updatePeerHealth(nil)
        host.updateSession(owner: .none, phase: .standby, engineRunning: false)
        if let error = enterStandbyAndWait() {
            return .failure(request.id, OpenVpnReply.error(error, message: OpenVpnReply.shutdownUnconfirmed))
        }
        return .success(request.id)
    }

    /// OpenVpnCoreSuspendForMigration: drop the cache and stop Core; the
    /// session and its standby protection stay, whatever the kill switch.
    private func suspendForMigration(_ request: TunnelRequest) -> TunnelReply {
        lock.lock()
        reconnectCache = nil
        lock.unlock()
        let owned = ownsSession
        if let code = stopCore() {
            return .failure(request.id, OpenVpnReply.error(code, message: OpenVpnReply.shutdownUnconfirmed))
        }
        guard owned else { return .success(request.id) }
        clearDomainRoutes()
        host.updatePeerHealth(nil)
        host.updateSession(owner: .openvpn, phase: .standby, engineRunning: false)
        if let error = enterStandbyAndWait() {
            return .failure(request.id, OpenVpnReply.error(error, message: OpenVpnReply.shutdownUnconfirmed))
        }
        return .success(request.id)
    }

    /// OpenVpnCoreDeleteIdentity, engine part: drop the cache and stop Core
    /// (storage_error when the stop is not confirmed). The application
    /// deletes the identity records.
    private func deleteProfile(_ request: TunnelRequest) -> TunnelReply {
        lock.lock()
        reconnectCache = nil
        lock.unlock()
        let wasRunning = isEngineRunning
        let owned = ownsSession
        if stopCore() != nil {
            return .failure(request.id, OpenVpnReply.error("storage_error"))
        }
        if wasRunning && owned {
            clearDomainRoutes()
            host.updatePeerHealth(nil)
            host.updateSession(owner: .openvpn, phase: .standby, engineRunning: false)
            if enterStandbyAndWait() != nil {
                log.error("openvpn standby_after_delete_failed")
            }
        }
        return .success(request.id)
    }

    // MARK: Helpers

    /// Re-applies the standby settings of the current options and waits.
    private func enterStandbyAndWait() -> TunnelError? {
        if let provider = provider { return provider.enterStandbyAndWait() }
        let slot = OpenVpnWaitSlot<TunnelError?>()
        host.enterStandby { error in
            slot.fill(error)
        }
        guard let result = slot.wait(timeout: OpenVpnController.settingsTimeout) else {
            return TunnelError.stage("network_protection_failed", "network_settings", osError: Int(ETIMEDOUT))
        }
        return result ?? nil
    }

    /// Stops Core; nil when confirmed, else the failure code.
    private func stopCore() -> String? {
        lock.lock()
        committedGeneration = nil
        pendingEnd = nil
        if attempt?.committed == true { attempt = nil }
        let work = transportReconnect
        transportReconnect = nil
        diagnosticPhase = diagnosticPhase == "unknown" ? "unknown" : "cleanup"
        lock.unlock()
        work?.cancel()
        #if FUZE_WITH_OPENVPN
        guard let client = existingClient() else { return nil }
        return client.stop()
        #else
        return nil
        #endif
    }

    private func scheduleTransportReconnect() {
        #if FUZE_WITH_OPENVPN
        let work = DispatchWorkItem { [weak self] in
            guard let self = self else { return }
            self.lock.lock()
            let committed = self.committedGeneration != nil
            let client = self.clientStorage
            self.lock.unlock()
            if committed, let client = client, client.isConnected {
                client.reconnectTransport()
            }
        }
        lock.lock()
        let previous = transportReconnect
        transportReconnect = work
        let active = committedGeneration != nil
        lock.unlock()
        previous?.cancel()
        guard active else { return }
        DispatchQueue.global(qos: .utility).asyncAfter(
            deadline: .now() + OpenVpnController.transportReconnectDelay, execute: work)
        #endif
    }

    #if FUZE_WITH_OPENVPN

    // MARK: Core client

    private func existingClient() -> FZOpenVPNClient? {
        lock.lock()
        defer { lock.unlock() }
        return clientStorage
    }

    /// The client of the provider's lifetime, created on first use.
    private func client() -> FZOpenVPNClient {
        lock.lock()
        defer { lock.unlock() }
        if let existing = clientStorage { return existing }
        let created = FZOpenVPNClient(
            packetFlow: host.packetFlow,
            settingsHandler: { [weak self] plan, completion in
                guard let self = self else {
                    completion(false)
                    return
                }
                self.applyTunnelPlan(plan, completion: completion)
            },
            healthHandler: { [weak self] healthy in
                self?.host.updatePeerHealth(healthy)
            },
            endHandler: { [weak self] code, generation in
                self?.engineEnded(code: code, generation: generation)
            },
            interfaceIndexProvider: { [weak self] in
                self?.host.physicalInterfaceIndex() ?? 0
            }
        )
        clientStorage = created
        return created
    }

    // MARK: Connect

    /// Windows ConnectLocked with the macOS machine. nil on success, else
    /// the reply error. Every failure after the commit returns the session
    /// to the standby of the new options.
    private func runConnect(_ arguments: OpenVpnActivationArguments, key keyData: NSMutableData) -> TunnelError? {
        defer {
            // The bridge zeroes it already; this covers every other path.
            if keyData.length > 0 {
                keyData.resetBytes(in: NSRange(location: 0, length: keyData.length))
                keyData.length = 0
            }
        }
        let client = self.client()
        let activation = OpenVpnController.objectiveC(arguments)

        // The provider arms the token of a cancellable request; arm it here
        // when it did not.
        let token = cancellation
        let ownsToken = !token.isInFlight
        if ownsToken { token.begin() }
        defer { if ownsToken { token.end() } }

        // The new Attempt is installed at the commit point only: a request
        // rejected while its profile is validated leaves the running
        // session (and its Attempt) untouched.
        lock.lock()
        pendingEnd = nil
        lock.unlock()

        var commitError: TunnelError?
        let outcome = client.connect(
            activation: activation,
            privateKeyPem: keyData,
            cancelRequested: { token.isRequested },
            willStart: { [weak self] in
                guard let self = self else { return false }
                commitError = self.commit(arguments)
                return commitError == nil
            }
        )

        if outcome.succeeded {
            let generation = client.generation
            // The session state first: an end reported after the commit
            // below then finds the tunnel phase to leave.
            host.updateSession(owner: .openvpn, phase: .tunnel, engineRunning: true)
            host.updatePeerHealth(true)
            lock.lock()
            var endedCode: String?
            if let ended = pendingEnd, ended.generation == generation { endedCode = ended.code }
            pendingEnd = nil
            if endedCode == nil {
                attempt?.committed = true
                committedGeneration = generation
                connectedAt = MonotonicClock.nowMs()
                diagnosticPhase = "connected"
            }
            lock.unlock()
            if let code = endedCode {
                // Core ended between its commit and this one.
                host.trace(area: "openvpn", event: "connect_failed", code: code)
                lock.lock()
                attempt = nil
                lock.unlock()
                return cleanUpFailedConnect(OpenVpnReply.error(code))
            }
            // The listed split-tunnel names, through the tunnel, for the
            // applications that do not ask the system's resolver: best
            // effort, within the lookup budget. The lookup stops once the
            // request is cancelled or the session ends; a cancellation ends
            // the attempt as Core's cancel path does.
            if !arguments.protection.split.domains.isEmpty, let routes = domainRoutes {
                var context = domainContext(arguments, generation: generation)
                context.cancelled = { [weak self] in token.isRequested || self?.isCommitted(generation) != true }
                routes.resolve(context, deadline: MonotonicClock.nowMs() + DirectResolver.lookupBudgetMs, apply: {
                    if client.reapplyTunnelSettings() { return true }
                    log.error("openvpn domain_routes_apply_failed")
                    return false
                })
                if token.isRequested && isCommitted(generation) {
                    host.trace(area: "openvpn", event: "connect_failed", code: "connection_cancelled")
                    return cleanUpFailedConnect(OpenVpnReply.error("connection_cancelled"))
                }
            }
            // Core ended during the lookup: handleUnexpectedEnd returns the
            // session to standby, so only the reply reports the failure.
            lock.lock()
            let ended = committedGeneration != generation
            let lookupEndCode = pendingEnd?.generation == generation ? pendingEnd?.code : nil
            if ended { pendingEnd = nil }
            lock.unlock()
            if ended {
                let code = token.isRequested ? "connection_cancelled" : (lookupEndCode ?? "openvpn_connection_failed")
                host.trace(area: "openvpn", event: "connect_failed", code: code)
                return OpenVpnReply.error(code)
            }
            followDomains(arguments, generation: generation)
            host.trace(area: "openvpn", event: "connect_succeeded", code: nil)
            return nil
        }

        let code = outcome.code.isEmpty ? "openvpn_connection_failed" : outcome.code
        var error = OpenVpnReply.error(code, stage: outcome.stage)
        if code == "network_protection_failed", let commitError = commitError {
            error = OpenVpnReply.error(commitError)
        }
        host.trace(area: "openvpn", event: "connect_failed", code: code)
        if outcome.attemptStarted {
            lock.lock()
            attempt = nil
            diagnosticPhase = "unknown"
            lock.unlock()
            return cleanUpFailedConnect(error)
        }
        return error
    }

    /// The commit point (Windows PrepareProtection, run once the profile is
    /// valid): take the session from the WireGuard family, then arm the
    /// standby of the new options before the previous session stops.
    private func commit(_ arguments: OpenVpnActivationArguments) -> TunnelError? {
        if let provider = provider, let wireGuard = provider.wireGuard, wireGuard.isEngineRunning {
            provider.stopController(wireGuard)
        }
        clearDomainRoutes()
        lock.lock()
        committedGeneration = nil
        attemptSerial &+= 1
        attempt = Attempt(arguments: arguments, serial: attemptSerial)
        diagnosticPhase = "tunnel_start"
        lock.unlock()
        options.current = arguments.protection
        host.updatePeerHealth(nil)
        host.updateSession(owner: .openvpn, phase: .standby, engineRunning: false)
        if let error = enterStandbyAndWait() { return error }
        // The gate of the split-tunnel domains sees every packet of the new
        // session.
        if let routes = domainRoutes, !routes.open(arguments.protection.split, resolvers: arguments.dns) {
            return OpenVpnReply.error("network_protection_failed", stage: "split_domains")
        }
        lock.lock()
        diagnosticPhase = "handshake"
        lock.unlock()
        return nil
    }

    /// Failure after the commit: Core stopped, standby of the new options
    /// kept (the application stops a session without kill switch nor IPv4
    /// only).
    private func cleanUpFailedConnect(_ error: TunnelError) -> TunnelError {
        if let code = stopCore() {
            log.error("openvpn stop_unconfirmed \(code, privacy: .public)")
        }
        clearDomainRoutes()
        host.updatePeerHealth(nil)
        host.updateSession(owner: .openvpn, phase: .standby, engineRunning: false)
        if let standby = enterStandbyAndWait() {
            return OpenVpnReply.error(standby)
        }
        return error
    }

    /// Whether session `generation` is still the committed one.
    private func isCommitted(_ generation: UInt64) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return committedGeneration == generation
    }

    /// Context of the split-tunnel domain resolution of session
    /// `generation`: the names are asked through the packet bridge, one
    /// exchange at a time, to the resolvers the tunnel carries.
    private func domainContext(_ arguments: OpenVpnActivationArguments,
                               generation: UInt64) -> SplitDomainRoutes.Context {
        SplitDomainRoutes.Context(
            policy: arguments.protection.split, ipv4Only: arguments.protection.ipv4Only,
            vpnDns: arguments.dns, endpointHosts: [arguments.endpoint],
            exchange: { [weak self] resolver, query, deadline -> [UInt8]? in
                guard let self = self, let server = IpPrefix.parseHost(resolver) else { return nil }
                self.lock.lock()
                let source = self.committedGeneration == generation ? self.tunnelDnsSource : nil
                let client = self.clientStorage
                self.lock.unlock()
                // The bridge waits without the controller lock.
                let address: String? = server.ipv6 ? source?.ipv6 : source?.ipv4
                let now = MonotonicClock.nowMs()
                guard let address = address, let client = client, deadline > now else { return nil }
                let timeout = UInt32(min(deadline - now, 5000))
                guard let reply = client.exchangeTunnelDns(Data(query), source: address, resolver: resolver,
                                                           timeoutMs: timeout) else { return nil }
                return [UInt8](reply)
            })
    }

    /// Exclude mode: routes the addresses of the excluded subdomains as the
    /// applications ask for them, then hands their answers to the system.
    private func followDomains(_ arguments: OpenVpnActivationArguments, generation: UInt64) {
        let flow = host.packetFlow
        domainRoutes?.follow(domainContext(arguments, generation: generation), apply: { [weak self] in
            guard let self = self, self.isCommitted(generation) else { return false }
            let applied = self.existingClient()?.reapplyTunnelSettings() ?? false
            if !applied { self.log.error("openvpn domain_routes_apply_failed") }
            return applied
        }, deliver: { packet in
            let family = (packet.first ?? 0) >> 4 == 6 ? AF_INET6 : AF_INET
            flow.writePackets([packet], withProtocols: [NSNumber(value: family)])
        })
    }

    // MARK: Core callbacks

    /// Settings of an established Core session (called on a Core thread,
    /// which waits for `completion`).
    private func applyTunnelPlan(_ plan: FZOpenVPNTunnelPlan, completion: @escaping (Bool) -> Void) {
        lock.lock()
        let current = attempt
        lock.unlock()
        guard let current = current,
              let ipv4 = IpPrefix.parseInterfaceAddress("\(plan.ipv4Address)/\(plan.ipv4PrefixLength)"),
              !ipv4.ipv6, plan.mtu > 0 else {
            completion(false)
            return
        }
        var ipv6: IpPrefix?
        if plan.carriesIPv6 {
            guard let address = plan.ipv6Address,
                  let parsed = IpPrefix.parseInterfaceAddress("\(address)/\(plan.ipv6PrefixLength)"),
                  parsed.ipv6 else {
                completion(false)
                return
            }
            ipv6 = parsed
        }
        let protection = current.arguments.protection
        // Resolvers of a family the tunnel does not carry are unreachable
        // (the bridge drops that family). None left: fail closed, as the
        // WireGuard family does with IPv4 only.
        let dns = current.arguments.dns.filter { text in
            guard let host = IpPrefix.parseHost(text) else { return false }
            return !host.ipv6 || ipv6 != nil
        }
        if dns.isEmpty && !current.arguments.dns.isEmpty {
            completion(false)
            return
        }
        // Every packet of the session passes the gate of its split-tunnel
        // domains; without the gate, nothing does (fail closed).
        let gate = domainRoutes?.gate
        if gate == nil && SplitDomainRoutes.needsGate(protection.split) {
            completion(false)
            return
        }
        lock.lock()
        // The listed names are asked from the tunnel addresses.
        tunnelDnsSource = TunnelDnsSource(ipv4: plan.ipv4Address, ipv6: ipv6 != nil ? plan.ipv6Address : nil)
        let client = clientStorage
        lock.unlock()
        client?.useSplitGate(gate ?? -1)
        let addressing = TunnelAddressing(ipv4: ipv4, ipv6: ipv6, dns: dns, mtu: plan.mtu)
        let routePlan = RoutePlanner.tunnelPlan(protection, addressing: addressing,
                                                learned: domainRoutes?.prefixes ?? [])
        let settings = RoutePlanner.networkSettings(routePlan)
        // Without the DNS protection option nor block-outside-dns, the tunnel
        // resolvers are the default ones only while the tunnel is the primary
        // interface (spec 13.4); otherwise every query goes to them. With
        // included domains the tunnel is never the primary interface, and the
        // names must be asked to its resolvers to be recognized.
        if !plan.strictDNS && !protection.dnsProtection && !RoutePlanner.substitutes(protection.split) {
            settings.dnsSettings?.matchDomains = nil
        }
        if !current.committed {
            // Stops the standby drain before the packet bridge reads the utun.
            host.updateSession(owner: .openvpn, phase: .connecting, engineRunning: false)
        }
        let serial = current.serial
        host.applyNetworkSettings(settings, ifCurrent: { [weak self] in
            self?.isAttempt(serial) ?? false
        }) { [weak self] error in
            if error != nil { self?.log.error("openvpn tunnel_settings_failed") }
            completion(error == nil)
        }
    }

    /// Whether attempt `serial` still owns the settings of the session.
    private func isAttempt(_ serial: UInt64) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return attempt?.serial == serial
    }

    /// Core's session ended without a stop request (called on Core's worker
    /// thread).
    private func engineEnded(code: String, generation: UInt64) {
        lock.lock()
        if committedGeneration == generation {
            committedGeneration = nil
            attempt = nil
            // A connect still in its domain lookup replies with this code.
            pendingEnd = (code: code, generation: generation)
            diagnosticPhase = "cleanup"
            lock.unlock()
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                self?.handleUnexpectedEnd(code: code, generation: generation)
            }
            return
        }
        if let current = attempt, !current.committed {
            // Ended before the controller's commit: the connect in progress
            // checks the generation (a previous session may end meanwhile).
            pendingEnd = (code: code, generation: generation)
        }
        lock.unlock()
    }

    private func handleUnexpectedEnd(code: String, generation: UInt64) {
        lock.lock()
        let client = clientStorage
        // A later commit, or a connect in progress, owns the session now.
        let superseded = committedGeneration != nil || (attempt.map { !$0.committed } ?? false) ||
            (client?.generation ?? generation) != generation
        lock.unlock()
        log.error("openvpn engine_stopped \(code, privacy: .public)")
        host.trace(area: "openvpn", event: "engine_stopped", code: code)
        if !superseded {
            clearDomainRoutes()
            host.updatePeerHealth(nil)
            // The cache is kept: the application may reconnect.
            host.engineDidStopUnexpectedly(owner: .openvpn, error: OpenVpnReply.error(code))
        }
        // Reclaims Core's worker; a newer attempt is never touched.
        if let failure = client?.stop(generation: generation) {
            log.error("openvpn stop_unconfirmed \(failure, privacy: .public)")
        }
    }

    // MARK: Conversion

    static func objectiveC(_ arguments: OpenVpnActivationArguments) -> FZOpenVPNActivation {
        let value = FZOpenVPNActivation()
        value.certificatePem = arguments.certificatePem
        value.caCertificatePem = arguments.caCertificatePem
        value.tlsCryptV2ClientKey = arguments.tlsCryptV2ClientKey
        value.endpoint = arguments.endpoint
        value.address = arguments.address
        value.serverName = arguments.serverName
        value.addresses = arguments.addresses
        value.allowedIps = arguments.allowedIps
        value.ciphers = arguments.ciphers
        value.dns = arguments.dns
        value.ipv6Enabled = arguments.ipv6Enabled
        value.remoteCertTlsServer = arguments.remoteCertTlsServer
        let protection = arguments.protection
        value.killSwitch = protection.killSwitch
        value.dnsProtection = protection.dnsProtection
        value.webRtcProtection = protection.webRtcProtection
        value.ipv4Only = protection.ipv4Only
        value.splitTunnelMode = protection.split.mode.rawValue
        value.splitTunnelRoutes = protection.split.prefixes.map { $0.text }
        value.splitTunnelDomains = protection.split.domains
        value.splitTunnelLan = protection.split.allowLan
        return value
    }

    #endif
}

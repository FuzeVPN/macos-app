// SPDX-License-Identifier: MPL-2.0
//
// OpenVPN engine controller: every `openvpn.*` method that reaches the
// provider (openvpn-channel spec 13.2): prepareConnection, importAndConnect,
// reconnect, disconnect, suspendForMigration, deleteProfile, cancelConnect,
// trafficStatistics and isConnected. getOrCreateCsr and renewCsr never leave
// the application, which owns the identities (DESIGN.md 2.3): the private
// key arrives only in the `secret` of importAndConnect and reconnect. The
// buffers made from it are zeroed once OpenVPN 3 Core holds its own copy; the
// string of the request cannot be.
//
// The connect sequence is the Windows RunOpenVpnConnectAttempt
// (FZOpenVPNCore.cpp): profile validation, then the stop of the previous
// session (its settings still hold the traffic), then the standby of the new
// protection options (fail closed), then Core with its 25 s deadline. A
// failed, timed-out or cancelled attempt keeps the standby; only disconnect
// releases the session.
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
// protection options and standby of prepareConnection, the connect
// cancellation token, the family-checked cancelConnect and the restore
// record. Only the controller's commit takes the session from WireGuard.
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

    /// A replay takes the session's current protection. Changing those local
    /// settings does not change the activation that a push was refused for.
    func sameProfile(as other: OpenVpnActivationArguments) -> Bool {
        var candidate = other
        candidate.protection = protection
        return candidate == self
    }

    /// Full-tunnel routes of the unrouted-ranges report (openvpn_tunnel.cpp).
    var fullTunnel: [String] {
        ipv6Enabled && !protection.ipv4Only ? ["0.0.0.0/0", "::/0"] : ["0.0.0.0/0"]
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
/// This copy of the key is held as bytes so that it can be wiped.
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

    static func isProfileRejection(_ code: String) -> Bool {
        code == "openvpn_profile_crypto_failed" || code == "openvpn_profile_rejected"
    }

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

    /// Guarded by the controller lock. After a definitive rejection keep
    /// only the identity and its public error, never the rejected profile.
    struct ReconnectState {
        enum Source { case activation, cache, record }

        private(set) var cache: ReconnectCache?
        private var rejected: (binding: OpenVpnIdentityBinding, code: String)?
        private let record: RestoreRecord?
        /// A push can be refused while Core is stopping. A migration may
        /// already have cleared the cache, and during the initial lookup
        /// it may still belong to a different profile.
        private var retiring: (generation: UInt64, arguments: OpenVpnActivationArguments)?

        init(record: RestoreRecord? = nil) {
            self.record = record
        }

        mutating func accept(_ arguments: OpenVpnActivationArguments, binding: OpenVpnIdentityBinding?) {
            retiring = nil
            record?.acceptOpenVpn(arguments)
            replace(with: binding.map { ReconnectCache(arguments: arguments, binding: $0) })
        }

        mutating func replace(with value: ReconnectCache?) {
            cache = value
            rejected = nil
        }

        mutating func reject(_ arguments: OpenVpnActivationArguments, code: String) {
            guard OpenVpnReply.isProfileRejection(code) else { return }
            // Publish both invalidations under the same controller lock.
            // A cache miss can immediately fall back to the restore record.
            record?.rejectOpenVpn(arguments)
            guard let current = cache, current.arguments.sameProfile(as: arguments) else { return }
            rejected = (binding: current.binding, code: code)
            cache = nil
        }

        mutating func retire(generation: UInt64, arguments: OpenVpnActivationArguments) {
            retiring = (generation, arguments)
        }

        mutating func joined(generation: UInt64) {
            if retiring?.generation == generation { retiring = nil }
        }

        mutating func rejectDuringReplacement(generation: UInt64, code: String) -> Bool {
            guard let outgoing = retiring, outgoing.generation == generation,
                  OpenVpnReply.isProfileRejection(code) else { return false }
            retiring = nil
            reject(outgoing.arguments, code: code)
            return true
        }

        func rejection(for binding: OpenVpnIdentityBinding?) -> TunnelError? {
            guard let binding = binding, let reason = rejected, reason.binding.matches(binding) else { return nil }
            return OpenVpnReply.error(reason.code)
        }

        /// Both replay sources may have been read before Core finished.
        /// A separate record can share the identity of the refused cache.
        func rejectionBeforeStart(_ source: Source, arguments: OpenVpnActivationArguments,
                                  binding: OpenVpnIdentityBinding?) -> TunnelError? {
            switch source {
            case .activation: return nil
            case .cache: return rejection(for: binding)
            case .record:
                guard record?.isRejectedOpenVpn(arguments) == true else { return nil }
                return rejection(for: binding) ?? OpenVpnReply.error("openvpn_profile_rejected")
            }
        }

        mutating func cacheMiss(for binding: OpenVpnIdentityBinding?) -> TunnelError? {
            cache = nil
            let error = rejection(for: binding)
            if error == nil { rejected = nil }
            return error
        }
    }

    /// The attempt whose settings Core establishes.
    struct Attempt {
        var arguments: OpenVpnActivationArguments
        /// Told apart from every other attempt of the controller.
        var serial: UInt64
        var committed = false
        /// The settings hold all the traffic until the listed names are
        /// looked up (RoutePlanner.holdsUntilLookup).
        var holding: Bool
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
    private var reconnectState: ReconnectState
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
        reconnectState = ReconnectState(record: (host as? PacketTunnelProvider)?.restoreRecord)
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

    func handle(_ request: TunnelRequest) -> TunnelReply {
        let name = String(request.method.dropFirst(methodPrefix.count))
        switch name {
        case "prepareConnection":
            return prepareConnection(request)
        case "importAndConnect":
            return importAndConnect(request)
        case "reconnect":
            return reconnect(request)
        case "disconnect":
            return disconnect(request)
        case "suspendForMigration":
            return suspendForMigration(request)
        case "deleteProfile":
            return deleteProfile(request)
        case "cancelConnect":
            // Reached only without the provider, whose token is shared by
            // every engine family.
            let cancelled = provider == nil && fallbackCancellation.request()
            return .success(request.id, .object(["cancelled": .bool(cancelled)]))
        case "trafficStatistics":
            return .success(request.id, trafficStatistics())
        case "isConnected":
            return .success(request.id, .bool(isConnected))
        default:
            return .failure(request.id, TunnelError("invalid_request", details: ["stage": .string("unknown_method")]))
        }
    }

    func stopEngine(completion: @escaping () -> Void) {
        // Core can take longer to stop than the provider waits, and macOS then
        // releases the provider: it stays until this block is over.
        let host = self.host
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else {
                completion()
                return
            }
            _ = self.stopForHandoff()
            withExtendedLifetime(host) {}
            completion()
        }
    }

    /// The work queue waits for Core itself. An unconfirmed stop leaves
    /// Core's client in place, so no successor may take the utun. Nothing
    /// here changes the health of a later owner after a provider shutdown.
    func stopForHandoff() -> Bool {
        let wasRunning = isEngineRunning
        let gate = domainRoutes?.gate
        let stopped = stopCore() == nil
        if !stopped { log.error("openvpn stop_unconfirmed") }
        if wasRunning { clearDomainRoutes(ifGate: gate) }
        return stopped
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
        let reconnects = Int64(reconnectCount)
        var result: [String: JSONValue] = [
            "phase": .string(diagnosticPhase),
            "reconnect_count": .int(min(reconnects, 1_000_000)),
        ]
        let since = connectedAt
        let committed = committedGeneration != nil
        lock.unlock()
        #if FUZE_WITH_OPENVPN
        let client = existingClient()
        result["reconnect_count"] = .int(min(reconnects + Int64(client?.reconnects ?? 0), 1_000_000))
        result["protocol"] = .string(client?.isRunning == true ? "openvpn" : "unknown")
        if let client = client, committed && client.isConnected {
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
    func importAndConnect(_ request: TunnelRequest, restoring: Bool = false) -> TunnelReply {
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
        if let error = runConnect(arguments, key: key, binding: binding, source: restoring ? .record : .activation) {
            return .failure(request.id, error)
        }
        return .success(request.id, arguments.protection.split.connectReply(fullTunnel: arguments.fullTunnel))
        #else
        _ = arguments
        return .failure(request.id, OpenVpnReply.notBuilt)
        #endif
    }

    // MARK: reconnect

    /// OpenVpnCoreReconnect: a terminal rejection belongs only to its
    /// identity. Otherwise return false without a cache, secret or matching
    /// binding; then the cached activation, with the
    /// protection of the session (SessionProtection.resumed), through the
    /// same sequence. Server authorization is not re-run (Windows checks it
    /// for importAndConnect only).
    private func reconnect(_ request: TunnelRequest) -> TunnelReply {
        if isAmneziaWgRunning { return .failure(request.id, OpenVpnReply.tunnelActive) }
        #if FUZE_WITH_OPENVPN
        lock.lock()
        let cache = reconnectState.cache
        lock.unlock()
        var secret = OpenVpnSecret(request.secret)
        guard var cached = cache, let binding = secret?.binding, cached.binding.matches(binding),
              let key = secret?.takePrivateKey() else {
            let asked = secret?.binding
            secret?.wipe()
            lock.lock()
            let rejection = reconnectState.cacheMiss(for: asked)
            lock.unlock()
            if let rejection = rejection { return .failure(request.id, rejection) }
            return .success(request.id, .bool(false))
        }
        cached.arguments.protection = options.current.resumed(by: ArgumentMap(request.args))
        if let error = runConnect(cached.arguments, key: key, binding: cached.binding, source: .cache) {
            return .failure(request.id, error)
        }
        lock.lock()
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
    /// provider deletes the restore record, see RestorePolicy.clearsRecord.)
    private func disconnect(_ request: TunnelRequest) -> TunnelReply {
        stopForRequest(request, next: .none)
    }

    /// OpenVpnCoreSuspendForMigration: drop the cache and stop Core; the
    /// session and its standby protection stay, whatever the kill switch.
    private func suspendForMigration(_ request: TunnelRequest) -> TunnelReply {
        stopForRequest(request, next: .openvpn)
    }

    /// OpenVpnCoreDeleteIdentity, engine part: drop the cache and stop Core
    /// (storage_error when the stop is not confirmed). The application
    /// deletes the identity records.
    private func deleteProfile(_ request: TunnelRequest) -> TunnelReply {
        stopForRequest(request, next: .openvpn, deleting: true)
    }

    private func stopForRequest(_ request: TunnelRequest, next: TunnelOwner, deleting: Bool = false) -> TunnelReply {
        lock.lock()
        reconnectState.replace(with: nil)
        lock.unlock()
        var stopFailure: String?
        if ownsSession && (!deleting || isEngineRunning) {
            let failure = EngineHandoff.prepare(
                from: provider?.currentOwner ?? .openvpn, to: next, publish: host.updateSession,
                stop: {
                    stopFailure = stopCore()
                    clearDomainRoutes()
                    host.updatePeerHealth(nil)
                    return stopFailure == nil
                }, configure: {}, armStandby: enterStandbyAndWait)
            if let error = failure, stopFailure == nil {
                if !deleting {
                    return .failure(request.id, OpenVpnReply.error(error, message: OpenVpnReply.shutdownUnconfirmed))
                }
                log.error("openvpn standby_after_delete_failed")
            }
        } else {
            // Stale cleanup must not change another engine's state.
            stopFailure = stopCore()
        }
        if let code = stopFailure {
            if deleting { return .failure(request.id, OpenVpnReply.error("storage_error")) }
            return .failure(request.id, OpenVpnReply.error(code, message: OpenVpnReply.shutdownUnconfirmed))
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

    private func retireGeneration() {
        lock.lock()
        #if FUZE_WITH_OPENVPN
        // Keep the exact outgoing profile until join, even if a first
        // stop times out and a second one finds no active attempt.
        if let current = attempt, let client = clientStorage, client.isRunning {
            reconnectState.retire(generation: client.generation, arguments: current.arguments)
        }
        #endif
        committedGeneration = nil
        pendingEnd = nil
        attempt = nil
        let work = transportReconnect
        transportReconnect = nil
        diagnosticPhase = diagnosticPhase == "unknown" ? "unknown" : "cleanup"
        lock.unlock()
        work?.cancel()
    }

    /// Stops Core; nil when confirmed, else the failure code.
    private func stopCore() -> String? {
        retireGeneration()
        #if FUZE_WITH_OPENVPN
        guard let client = existingClient() else { return nil }
        let generation = client.generation
        if let error = client.stop() { return error }
        lock.lock()
        reconnectState.joined(generation: generation)
        lock.unlock()
        return nil
        #else
        return nil
        #endif
    }

    private func scheduleTransportReconnect() {
        #if FUZE_WITH_OPENVPN
        lock.lock()
        guard let generation = committedGeneration else {
            lock.unlock()
            return
        }
        let work = DispatchWorkItem { [weak self] in
            guard let self = self else { return }
            self.lock.lock()
            defer { self.lock.unlock() }
            // Only signal this worker's mailbox. A wake queued before a
            // server change must not interrupt the next tunnel.
            if self.committedGeneration == generation { self.clientStorage?.reconnectTransport() }
        }
        let previous = transportReconnect
        transportReconnect = work
        lock.unlock()
        previous?.cancel()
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
                guard let self = self else { return }
                self.lock.lock()
                defer { self.lock.unlock() }
                if self.committedGeneration != nil { self.host.updatePeerHealth(healthy) }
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
    private func runConnect(_ arguments: OpenVpnActivationArguments, key keyData: NSMutableData,
                            binding: OpenVpnIdentityBinding?, source: ReconnectState.Source) -> TunnelError? {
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
            willStop: { [weak self] in
                // A valid replacement stops the previous Core client before
                // willStart, possibly for the full stop timeout.
                guard let self = self, self.ownsSession, self.isEngineRunning else { return }
                self.retireGeneration()
                self.host.updateSession(owner: .openvpn, phase: .connecting, engineRunning: false)
            },
            willStart: { [weak self] in
                guard let self = self else { return false }
                // A worker can reject a replay after its lookup, during
                // validation or stop. It has been joined by this point.
                self.lock.lock()
                self.reconnectState.joined(generation: client.generation)
                commitError = self.reconnectState.rejectionBeforeStart(source, arguments: arguments, binding: binding)
                self.lock.unlock()
                if commitError != nil { return false }
                commitError = self.commit(arguments)
                return commitError == nil
            }
        )

        recordAttempt(outcome)

        if outcome.succeeded {
            let generation = client.generation
            lock.lock()
            var endedCode: String?
            if let ended = pendingEnd, ended.generation == generation { endedCode = ended.code }
            if token.isRequested { endedCode = "connection_cancelled" }
            pendingEnd = nil
            if endedCode == nil {
                attempt?.committed = true
                committedGeneration = generation
                // Core may already have lost the peer between its commit and
                // ours. Serialize this sample with subsequent health events,
                // and publish it before status can see a running tunnel.
                host.updatePeerHealth(client.isConnected)
                connectedAt = MonotonicClock.nowMs()
                diagnosticPhase = "connected"
            }
            lock.unlock()
            if let code = endedCode {
                // Core ended or the request was cancelled between commits.
                host.trace(area: "openvpn", event: "connect_failed", code: code)
                discardRejectedProfile(arguments, code: code)
                return cleanUpFailedConnect(OpenVpnReply.error(code))
            }
            // The listed split-tunnel names, through the tunnel, for the
            // applications that do not ask the system's resolver: best
            // effort, within the lookup budget. The lookup stops once the
            // request is cancelled or the session ends; a cancellation ends
            // the attempt as Core's cancel path does. Settings that hold all
            // the traffic meanwhile must be replaced by the final ones.
            var settled = true
            if !arguments.protection.split.domains.isEmpty, let routes = domainRoutes {
                let holding = RoutePlanner.holdsUntilLookup(arguments.protection)
                var context = domainContext(arguments, generation: generation)
                context.cancelled = { [weak self] in token.isRequested || self?.isCommitted(generation) != true }
                let deadline = MonotonicClock.nowMs() + DirectResolver.lookupBudgetMs
                let applied = routes.resolve(context, deadline: deadline, settle: holding, apply: {
                    lock.lock()
                    attempt?.holding = false
                    lock.unlock()
                    if client.reapplyTunnelSettings() { return true }
                    log.error("openvpn domain_routes_apply_failed")
                    host.trace(area: "openvpn", event: "domain_routes_failed", code: nil)
                    return false
                })
                settled = applied || !holding
            }
            // Core ended during the lookup: the attempt failed, and it leaves
            // the standby as every failed attempt does. handleUnexpectedEnd
            // then finds no tunnel of this session.
            lock.lock()
            let ended = committedGeneration != generation
            let lookupEndCode = pendingEnd?.generation == generation ? pendingEnd?.code : nil
            if ended { pendingEnd = nil }
            // Even a connection with no split domains must win the race
            // against cancellation before a cache or restore record is saved.
            let cancelled = !ended && (settled ? !token.finishSuccessfulConnect() : token.isRequested)
            if !ended && settled && !cancelled {
                // Commit the cache under the same lock as engineEnded so a
                // late success cannot reinstall an already refused profile.
                reconnectState.accept(arguments, binding: binding)
            }
            lock.unlock()
            if cancelled {
                host.trace(area: "openvpn", event: "connect_failed", code: "connection_cancelled")
                return cleanUpFailedConnect(OpenVpnReply.error("connection_cancelled"))
            }
            if ended {
                let code = token.isRequested ? "connection_cancelled" : (lookupEndCode ?? "openvpn_connection_failed")
                host.trace(area: "openvpn", event: "connect_failed", code: code)
                discardRejectedProfile(arguments, code: lookupEndCode ?? code)
                return cleanUpFailedConnect(OpenVpnReply.error(code))
            }
            if !settled {
                host.trace(area: "openvpn", event: "connect_failed", code: "network_protection_failed")
                return cleanUpFailedConnect(OpenVpnReply.error("network_protection_failed", stage: "network_settings"))
            }
            // Only publish after the request has won its cancellation race.
            host.updateUnroutedRanges(
                !arguments.protection.split.unroutedPrefixes(fullTunnel: arguments.fullTunnel).isEmpty)
            host.updateSession(owner: .openvpn, phase: .tunnel, engineRunning: true)
            followDomains(arguments, generation: generation)
            host.trace(area: "openvpn", event: "connect_succeeded", code: nil)
            return nil
        }

        let code = outcome.code.isEmpty ? "openvpn_connection_failed" : outcome.code
        var error = OpenVpnReply.error(code, stage: outcome.stage)
        if code == "network_protection_failed", let commitError = commitError {
            error = OpenVpnReply.error(commitError)
        }
        host.trace(area: "openvpn", event: "connect_failed", code: error.code)
        if outcome.attemptStarted {
            discardRejectedProfile(arguments, code: error.code)
            if code == "openvpn_stop_timeout" { retireGeneration() }
            lock.lock()
            diagnosticPhase = "unknown"
            lock.unlock()
            return cleanUpFailedConnect(error, stopTimedOut: code == "openvpn_stop_timeout")
        }
        return error
    }

    /// Only the refused activation is invalidated. A different, previously
    /// successful server may still be the recovery target.
    private func discardRejectedProfile(_ arguments: OpenVpnActivationArguments, code: String) {
        guard OpenVpnReply.isProfileRejection(code) else { return }
        lock.lock()
        reconnectState.reject(arguments, code: code)
        lock.unlock()
        provider?.restoreRecord.discardRejectedOpenVpn()
    }

    /// What Core did, for the diagnostic: the code of the attempt alone hides
    /// an earlier error and the stage it reached.
    private func recordAttempt(_ outcome: FZOpenVPNOutcome) {
        guard let attempt = outcome.attempt else { return }
        var fields: [(String, String)] = ["stage", "last_event", "first_error", "last_error",
                                          "failure_before_stop", "reconnects", "engine_connect_ms"]
            .compactMap { key in attempt[key].map { (key, $0) } }
        fields.append(("success", outcome.succeeded ? "1" : "0"))
        provider?.localTrace.record(area: "openvpn", event: "connection_attempt_snapshot", fields: fields)
    }

    /// The commit point (Windows PrepareProtection, run once the profile is
    /// valid and the previous Core session stopped, so that only the new one
    /// establishes with this Attempt): take the session from the WireGuard
    /// family, then arm the standby of the new options.
    private func commit(_ arguments: OpenVpnActivationArguments) -> TunnelError? {
        if let error = EngineHandoff.prepare(
            from: provider?.currentOwner ?? TunnelOwner.none, to: .openvpn, publish: host.updateSession,
            stop: {
                if let wireGuard = provider?.wireGuard, wireGuard.isEngineRunning {
                    wireGuard.stopForHandoff()
                }
                return true
            }, configure: {
                clearDomainRoutes()
                lock.lock()
                committedGeneration = nil
                attemptSerial &+= 1
                attempt = Attempt(arguments: arguments, serial: attemptSerial,
                                  holding: RoutePlanner.holdsUntilLookup(arguments.protection))
                diagnosticPhase = "tunnel_start"
                lock.unlock()
                options.current = arguments.protection
            }, armStandby: enterStandbyAndWait
        ) { return error }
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
    /// kept (the application stops a session without the kill switch).
    private func cleanUpFailedConnect(_ error: TunnelError, stopTimedOut: Bool = false) -> TunnelError {
        if !stopTimedOut, let code = stopCore() {
            log.error("openvpn stop_unconfirmed \(code, privacy: .public)")
        }
        clearDomainRoutes()
        host.updatePeerHealth(nil)
        host.updateSession(owner: .openvpn, phase: .standby, engineRunning: false)
        if let standby = enterStandbyAndWait() {
            if stopTimedOut { return error }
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
    /// `generation`: the names are asked through the packet bridge to the
    /// resolvers the tunnel carries.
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
                                                           generation: generation, timeoutMs: timeout) else { return nil }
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
            if !applied {
                self.log.error("openvpn domain_routes_apply_failed")
                self.host.trace(area: "openvpn", event: "domain_routes_failed", code: nil)
            }
            return applied
        }, deliver: { [weak self] packet in
            guard let self = self else { return }
            self.lock.lock()
            defer { self.lock.unlock() }
            guard self.committedGeneration == generation, self.clientStorage?.isConnected == true else { return }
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
                                                learned: domainRoutes?.prefixes ?? [], connecting: current.holding)
        if !current.committed {
            // Stops the standby drain before the packet bridge reads the utun.
            host.updateSession(owner: .openvpn, phase: .connecting, engineRunning: false)
        }
        // Core establishes again after each reconnection, normally with the
        // settings in force: the host then leaves them alone.
        let serial = current.serial
        host.applyNetworkSettings(routePlan, ifCurrent: { [weak self] in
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

    /// Core ended unexpectedly or refused a push, including during stop.
    /// Called on Core's worker before the next willStart.
    private func engineEnded(code: String, generation: UInt64) {
        // Of this session as long as it is the committed one: the next one
        // opens its own after its commit.
        let gate = domainRoutes?.gate
        lock.lock()
        if committedGeneration == generation {
            host.updatePeerHealth(false)
            let rejected = OpenVpnReply.isProfileRejection(code) ? attempt?.arguments : nil
            if let profile = rejected { reconnectState.reject(profile, code: code) }
            committedGeneration = nil
            attempt = nil
            tunnelDnsSource = nil
            // A connect still in its domain lookup replies with this code.
            pendingEnd = (code: code, generation: generation)
            diagnosticPhase = "cleanup"
            lock.unlock()
            // The profile is already ineligible. Only the disk cleanup is
            // deferred. A later unsuccessful attempt must not suppress it.
            if rejected != nil { scheduleRejectedRecordCleanup() }
            // As in stopEngine: a stop of the session can come meanwhile.
            let host = self.host
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                self?.handleUnexpectedEnd(code: code, generation: generation, gate: gate)
                withExtendedLifetime(host) {}
            }
            return
        }
        if reconnectState.rejectDuringReplacement(generation: generation, code: code) {
            lock.unlock()
            scheduleRejectedRecordCleanup()
            return
        }
        if let current = attempt, !current.committed, clientStorage?.generation == generation {
            // Before the controller's commit, cancellation or a stop timeout
            // can win the reply. The rejected activation is still unusable.
            pendingEnd = (code: code, generation: generation)
            if OpenVpnReply.isProfileRejection(code) {
                reconnectState.reject(current.arguments, code: code)
                lock.unlock()
                scheduleRejectedRecordCleanup()
                return
            }
        }
        lock.unlock()
    }

    private func scheduleRejectedRecordCleanup() {
        guard let provider = provider else { return }
        // A worker may outlast the provider's bounded shutdown wait. Keep
        // its cleanup alive. The file lease still excludes a later owner.
        provider.workQueue.async { [record = provider.restoreRecord] in
            record.discardRejectedOpenVpn()
        }
    }

    /// Whether a later commit, or a connect in progress, replaced the
    /// session of `generation`, which ended.
    private func isSuperseded(_ generation: UInt64) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return committedGeneration != nil || (attempt.map { !$0.committed } ?? false) ||
            (clientStorage?.generation ?? generation) != generation
    }

    private func handleUnexpectedEnd(code: String, generation: UInt64, gate: Int32?) {
        log.error("openvpn engine_stopped \(code, privacy: .public)")
        host.trace(area: "openvpn", event: "engine_stopped", code: code)
        if !isSuperseded(generation) {
            // A connection can begin from here on: only what belongs to the
            // ended session is touched.
            domainRoutes?.clear(ifGate: gate)
            // The application can reconnect after transient failures.
            host.engineDidStopUnexpectedly(owner: .openvpn, error: OpenVpnReply.error(code)) { [weak self] in
                guard let self = self else { return false }
                return !self.isSuperseded(generation)
            }
        }
        // Reclaims Core's worker; a newer attempt is never touched.
        if let failure = existingClient()?.stop(generation: generation) {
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

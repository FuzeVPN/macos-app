// SPDX-License-Identifier: MPL-2.0
//
// The application's side of the single packet tunnel session: the one
// NETunnelProviderManager ("FuzeVPN"), the protection settings saved in it,
// the session start with its first request, provider messages, status
// observation and the explicit release of the protection.
//
// Windows equivalent: the GUI side of the privileged broker (named pipe,
// broker start, runtime-absent policy). The serial operation queue below
// plays the role of the broker's request serialization (at most 64 queued
// requests, then `broker_busy`); status reads and `cancelConnect` never wait
// behind it.
//
// Protection mapping (DESIGN §2.5, wireguard-channel §14.4):
//   * kill switch: an on-demand Connect rule, enabled only once the session
//     runs and disabled (and saved) before every explicit stop, with
//     includeAllNetworks when no split policy is active, else enforceRoutes
//     and the extension's blocking standby (TunnelRoutingMode: excluded
//     routes are ignored under includeAllNetworks);
//   * without kill switch: enforceRoutes; a failed connect ends the session
//     unless IPv4-only keeps a standby (G-8);
//   * LAN option: fixed local-prefix exclusions applied by the extension,
//     never excludeLocalNetworks (see SessionPlan).
//
// A stop made outside the application (System Settings, the VPN menu,
// scutil, Remove Configuration, another VPN configuration enabled) is an
// explicit Disconnect: it is latched from definitive signals only
// (ExternalStop), reported as `stoppedOutsideApp` by
// networkProtectionStatus, and on-demand goes off.
//
// Threading: every member is used on the main queue, except
// `isSessionRunning`, `stoppedOutsideApp`, `send` and `uninstall`, which may
// be used from any thread. Completions run on the main queue.

import Foundation
import NetworkExtension
import os

// MARK: - Families, attempts and plans

/// Engine family of a channel.
enum TunnelFamily: String {
    case wireguard
    case openvpn

    func method(_ name: String) -> String {
        switch self {
        case .wireguard: return TunnelMethod.wireguard(name)
        case .openvpn: return TunnelMethod.openvpn(name)
        }
    }

    /// Owners whose protection this family's channel reports. A session
    /// without a declared owner is reported by the WireGuard channel, the
    /// default protection owner on Windows.
    func reports(_ owner: TunnelOwner) -> Bool {
        switch self {
        case .wireguard: return owner.isWireGuardFamily || owner == .none
        case .openvpn: return owner == .openvpn
        }
    }

    /// Owners whose protection this family's explicit disconnect releases.
    func releases(_ owner: TunnelOwner) -> Bool {
        reports(owner) || owner == .none
    }

    static func of(_ owner: TunnelOwner) -> TunnelFamily {
        owner == .openvpn ? .openvpn : .wireguard
    }
}

/// A prepare or connect-class call that `cancelConnect` can interrupt.
/// Main queue only.
final class ConnectAttempt {
    let family: TunnelFamily
    private(set) var isCancelled = false
    /// The request is being handled by the provider: cancelling it goes
    /// through the provider's own token (`<family>.cancelConnect`).
    var inProvider = false
    private var handlers: [() -> Void] = []

    init(family: TunnelFamily) {
        self.family = family
    }

    /// Runs `handler` when the attempt is cancelled locally (immediately if
    /// it already was).
    func onCancel(_ handler: @escaping () -> Void) {
        if isCancelled { handler() } else { handlers.append(handler) }
    }

    func cancel() {
        guard !isCancelled else { return }
        isCancelled = true
        let pending = handlers
        handlers = []
        pending.forEach { $0() }
    }
}

/// Manager-level settings derived from a request's protection options.
struct SessionPlan {
    var owner: TunnelOwner
    var protection: ProtectionOptions

    /// includeAllNetworks for a kill switch without a split policy,
    /// enforceRoutes otherwise: the extension expresses split tunnelling
    /// through routes (included ranges, or excluded ranges, LAN and domain
    /// addresses), which includeAllNetworks ignores.
    var routing: TunnelRoutingMode {
        TunnelRoutingMode(killSwitch: protection.killSwitch, splitActive: protection.split.isActive)
    }

    var includeAllNetworks: Bool { routing.includeAllNetworks }

    var enforceRoutes: Bool { routing.enforceRoutes }

    /// Always off: Apple's excludeLocalNetworks exempts whatever subnets the
    /// current network announces, which a hostile network can widen
    /// (TunnelCrack LocalNet). The LAN option excludes the fixed Windows
    /// local-prefix list instead (RoutePlanner), honoured under enforceRoutes.
    var excludeLocalNetworks: Bool { false }

    var onDemand: Bool { protection.killSwitch }

    /// Non-secret settings read by the extension for an on-demand start:
    /// {"owner": String, "version": Int, "protection": {killSwitch,
    /// dnsProtection, webRtcProtection, ipv4Only, allowLocalNetwork: Bool,
    /// and, when a split policy is active, the Dart argument keys
    /// splitTunnelMode, splitTunnelRoutes, splitTunnelDomains,
    /// splitTunnelLan}}. The protection map is decoded by the extension with
    /// the same reader as a request's arguments (DecodeProtectionOptions).
    var providerConfiguration: [String: Any] {
        let settings = protection.settings
        var protectionMap: [String: Any] = [
            "killSwitch": settings.killSwitch,
            "dnsProtection": settings.dnsProtection,
            "webRtcProtection": settings.webRtcProtection,
            "ipv4Only": settings.ipv4Only,
            "allowLocalNetwork": settings.allowLocalNetwork,
        ]
        let split = protection.split
        if split.isActive {
            protectionMap["splitTunnelMode"] = split.mode.rawValue
            protectionMap["splitTunnelRoutes"] = split.prefixes.map { $0.text }
            protectionMap["splitTunnelDomains"] = split.domains
            protectionMap["splitTunnelLan"] = split.allowLan
        }
        return [
            TunnelIPC.configurationOwnerKey: owner.rawValue,
            TunnelIPC.configurationProtectionKey: protectionMap,
            TunnelIPC.configurationVersionKey: TunnelIPC.version,
        ]
    }
}

/// A connect-class request: the session it needs and the provider message.
struct ConnectRequest {
    var plan: SessionPlan
    /// Prepare-class request used to start the session when none runs. It
    /// never carries a secret (start options are not wiped).
    var prepare: TunnelRequest
    var method: String
    var arguments: JSONValue
    var secret: JSONValue?
}

/// Whether a session that ended, or a start that failed, without a request
/// of this application was a stop made outside it. `error` is
/// fetchLastDisconnectError: the provider's refusal of a start after a
/// release is definitive, wrapped by NetworkExtension or not; any other
/// error is a failure, not a stop. A refusal never brings a session up, so
/// one read when a session that was up ends (`endedRunning`: a crash, an
/// update of the extension) is an earlier refusal returned again, not this
/// stop; on-demand's attempts that follow are read on their own. A session
/// that was up and ended without an error was stopped by the user, unless
/// on-demand restarts it (kill switch): the provider then decides at the
/// restart, and its refusal is what latches, so a missing error never turns
/// protection off.
enum ExternalStop {
    static func latches(error: Error?, endedRunning: Bool, restartsOnDemand: Bool) -> Bool {
        guard let error = error else { return endedRunning && !restartsOnDemand }
        return !endedRunning && TunnelError(systemError: error)?.code == RestorePolicy.stoppedOutsideApp
    }

    /// Whether the last disconnect error, read before an automatic resume
    /// starts a new session (admitNewSession), is the provider's refusal of
    /// a start, as `latches` reads it: one read when a session that was up
    /// ended since the last start seen (an update of the extension, a wake)
    /// is an earlier refusal returned again, which never holds up a resume.
    static func refusesResume(error: Error?, endedRunning: Bool) -> Bool {
        !endedRunning && TunnelError(systemError: error)?.code == RestorePolicy.stoppedOutsideApp
    }

    enum Handling: Equatable {
        case latchNow
        /// When the operation ends, unless a session is up again.
        case latchAfterOperation
        case ignore
    }

    /// A stop made outside the application (configuration removed or
    /// disabled, on-demand turned off, the provider's refusal of a start, a
    /// clean stop) seen while `operation` runs (nil: none). The user's
    /// prepare or connect supersedes it. An automatic resume sees it at
    /// once, so that it starts no session over it.
    static func handling(during operation: TunnelOperationKind?) -> Handling {
        switch operation {
        case nil, .automaticResume?: return .latchNow
        case .userRequest?: return .ignore
        case .other?: return .latchAfterOperation
        }
    }
}

/// What runs on the application's operation queue, for the stops made
/// outside the application (ExternalStop.handling).
enum TunnelOperationKind {
    /// Anything else: a reconnect, a disconnect, a provider message.
    case other
    /// A prepare or connect of the user.
    case userRequest
    /// A prepare or connect that resumes the session by itself
    /// (`automaticResume`).
    case automaticResume
}

// MARK: - Controller

final class TunnelController {
    static let shared = TunnelController()

    /// Bundle identifier of the packet tunnel extension (Info.plist
    /// `FuzeTunnelBundleIdentifier`, else "<app id>.tunnel").
    static let providerBundleIdentifier: String = {
        if let value = Bundle.main.object(forInfoDictionaryKey: "FuzeTunnelBundleIdentifier") as? String,
           !value.isEmpty, !value.contains("$(") {
            return value
        }
        return (Bundle.main.bundleIdentifier ?? "com.fuzevpn.mac") + ".tunnel"
    }()

    enum Timeout {
        /// prepare*, connect*, reconnect, importAndConnect.
        static let connect: TimeInterval = 80
        /// session.status.
        static let status: TimeInterval = 1.5
        /// <family>.cancelConnect (below the 3 s Dart timeout).
        static let cancel: TimeInterval = 2.5
        /// trafficStatistics.
        static let traffic: TimeInterval = 1.5
        /// disconnect, suspendForMigration, deleteProfile messages.
        static let control: TimeInterval = 30
        /// wireguard.resolveApiAddresses (provider DNS deadline is 6 s).
        static let resolve: TimeInterval = 8
        /// Session start until `.connected`, and explicit stop until
        /// `.disconnected`.
        static let sessionStart: TimeInterval = 20
        static let sessionStop: TimeInterval = 20
        /// Session end after a failed connect (G-8).
        static let failedConnectStop: TimeInterval = 5
    }

    static let maximumQueuedOperations = 64
    static let configurationDescription = "FuzeVPN"
    /// Status notifications of an application stop may arrive this long
    /// after its wait settled.
    static let appStopGrace: TimeInterval = 1

    typealias QueuedOperation = (_ done: @escaping () -> Void) -> Void

    private enum WaitDecision {
        case pending
        case satisfied
        case failed
    }

    private enum WaitOutcome {
        case satisfied
        case failed
        case timedOut
        case cancelled
    }

    private let log = Logger(subsystem: "com.fuzevpn.mac", category: "tunnel")

    // Main-queue state.
    private var manager: NETunnelProviderManager?
    private var managerLoaded = false
    private var managerSaved = false
    private var reloadAfterOperation = false
    private var started = false
    private var pollers: [UUID: () -> Bool] = [:]
    private var operations: [QueuedOperation] = []
    private var operationRunning = false
    private var attempts: [ConnectAttempt] = []
    private var observers: [NSObjectProtocol] = []
    /// Stops this application asked for, until their notifications passed.
    private var appStops = 0
    /// Status at the last status notification (nil until the configuration
    /// is first read).
    private var notifiedStatus: NEVPNStatus?
    /// The session reached .connected since it last ended.
    private var notifiedUp = false
    /// The last .disconnected notification ended a session that was up, and
    /// no start was seen since (admitNewSession).
    private var lastEndEndedRunning = false
    private var onDemandDisablePending = false
    /// What the running operation is (ExternalStop.handling).
    private var operationKind = TunnelOperationKind.other
    /// A stop made outside the application seen during the running
    /// operation, decided when it ends.
    private var deferredExternalStop: String?
    /// fetchLastDisconnectError reads of observeExternalStop under way.
    private var refusalChecks = 0
    /// Since the running automatic resume was admitted, a start or a stop
    /// made outside it was seen (admitNewSession).
    private var outsideChangeSeen = false
    /// The system extension was activated when the running operation began:
    /// that operation's activation request then replaced nothing.
    private var extensionActivatedBeforeOperation = false

    // Last observed status, readable from any thread.
    private let statusLock = NSLock()
    private var lockedStatus: NEVPNStatus = .invalid
    /// A stop made outside the application ended the last session. Cleared
    /// when a session comes up and by a prepare or connect of the user.
    private var stoppedOutsideAppLatched = false

    private init() {
        let center = NotificationCenter.default
        observers.append(center.addObserver(
            forName: .NEVPNStatusDidChange, object: nil, queue: .main
        ) { [weak self] _ in
            self?.statusDidChange()
        })
        observers.append(center.addObserver(
            forName: .NEVPNConfigurationChange, object: nil, queue: .main
        ) { [weak self] _ in
            self?.configurationDidChange()
        })
    }

    // MARK: Public API

    /// Called by the channel registrations at launch: asks for the system
    /// extension activation and loads the configuration so that status
    /// reads answer at once.
    func start() {
        onMain {
            guard !self.started else { return }
            self.started = true
            SystemExtensionActivator.shared.activate { error in
                if let error = error {
                    self.log.error("extension activation: \(error.code, privacy: .public)")
                }
            }
            self.loadManager(create: false) { _ in }
        }
    }

    /// True when a session exists (status not .invalid/.disconnected).
    var isSessionRunning: Bool {
        statusLock.lock()
        defer { statusLock.unlock() }
        return TunnelController.isRunning(lockedStatus)
    }

    /// A stop made outside the application ended the last session (System
    /// Settings, the VPN menu, scutil, Remove Configuration). Any thread.
    var stoppedOutsideApp: Bool {
        statusLock.lock()
        defer { statusLock.unlock() }
        return stoppedOutsideAppLatched
    }

    /// Sends a request to the running session. Completes with
    /// .failure(TunnelError("broker_unavailable", details: stage provider_message))
    /// when no session is running (never starts one).
    func send(
        method: String,
        args: JSONValue?,
        secret: JSONValue?,
        timeout: TimeInterval,
        completion: @escaping (Result<JSONValue, TunnelError>) -> Void
    ) {
        onMain {
            self.withManager { manager in
                guard let manager = manager,
                      TunnelController.isRunning(manager.connection.status),
                      let session = manager.connection as? NETunnelProviderSession else {
                    completion(.failure(TunnelError.stage("broker_unavailable", "provider_message")))
                    return
                }
                self.sendMessage(
                    session, method: method, args: args, secret: secret,
                    timeout: timeout, completion: completion
                )
            }
        }
    }

    /// Disables on-demand, stops the session, removes the configuration and
    /// asks for the system extension deactivation.
    func uninstall(completion: @escaping (TunnelError?) -> Void) {
        onMain {
            let accepted = self.enqueue { done in
                self.performUninstall { error in
                    completion(error)
                    done()
                }
            }
            if !accepted { completion(TunnelError("broker_busy")) }
        }
    }

    // MARK: Operation queue

    /// Runs `operation` after every operation queued before it. Returns
    /// false (the caller answers `broker_busy`) when 64 are already waiting.
    func enqueue(_ operation: @escaping QueuedOperation) -> Bool {
        dispatchPrecondition(condition: .onQueue(.main))
        guard operations.count < TunnelController.maximumQueuedOperations else { return false }
        operations.append(operation)
        runNextOperation()
        return true
    }

    private func runNextOperation() {
        guard !operationRunning else { return }
        guard !operations.isEmpty else {
            if reloadAfterOperation {
                reloadAfterOperation = false
                loadManager(create: false) { _ in }
            }
            return
        }
        operationRunning = true
        operationKind = .other
        extensionActivatedBeforeOperation = SystemExtensionActivator.shared.state == .activated
        let operation = operations.removeFirst()
        var finished = false
        operation { [weak self] in
            DispatchQueue.main.async {
                guard let self = self, !finished else { return }
                finished = true
                self.operationRunning = false
                self.latchDeferredExternalStop()
                self.runNextOperation()
            }
        }
    }

    // MARK: Cancellation

    func beginAttempt(_ family: TunnelFamily) -> ConnectAttempt {
        let attempt = ConnectAttempt(family: family)
        attempts.append(attempt)
        return attempt
    }

    func endAttempt(_ attempt: ConnectAttempt) {
        attempts.removeAll { $0 === attempt }
    }

    /// `cancelConnect`: cancels this family's attempts that are queued or in
    /// a local step (system extension, configuration save, session start)
    /// and asks the provider to cancel the one it is handling. Completes
    /// with whether anything was cancelled; never fails.
    func cancelConnect(family: TunnelFamily, completion: @escaping (Bool) -> Void) {
        var cancelledLocally = false
        var inProvider = false
        for attempt in attempts where attempt.family == family && !attempt.isCancelled {
            if attempt.inProvider {
                inProvider = true
            } else {
                attempt.cancel()
                cancelledLocally = true
            }
        }
        runPollers()
        guard inProvider else {
            completion(cancelledLocally)
            return
        }
        send(method: family.method("cancelConnect"), args: nil, secret: nil, timeout: Timeout.cancel) { result in
            var cancelledByProvider = false
            if case .success(let value) = result, value["cancelled"]?.boolValue == true {
                cancelledByProvider = true
            }
            completion(cancelledLocally || cancelledByProvider)
        }
    }

    // MARK: Session preparation and connection

    /// Makes sure a session runs with the manager settings of `plan`.
    /// Completes with true when the session was started now with `prepare`
    /// as its first request (the prepare has then been executed), false when
    /// it was already running (nothing was sent). An automatic resume may be
    /// refused before a new session starts (admitNewSession).
    func ensureSession(
        plan: SessionPlan,
        prepare: TunnelRequest,
        attempt: ConnectAttempt,
        completion: @escaping (Result<Bool, TunnelError>) -> Void
    ) {
        SystemExtensionActivator.shared.activate { error in
            if let error = error {
                completion(.failure(error))
                return
            }
            guard !attempt.isCancelled else {
                completion(.failure(TunnelError("connection_cancelled")))
                return
            }
            self.loadManager(create: true) { result in
                switch result {
                case .failure(let error):
                    completion(.failure(error))
                case .success(let loaded):
                    guard let manager = loaded else {
                        completion(.failure(TunnelError.stage("network_protection_failed", "vpn_configuration")))
                        return
                    }
                    self.settle(manager, attempt: attempt) { outcome in
                        switch outcome {
                        case .cancelled:
                            completion(.failure(TunnelError("connection_cancelled")))
                        case .timedOut, .failed:
                            completion(.failure(TunnelError.stage("network_protection_failed", "session_start")))
                        case .satisfied:
                            if TunnelController.isRunning(manager.connection.status) {
                                self.updateRunningSession(
                                    manager, plan: plan, prepare: prepare,
                                    attempt: attempt, completion: completion
                                )
                            } else {
                                self.admitNewSession(manager) { refusal in
                                    if let refusal = refusal {
                                        completion(.failure(refusal))
                                        return
                                    }
                                    self.startNewSession(
                                        manager, plan: plan, prepare: prepare,
                                        attempt: attempt, completion: completion
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /// Admission of a prepare* or connect-class request, at the start of its
    /// operation, once the refusal reads under way have answered. One of
    /// the user clears the stop made outside the application. An automatic
    /// resume (`automaticResume`) never undoes that stop: it is refused with
    /// `connection_cancelled` while the stop is latched, and checked again
    /// before it would start a new session (admitNewSession).
    func admitRequest(automaticResume: Bool, completion: @escaping (TunnelError?) -> Void) {
        guard automaticResume else {
            operationKind = .userRequest
            clearStoppedOutsideApp()
            completion(nil)
            return
        }
        operationKind = .automaticResume
        // A start or a stop under way, or a refusal being read, is checked
        // again before a new session starts.
        outsideChangeSeen = TunnelController.isRunning(vpnStatus) || refusalChecks > 0
        afterRefusalChecks {
            guard !self.stoppedOutsideApp else {
                self.log.info("automatic resume refused: stopped outside the application")
                completion(TunnelError("connection_cancelled"))
                return
            }
            completion(nil)
        }
    }

    /// Before a new session starts. An automatic resume never starts one
    /// over a stop made outside the application, including one that came
    /// while it waited: when it saw a start or a stop made outside it (an
    /// on-demand attempt that the provider may have refused), the last
    /// disconnect error is read first, and trusted as observeExternalStop
    /// trusts it (ExternalStop.refusesResume). Without that, an old error
    /// never holds up a resume. Nor does it enable a configuration disabled
    /// outside the application (another VPN configuration was enabled),
    /// which would disable that one: only the user's request does.
    private func admitNewSession(
        _ manager: NETunnelProviderManager,
        completion: @escaping (TunnelError?) -> Void
    ) {
        guard operationRunning && operationKind == .automaticResume else {
            completion(nil)
            return
        }
        let refuse: () -> Void = {
            self.log.info("automatic resume refused: stopped outside the application")
            completion(TunnelError("connection_cancelled"))
        }
        guard !stoppedOutsideApp, !(managerSaved && !manager.isEnabled) else {
            refuse()
            return
        }
        guard outsideChangeSeen || refusalChecks > 0, manager.connection.status == .disconnected else {
            completion(nil)
            return
        }
        // A session that was up ended since the last start seen: its end
        // is not handled yet (notifiedUp), or it is the last one handled.
        let endedRunning = notifiedUp || lastEndEndedRunning
        manager.connection.fetchLastDisconnectError { error in
            DispatchQueue.main.async {
                let refused = ExternalStop.refusesResume(error: error, endedRunning: endedRunning)
                if refused { self.noteExternalStop(RestorePolicy.stoppedOutsideApp) }
                if refused || self.stoppedOutsideApp {
                    refuse()
                } else {
                    completion(nil)
                }
            }
        }
    }

    /// Runs `body` once the refusal reads of observeExternalStop under way
    /// have answered, or after Timeout.status.
    private func afterRefusalChecks(_ body: @escaping () -> Void) {
        let startedAt = Date()
        var finished = false
        poll {
            if finished { return true }
            guard self.refusalChecks > 0, Date().timeIntervalSince(startedAt) < Timeout.status else {
                finished = true
                body()
                return true
            }
            return false
        }
    }

    /// prepare*: ensures the session, then sends the prepare request when
    /// the session was already running.
    func prepare(
        plan: SessionPlan,
        request: TunnelRequest,
        attempt: ConnectAttempt,
        completion: @escaping (Result<JSONValue, TunnelError>) -> Void
    ) {
        ensureSession(plan: plan, prepare: request, attempt: attempt) { result in
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(true):
                completion(.success(.null))
            case .success(false):
                guard !attempt.isCancelled else {
                    completion(.failure(TunnelError("connection_cancelled")))
                    return
                }
                attempt.inProvider = true
                self.send(
                    method: request.method, args: request.args, secret: nil,
                    timeout: Timeout.connect
                ) { reply in
                    attempt.inProvider = false
                    completion(reply)
                }
            }
        }
    }

    /// connect, connectStealth, connectAmneziaWg, importAndConnect, once
    /// admitted (admitRequest): one of the user clears the stop made outside
    /// the application, an automatic resume never undoes it.
    func connect(
        _ request: ConnectRequest,
        automaticResume: Bool,
        attempt: ConnectAttempt,
        completion: @escaping (Result<JSONValue, TunnelError>) -> Void
    ) {
        admitRequest(automaticResume: automaticResume) { refusal in
            if let refusal = refusal {
                completion(.failure(refusal))
            } else {
                self.connectAdmitted(request, attempt: attempt, completion: completion)
            }
        }
    }

    private func connectAdmitted(
        _ request: ConnectRequest,
        attempt: ConnectAttempt,
        completion: @escaping (Result<JSONValue, TunnelError>) -> Void
    ) {
        let retains = request.plan.protection.retainsProtectionAfterFailure
        ensureSession(plan: request.plan, prepare: request.prepare, attempt: attempt) { result in
            switch result {
            case .failure(let error):
                self.endFailedConnect(error, retainsProtection: retains, startedNow: true, completion: completion)
            case .success(let startedNow):
                guard !attempt.isCancelled else {
                    self.endFailedConnect(
                        TunnelError("connection_cancelled"), retainsProtection: retains,
                        startedNow: startedNow, completion: completion
                    )
                    return
                }
                attempt.inProvider = true
                self.send(
                    method: request.method, args: request.arguments, secret: request.secret,
                    timeout: Timeout.connect
                ) { reply in
                    attempt.inProvider = false
                    switch reply {
                    case .success(let value):
                        completion(.success(value))
                    case .failure(let error):
                        self.endFailedConnect(
                            error, retainsProtection: retains,
                            startedNow: startedNow, completion: completion
                        )
                    }
                }
            }
        }
    }

    /// reconnect: only into a session that already runs (never starts one).
    /// Answers false when there is none.
    func reconnect(
        family: TunnelFamily,
        arguments: JSONValue,
        secret: JSONValue?,
        ipv4Only: Bool?,
        requiresConnectedStatus: Bool,
        attempt: ConnectAttempt,
        completion: @escaping (Result<JSONValue, TunnelError>) -> Void
    ) {
        withManager { manager in
            guard let manager = manager else {
                completion(.success(.bool(false)))
                return
            }
            let status = manager.connection.status
            let available = requiresConnectedStatus ? status == .connected : TunnelController.isRunning(status)
            guard available else {
                completion(.success(.bool(false)))
                return
            }
            let saved = self.savedProtection ?? TunnelProtectionSettings.failClosed
            let retains = saved.killSwitch || (ipv4Only ?? saved.ipv4Only)
            guard !attempt.isCancelled else {
                completion(.failure(TunnelError("connection_cancelled")))
                return
            }
            attempt.inProvider = true
            self.send(
                method: family.method("reconnect"), args: arguments, secret: secret,
                timeout: Timeout.connect
            ) { reply in
                attempt.inProvider = false
                switch reply {
                case .success(let value):
                    guard value.boolValue != nil else {
                        completion(.failure(TunnelError("broker_protocol_error")))
                        return
                    }
                    completion(.success(value))
                case .failure(let error):
                    self.endFailedConnect(error, retainsProtection: retains, startedNow: false, completion: completion)
                }
            }
        }
    }

    /// G-8: a failed connect without kill switch nor IPv4-only ends the
    /// session, because macOS has no non-blocking "prepared" protection to
    /// keep. Not applied to transport failures (the provider may still be
    /// handling the request), to `tunnel_active` on a session this request
    /// did not start (another engine owns it), or while on-demand would
    /// restart the session.
    func endFailedConnect(
        _ error: TunnelError,
        retainsProtection: Bool,
        startedNow: Bool,
        completion: @escaping (Result<JSONValue, TunnelError>) -> Void
    ) {
        let transport = error.code.hasPrefix("broker_")
        guard !retainsProtection, !transport, startedNow || error.code != "tunnel_active",
              let manager = manager, TunnelController.isRunning(manager.connection.status),
              !manager.isOnDemandEnabled else {
            completion(.failure(error))
            return
        }
        log.info("ending the session after a failed connect: \(error.code, privacy: .public)")
        stopSession(manager, timeout: Timeout.failedConnectStop) { _ in
            completion(.failure(error))
        }
    }

    // MARK: Explicit stop

    /// Explicit disconnect of `family`: disables on-demand and saves the
    /// release marker (first, so that the stop is not followed by an
    /// automatic restart), sends `<family>.disconnect`, stops the session
    /// and waits for it to end. A session owned by the other family is left
    /// untouched.
    func disconnect(
        family: TunnelFamily,
        stopTimeoutCode: String,
        completion: @escaping (TunnelError?) -> Void
    ) {
        loadManager(create: false) { result in
            switch result {
            case .failure(let error):
                completion(error)
            case .success(nil):
                completion(nil)
            case .success(let loaded?):
                self.currentOwner(loaded) { owner in
                    if let owner = owner, !family.releases(owner) {
                        completion(nil)
                        return
                    }
                    let release: () -> Void = {
                        guard TunnelController.isRunning(loaded.connection.status) else {
                            completion(nil)
                            return
                        }
                        self.send(
                            method: family.method("disconnect"), args: nil, secret: nil,
                            timeout: Timeout.control
                        ) { reply in
                            if case .failure(let error) = reply {
                                self.log.error("disconnect message: \(error.code, privacy: .public)")
                            }
                            self.stopSession(loaded, timeout: Timeout.sessionStop) { stopped in
                                completion(stopped ? nil : TunnelError(stopTimeoutCode))
                            }
                        }
                    }
                    guard loaded.isOnDemandEnabled else {
                        // On-demand is already off. The marker is still
                        // saved, so that the provider releases even when no
                        // session runs or the disconnect message fails; its
                        // failure does not hold up the stop.
                        if TunnelController.isMarkedReleased(loaded) {
                            release()
                            return
                        }
                        self.saveConfiguration(
                            loaded, stage: "on_demand_disable",
                            configure: { TunnelController.markReleased($0) }
                        ) { error in
                            if let error = error {
                                self.log.error("release marker: \(error.code, privacy: .public)")
                            }
                            release()
                        }
                        return
                    }
                    // Saved with the release marker: the provider refuses a
                    // start without the application until the next prepare
                    // or connect saves the configuration again.
                    self.saveConfiguration(
                        loaded, stage: "on_demand_disable",
                        configure: {
                            $0.isOnDemandEnabled = false
                            TunnelController.markReleased($0)
                        }
                    ) { error in
                        if let error = error {
                            completion(error)
                        } else {
                            release()
                        }
                    }
                }
            }
        }
    }

    /// suspendForMigration: stops the engine and keeps the session (no
    /// session: nothing to do).
    func suspendForMigration(family: TunnelFamily, completion: @escaping (TunnelError?) -> Void) {
        withManager { manager in
            guard let manager = manager, TunnelController.isRunning(manager.connection.status) else {
                completion(nil)
                return
            }
            self.send(
                method: family.method("suspendForMigration"), args: nil, secret: nil,
                timeout: Timeout.control
            ) { reply in
                if case .failure(let error) = reply { completion(error) } else { completion(nil) }
            }
        }
    }

    // MARK: Status

    /// Status of the configuration's connection (main queue).
    var vpnStatus: NEVPNStatus { manager?.connection.status ?? .invalid }

    /// Status of the configuration's connection, loading the configuration
    /// first when it has not been read yet.
    func currentStatus(completion: @escaping (NEVPNStatus) -> Void) {
        withManager { manager in
            completion(manager?.connection.status ?? .invalid)
        }
    }

    var isOnDemandEnabled: Bool { manager?.isOnDemandEnabled ?? false }

    private var savedProviderConfiguration: [String: Any]? {
        (manager?.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
    }

    /// Owner saved with the configuration (last prepare or connect).
    var savedOwner: TunnelOwner? {
        guard let raw = savedProviderConfiguration?[TunnelIPC.configurationOwnerKey] as? String else {
            return nil
        }
        return TunnelOwner(rawValue: raw)
    }

    /// Protection saved with the configuration.
    var savedProtection: TunnelProtectionSettings? {
        guard let values = savedProviderConfiguration?[TunnelIPC.configurationProtectionKey] as? [String: Any] else {
            return nil
        }
        return TunnelProtectionSettings(
            killSwitch: values["killSwitch"] as? Bool ?? true,
            dnsProtection: values["dnsProtection"] as? Bool ?? true,
            webRtcProtection: values["webRtcProtection"] as? Bool ?? true,
            ipv4Only: values["ipv4Only"] as? Bool ?? false,
            allowLocalNetwork: values["allowLocalNetwork"] as? Bool ?? false
        )
    }

    /// includeAllNetworks of the saved configuration: what the system
    /// actually enforces outside the provider.
    var savedIncludeAllNetworks: Bool {
        (manager?.protocolConfiguration as? NETunnelProviderProtocol)?.includeAllNetworks ?? false
    }

    /// Whether the running session blocks traffic while it is not tunnelled:
    /// includeAllNetworks, or the kill switch of a split policy
    /// (enforceRoutes), whose standby still claims the default routes and
    /// DNS (RoutePlanner).
    var savedKillSwitch: Bool {
        savedIncludeAllNetworks || (savedProtection?.killSwitch ?? false)
    }

    /// session.status of the running provider.
    func sessionStatus(
        timeout: TimeInterval = Timeout.status,
        completion: @escaping (Result<TunnelSessionStatus, TunnelError>) -> Void
    ) {
        send(method: TunnelMethod.sessionStatus, args: nil, secret: nil, timeout: timeout) { result in
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let value):
                guard let data = try? JSONEncoder().encode(value),
                      let status = try? JSONDecoder().decode(TunnelSessionStatus.self, from: data) else {
                    completion(.failure(TunnelError("broker_protocol_error")))
                    return
                }
                completion(.success(status))
            }
        }
    }

    /// Whether a running session's engine belongs to `family` and runs.
    /// No session: false. A status read failure: nil (unknown).
    func engineRunning(
        where predicate: @escaping (TunnelSessionStatus) -> Bool,
        completion: @escaping (Bool?) -> Void
    ) {
        withManager { manager in
            guard let manager = manager, TunnelController.isRunning(manager.connection.status) else {
                completion(false)
                return
            }
            self.sessionStatus { result in
                switch result {
                case .success(let status): completion(predicate(status))
                case .failure: completion(nil)
                }
            }
        }
    }

    /// networkProtectionStatus per wireguard-channel §14.10, filtered by the
    /// channel's family. Never fails and never reports a tunnel it cannot
    /// confirm. `stoppedOutsideApp` (macOS only) is true while no session
    /// runs after a stop made outside the application, and while the
    /// system's own restart attempt of such a session is being refused;
    /// false whenever a session runs.
    func networkProtectionStatus(family: TunnelFamily, completion: @escaping ([String: JSONValue]) -> Void) {
        let inactive: [String: JSONValue] = [
            "active": .bool(false),
            "killSwitch": .bool(false),
            "phase": .string("inactive"),
            "ownedByAnotherUser": .bool(false),
            "runtimeAbsent": .bool(false),
            "stoppedOutsideApp": .bool(false),
        ]
        let stopped: () -> [String: JSONValue] = {
            var reply = inactive
            reply["stoppedOutsideApp"] = .bool(self.stoppedOutsideApp)
            return reply
        }
        withManager { manager in
            guard let manager = manager, TunnelController.isRunning(manager.connection.status) else {
                completion(stopped())
                return
            }
            if manager.connection.status == .connecting && !self.operationRunning && self.stoppedOutsideApp {
                // On-demand trying again: the provider refuses it.
                completion(stopped())
                return
            }
            self.sessionStatus { result in
                let status = manager.connection.status
                guard TunnelController.isRunning(status) else {
                    completion(stopped())
                    return
                }
                var reply = inactive
                reply["active"] = .bool(true)
                reply["killSwitch"] = .bool(self.savedKillSwitch)
                switch result {
                case .success(let session):
                    guard family.reports(session.owner) else {
                        completion(inactive)
                        return
                    }
                    let tunnel = status == .connected && session.phase == .tunnel
                    reply["phase"] = .string(tunnel ? "tunnel" : "prepared")
                case .failure:
                    guard family.reports(self.savedOwner ?? TunnelOwner.none) else {
                        completion(inactive)
                        return
                    }
                    reply["phase"] = .string("prepared")
                }
                completion(reply)
            }
        }
    }

    /// isConnected: a verified tunnel of the family (phase tunnel, engine
    /// running, healthy peer). A status read failure is
    /// `runtime_status_unavailable`, which Dart counts as a failure, not a
    /// drop.
    func isConnected(family: TunnelFamily, completion: @escaping (Result<Bool, TunnelError>) -> Void) {
        withManager { manager in
            guard let manager = manager, manager.connection.status == .connected else {
                completion(.success(false))
                return
            }
            self.sessionStatus { result in
                switch result {
                case .failure:
                    completion(.failure(TunnelError("runtime_status_unavailable")))
                case .success(let status):
                    let tunnel = status.phase == .tunnel && status.engineRunning
                    switch family {
                    case .wireguard:
                        completion(.success(tunnel && status.owner.isWireGuardFamily && status.peerHealthy == true))
                    case .openvpn:
                        completion(.success(tunnel && status.owner == .openvpn && status.peerHealthy != false))
                    }
                }
            }
        }
    }

    /// trafficStatistics: {received, sent} from the provider, or null.
    func trafficStatistics(
        family: TunnelFamily,
        allowsReasserting: Bool,
        completion: @escaping (JSONValue) -> Void
    ) {
        withManager { manager in
            let status = manager?.connection.status ?? .invalid
            let owner = self.savedOwner ?? TunnelOwner.none
            let owned = family == .openvpn ? owner == .openvpn : owner.isWireGuardFamily
            guard owned, status == .connected || (allowsReasserting && status == .reasserting) else {
                completion(.null)
                return
            }
            self.send(
                method: family.method("trafficStatistics"), args: nil, secret: nil,
                timeout: Timeout.traffic
            ) { result in
                guard case .success(let value) = result,
                      let received = value["received"]?.intValue, received >= 0,
                      let sent = value["sent"]?.intValue, sent >= 0 else {
                    completion(.null)
                    return
                }
                completion(.object(["received": .int(received), "sent": .int(sent)]))
            }
        }
    }

    /// Owner of the session: session.status when it runs, else the saved
    /// configuration.
    private func currentOwner(_ manager: NETunnelProviderManager, completion: @escaping (TunnelOwner?) -> Void) {
        guard TunnelController.isRunning(manager.connection.status) else {
            completion(savedOwner)
            return
        }
        sessionStatus { result in
            if case .success(let status) = result {
                completion(status.owner)
            } else {
                completion(self.savedOwner)
            }
        }
    }

    /// Diagnostic state for the diagnostics channel (no addresses, no keys).
    func diagnosticSnapshot() -> [String: JSONValue] {
        dispatchPrecondition(condition: .onQueue(.main))
        var result: [String: JSONValue] = [
            "configured": .bool(manager != nil && managerSaved),
            "status": .string(TunnelController.statusName(vpnStatus)),
            "onDemand": .bool(isOnDemandEnabled),
            "includeAllNetworks": .bool(savedIncludeAllNetworks),
            "queuedOperations": .int(Int64(operations.count)),
            "operationRunning": .bool(operationRunning),
            "stoppedOutsideApp": .bool(stoppedOutsideApp),
            "systemExtension": .object(SystemExtensionActivator.shared.diagnosticState),
        ]
        if let owner = savedOwner { result["owner"] = .string(owner.rawValue) }
        return result
    }

    static func isRunning(_ status: NEVPNStatus) -> Bool {
        switch status {
        case .invalid, .disconnected: return false
        default: return true
        }
    }

    static func statusName(_ status: NEVPNStatus) -> String {
        switch status {
        case .invalid: return "invalid"
        case .disconnected: return "disconnected"
        case .connecting: return "connecting"
        case .connected: return "connected"
        case .reasserting: return "reasserting"
        case .disconnecting: return "disconnecting"
        @unknown default: return "unknown"
        }
    }

    // MARK: Notifications

    private func statusDidChange() {
        if manager == nil && started && !managerLoaded {
            loadManager(create: false) { _ in }
            return
        }
        refreshStatus()
        observeExternalStop()
    }

    /// A session that ends, or a start that the provider refuses, without a
    /// request of this application (ExternalStop). Every .disconnected
    /// notification reads the last disconnect error: a refused start can go
    /// from connecting to disconnected before its first notification is
    /// handled, so no edge is required for the provider's refusal, but one
    /// read when a session that was up ends is not trusted (ExternalStop).
    /// For the same reason, a .connecting read ends a session that was up:
    /// the notification of its end may have read a later status.
    /// A clean stop needs a session that was up and is decided like the
    /// other stops by the running operation (noteExternalStop), unless the
    /// system extension may have been replaced meanwhile (an update also
    /// stops the session cleanly). Never while this application stops the
    /// session, or while the user session ends or is switched out (logout,
    /// restart, shutdown, fast user switch: the protection comes back
    /// afterwards). Not on .invalid: a removed configuration is seen by
    /// loadManager.
    private func observeExternalStop() {
        let status = vpnStatus
        let endedRunning = notifiedUp
        notifiedStatus = status
        switch status {
        case .connected, .reasserting:
            notifiedUp = true
        case .connecting:
            notifiedUp = false
            lastEndEndedRunning = false
        case .disconnected:
            notifiedUp = false
            lastEndEndedRunning = endedRunning
        case .invalid:
            notifiedUp = false
        default:
            break
        }
        if operationRunning && operationKind == .automaticResume { outsideChangeSeen = true }
        if !TunnelController.isRunning(status) { disableOnDemandAfterExternalStop() }
        guard status == .disconnected, let manager = manager, mayObserveExternalStop else { return }
        // A disabled configuration is not restarted on demand.
        let restarts = manager.isOnDemandEnabled && manager.isEnabled
        // Once activated, the extension is not replaced again; an operation
        // that began before that may have replaced it.
        let extensionKept = SystemExtensionActivator.shared.state == .activated &&
            (!operationRunning || extensionActivatedBeforeOperation)
        refusalChecks += 1
        manager.connection.fetchLastDisconnectError { error in
            DispatchQueue.main.async {
                self.refusalChecks -= 1
                guard ExternalStop.latches(error: error, endedRunning: endedRunning, restartsOnDemand: restarts) else {
                    return
                }
                if error == nil {
                    guard extensionKept, !TunnelController.isRunning(self.vpnStatus),
                          SystemExtensionActivator.shared.state == .activated else { return }
                    self.noteExternalStop("user_stop")
                } else if self.vpnStatus != .connected && self.vpnStatus != .reasserting {
                    // Definitive, even while on-demand already tries again.
                    self.noteExternalStop(RestorePolicy.stoppedOutsideApp)
                }
            }
        }
    }

    /// No stop of this application is under way, and the user session is
    /// neither ending nor switched out.
    private var mayObserveExternalStop: Bool {
        appStops == 0 && !AppLifecycle.shared.isSessionEnding && !AppLifecycle.shared.isUserSessionInactive
    }

    /// A stop made outside the application (configuration removed or
    /// disabled, on-demand turned off, the provider's refusal of a start, a
    /// clean stop), as the running operation decides
    /// (ExternalStop.handling).
    private func noteExternalStop(_ cause: String) {
        guard mayObserveExternalStop else { return }
        switch ExternalStop.handling(during: operationRunning ? operationKind : nil) {
        case .latchNow: latchStoppedOutsideApp(cause)
        case .latchAfterOperation: deferredExternalStop = cause
        case .ignore: break
        }
    }

    /// A stop made outside the application during the operation that just
    /// ended: latched, unless a session is up again.
    private func latchDeferredExternalStop() {
        guard let cause = deferredExternalStop else { return }
        deferredExternalStop = nil
        guard mayObserveExternalStop, vpnStatus != .connected, vpnStatus != .reasserting else { return }
        latchStoppedOutsideApp(cause)
    }

    /// Latches a stop made outside the application: reported to Dart by
    /// networkProtectionStatus, and on-demand goes off so that the system
    /// does not start the session again.
    private func latchStoppedOutsideApp(_ cause: String) {
        statusLock.lock()
        let first = !stoppedOutsideAppLatched
        stoppedOutsideAppLatched = true
        statusLock.unlock()
        if first { log.info("stopped outside the application: \(cause, privacy: .public)") }
        disableOnDemandAfterExternalStop()
    }

    private func clearStoppedOutsideApp() {
        statusLock.lock()
        stoppedOutsideAppLatched = false
        statusLock.unlock()
    }

    /// While latched and no session runs, on-demand is saved off; tried
    /// again on every status change until it holds.
    private func disableOnDemandAfterExternalStop() {
        guard stoppedOutsideApp, !onDemandDisablePending, manager?.isOnDemandEnabled == true,
              !TunnelController.isRunning(vpnStatus) else { return }
        onDemandDisablePending = true
        let accepted = enqueue { done in
            self.loadManager(create: false) { result in
                guard self.stoppedOutsideApp, case .success(let loaded?) = result, loaded.isOnDemandEnabled,
                      !TunnelController.isRunning(loaded.connection.status) else {
                    self.onDemandDisablePending = false
                    done()
                    return
                }
                self.saveConfiguration(
                    loaded, stage: "on_demand_disable",
                    configure: { $0.isOnDemandEnabled = false }
                ) { error in
                    if let error = error {
                        self.log.error("on-demand off after an outside stop: \(error.code, privacy: .public)")
                    }
                    self.onDemandDisablePending = false
                    done()
                }
            }
        }
        if !accepted { onDemandDisablePending = false }
    }

    private func configurationDidChange() {
        guard started || managerLoaded else { return }
        if operationRunning {
            reloadAfterOperation = true
        } else {
            loadManager(create: false) { _ in }
        }
    }

    private func refreshStatus() {
        let status = vpnStatus
        statusLock.lock()
        lockedStatus = status
        // A session came up: whatever stopped the last one is over.
        if status == .connected { stoppedOutsideAppLatched = false }
        statusLock.unlock()
        runPollers()
    }

    // MARK: Manager

    private func onMain(_ work: @escaping () -> Void) {
        if Thread.isMainThread { work() } else { DispatchQueue.main.async(execute: work) }
    }

    /// The cached manager (loaded once, then refreshed on configuration
    /// change notifications).
    private func withManager(_ body: @escaping (NETunnelProviderManager?) -> Void) {
        if managerLoaded {
            body(manager)
            return
        }
        loadManager(create: false) { result in
            switch result {
            case .success(let manager): body(manager)
            case .failure: body(nil)
            }
        }
    }

    /// Loads our configuration (provider bundle identifier match). Extra
    /// copies, which only an interrupted earlier save could leave, are
    /// removed. With `create`, a new unsaved manager is returned when none
    /// exists.
    private func loadManager(
        create: Bool,
        completion: @escaping (Result<NETunnelProviderManager?, TunnelError>) -> Void
    ) {
        NETunnelProviderManager.loadAllFromPreferences { managers, error in
            DispatchQueue.main.async {
                if let error = error {
                    completion(.failure(TunnelController.configurationError(error, stage: "vpn_configuration", isNew: false)))
                    return
                }
                let identifier = TunnelController.providerBundleIdentifier
                let ours = (managers ?? []).filter {
                    ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == identifier
                }
                let selected = ours.first(where: { TunnelController.isRunning($0.connection.status) }) ?? ours.first
                for extra in ours where extra !== selected {
                    extra.removeFromPreferences(completionHandler: nil)
                }
                var externalStop: String?
                if let selected = selected {
                    if self.managerSaved, self.manager?.isEnabled == true, !selected.isEnabled {
                        // Disabled outside the application (another VPN
                        // configuration was enabled), whatever the status:
                        // the extension releases, and a disabled
                        // configuration cannot run.
                        externalStop = "configuration_disabled"
                    } else if self.managerSaved, self.manager?.isOnDemandEnabled == true, !selected.isOnDemandEnabled,
                              !TunnelController.isRunning(selected.connection.status) {
                        // On-demand turned off outside the application while
                        // no session runs (System Settings; macOS may also do
                        // it at a manual disconnect). While a session runs,
                        // its clean stop latches later (ExternalStop).
                        externalStop = "on_demand_disabled"
                    }
                    self.manager = selected
                    self.managerSaved = true
                } else if create {
                    if self.manager == nil || self.managerSaved {
                        // A saved configuration that is gone was removed
                        // outside the application: an automatic resume does
                        // not recreate it.
                        if self.managerSaved && self.manager != nil { externalStop = "configuration_removed" }
                        self.manager = NETunnelProviderManager()
                        self.managerSaved = false
                    }
                } else if self.managerSaved || !self.operationRunning {
                    // Removed from System Settings (or never created).
                    if self.managerSaved && self.manager != nil { externalStop = "configuration_removed" }
                    self.manager = nil
                    self.managerSaved = false
                }
                self.managerLoaded = true
                self.refreshStatus()
                if self.notifiedStatus == nil {
                    // Edges are observed from the first read on.
                    self.notifiedStatus = self.vpnStatus
                    self.notifiedUp = self.vpnStatus == .connected || self.vpnStatus == .reasserting
                }
                if let cause = externalStop { self.noteExternalStop(cause) }
                completion(.success(self.manager))
            }
        }
    }

    private func configure(_ manager: NETunnelProviderManager, plan: SessionPlan, onDemand: Bool) {
        let configuration = (manager.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
        configuration.providerBundleIdentifier = TunnelController.providerBundleIdentifier
        configuration.serverAddress = TunnelController.configurationDescription
        configuration.providerConfiguration = plan.providerConfiguration
        configuration.includeAllNetworks = plan.includeAllNetworks
        configuration.excludeLocalNetworks = plan.excludeLocalNetworks
        configuration.enforceRoutes = plan.enforceRoutes
        configuration.disconnectOnSleep = false
        if #available(macOS 13.3, *) {
            // With includeAllNetworks, APNs and the cellular services
            // (Wi-Fi calling, SMS, MMS) stay in the tunnel (Windows parity).
            // macOS still exempts its control plane, captive portal
            // negotiation, companion devices and, from macOS 14.4, device
            // communication (excludeDeviceCommunication keeps its default, as
            // Apple TN3158 asks): network-protection.md, "Known limitations".
            // Under enforceRoutes these flags do not apply: the routes decide.
            configuration.excludeAPNs = false
            configuration.excludeCellularServices = false
        }
        manager.protocolConfiguration = configuration
        manager.localizedDescription = TunnelController.configurationDescription
        manager.isEnabled = true
        let rule = NEOnDemandRuleConnect()
        rule.interfaceTypeMatch = .any
        manager.onDemandRules = [rule]
        manager.isOnDemandEnabled = onDemand
    }

    /// Settings that only take effect at session start.
    private func sessionSettingsDiffer(_ manager: NETunnelProviderManager, plan: SessionPlan) -> Bool {
        guard let configuration = manager.protocolConfiguration as? NETunnelProviderProtocol else { return true }
        return configuration.includeAllNetworks != plan.includeAllNetworks ||
            configuration.excludeLocalNetworks != plan.excludeLocalNetworks ||
            configuration.enforceRoutes != plan.enforceRoutes
    }

    private func configurationMatches(_ manager: NETunnelProviderManager, plan: SessionPlan, onDemand: Bool) -> Bool {
        guard let configuration = manager.protocolConfiguration as? NETunnelProviderProtocol,
              !sessionSettingsDiffer(manager, plan: plan),
              manager.isEnabled, manager.isOnDemandEnabled == onDemand,
              let saved = configuration.providerConfiguration else { return false }
        return NSDictionary(dictionary: saved).isEqual(to: plan.providerConfiguration)
    }

    /// Applies `configure`, saves and reloads (NE requires the reload before
    /// a start). A stale configuration is reloaded and saved once more.
    private func saveConfiguration(
        _ manager: NETunnelProviderManager,
        stage: String,
        configure: @escaping (NETunnelProviderManager) -> Void,
        retried: Bool = false,
        completion: @escaping (TunnelError?) -> Void
    ) {
        let isNew = !managerSaved
        configure(manager)
        manager.saveToPreferences { error in
            DispatchQueue.main.async {
                if let error = error as NSError? {
                    if !retried && error.domain == TunnelController.vpnErrorDomain &&
                        error.code == TunnelController.configurationStale {
                        manager.loadFromPreferences { _ in
                            DispatchQueue.main.async {
                                self.saveConfiguration(
                                    manager, stage: stage, configure: configure,
                                    retried: true, completion: completion
                                )
                            }
                        }
                        return
                    }
                    self.log.error("configuration save failed: \(error.code, privacy: .public)")
                    completion(TunnelController.configurationError(error, stage: stage, isNew: isNew))
                    return
                }
                self.managerSaved = true
                manager.loadFromPreferences { error in
                    DispatchQueue.main.async {
                        self.refreshStatus()
                        if let error = error {
                            completion(TunnelController.configurationError(error, stage: stage, isNew: false))
                        } else {
                            completion(nil)
                        }
                    }
                }
            }
        }
    }

    // NEVPNErrorDomain codes (NEVPNError.Code).
    private static let vpnErrorDomain = "NEVPNErrorDomain"
    private static let configurationStale = 4
    private static let configurationReadWriteFailed = 5

    /// A refused "Add VPN Configurations" prompt surfaces as
    /// configurationReadWriteFailed on the first save.
    private static func configurationError(_ error: Error, stage: String, isNew: Bool) -> TunnelError {
        let nsError = error as NSError
        if isNew && nsError.domain == vpnErrorDomain && nsError.code == configurationReadWriteFailed {
            return TunnelError.stage("vpn_permission_denied", "vpn_configuration")
        }
        return TunnelError.stage("network_protection_failed", stage, osError: nsError.code)
    }

    // MARK: Session start and stop

    /// Waits while the session is connecting or disconnecting: a start or a
    /// stop made outside the running operation (outsideChangeSeen).
    private func settle(
        _ manager: NETunnelProviderManager,
        attempt: ConnectAttempt,
        completion: @escaping (WaitOutcome) -> Void
    ) {
        waitForStatus(manager, timeout: Timeout.sessionStart, attempt: attempt, decide: { status, _ in
            switch status {
            case .connecting, .disconnecting:
                self.outsideChangeSeen = true
                return .pending
            default:
                return .satisfied
            }
        }, completion: completion)
    }

    private func startNewSession(
        _ manager: NETunnelProviderManager,
        plan: SessionPlan,
        prepare: TunnelRequest,
        attempt: ConnectAttempt,
        completion: @escaping (Result<Bool, TunnelError>) -> Void
    ) {
        // On-demand stays off until the session runs: an on-demand start
        // would race this start and lose its first request.
        saveConfiguration(
            manager, stage: "vpn_configuration",
            configure: { self.configure($0, plan: plan, onDemand: false) }
        ) { error in
            if let error = error {
                completion(.failure(error))
                return
            }
            guard !attempt.isCancelled else {
                completion(.failure(TunnelError("connection_cancelled")))
                return
            }
            self.startSession(manager, request: prepare, attempt: attempt) { error in
                if let error = error {
                    completion(.failure(error))
                    return
                }
                guard plan.onDemand else {
                    completion(.success(true))
                    return
                }
                self.saveConfiguration(
                    manager, stage: "on_demand_enable",
                    configure: { self.configure($0, plan: plan, onDemand: true) }
                ) { error in
                    guard let error = error else {
                        completion(.success(true))
                        return
                    }
                    // A kill switch that would not survive a crash or a
                    // reboot is not reported as prepared.
                    self.stopSession(manager, timeout: Timeout.failedConnectStop) { _ in
                        completion(.failure(error))
                    }
                }
            }
        }
    }

    private func updateRunningSession(
        _ manager: NETunnelProviderManager,
        plan: SessionPlan,
        prepare: TunnelRequest,
        attempt: ConnectAttempt,
        completion: @escaping (Result<Bool, TunnelError>) -> Void
    ) {
        if sessionSettingsDiffer(manager, plan: plan) {
            restartSession(manager, plan: plan, prepare: prepare, attempt: attempt, completion: completion)
            return
        }
        if configurationMatches(manager, plan: plan, onDemand: plan.onDemand) {
            completion(.success(false))
            return
        }
        saveConfiguration(
            manager, stage: "vpn_configuration",
            configure: { self.configure($0, plan: plan, onDemand: plan.onDemand) }
        ) { error in
            if let error = error {
                completion(.failure(error))
            } else {
                completion(.success(false))
            }
        }
    }

    /// includeAllNetworks, excludeLocalNetworks and enforceRoutes apply at
    /// session start only: a running session with other values is stopped
    /// (its engine suspended first when a tunnel is up) and started again.
    private func restartSession(
        _ manager: NETunnelProviderManager,
        plan: SessionPlan,
        prepare: TunnelRequest,
        attempt: ConnectAttempt,
        completion: @escaping (Result<Bool, TunnelError>) -> Void
    ) {
        log.info("restarting the session for new protection settings")
        let restart: () -> Void = {
            self.saveConfiguration(
                manager, stage: "vpn_configuration",
                configure: { self.configure($0, plan: plan, onDemand: false) }
            ) { error in
                if let error = error {
                    completion(.failure(error))
                    return
                }
                self.stopSession(manager, timeout: Timeout.sessionStop) { stopped in
                    guard stopped else {
                        completion(.failure(TunnelError.stage("network_protection_failed", "ne_options_mismatch")))
                        return
                    }
                    self.startNewSession(manager, plan: plan, prepare: prepare, attempt: attempt, completion: completion)
                }
            }
        }
        sessionStatus { result in
            guard case .success(let status) = result, status.phase == .tunnel else {
                restart()
                return
            }
            self.send(
                method: TunnelFamily.of(status.owner).method("suspendForMigration"),
                args: nil, secret: nil, timeout: Timeout.control
            ) { reply in
                if case .failure(let error) = reply {
                    completion(.failure(error))
                } else {
                    restart()
                }
            }
        }
    }

    /// Starts the session with `request` in its start options and waits for
    /// it to come up. A provider failure is read back with
    /// fetchLastDisconnectError.
    private func startSession(
        _ manager: NETunnelProviderManager,
        request: TunnelRequest,
        attempt: ConnectAttempt?,
        completion: @escaping (TunnelError?) -> Void
    ) {
        guard let data = try? request.encoded(), let json = String(data: data, encoding: .utf8) else {
            completion(TunnelError("invalid_request"))
            return
        }
        do {
            try manager.connection.startVPNTunnel(options: [TunnelIPC.startOptionKey: json as NSString])
        } catch {
            log.error("session start refused: \((error as NSError).code, privacy: .public)")
            completion(TunnelError.stage("network_protection_failed", "session_start", osError: (error as NSError).code))
            return
        }
        refreshStatus()
        var observedStart = false
        waitForStatus(manager, timeout: Timeout.sessionStart, attempt: attempt, decide: { status, elapsed in
            switch status {
            case .connected, .reasserting:
                return .satisfied
            case .disconnected, .invalid:
                // The status may still read "disconnected" right after the
                // start call; a session that never left it within 2 s failed.
                return observedStart || elapsed >= 2 ? .failed : .pending
            default:
                observedStart = true
                return .pending
            }
        }) { outcome in
            switch outcome {
            case .satisfied:
                completion(nil)
            case .failed:
                manager.connection.fetchLastDisconnectError { error in
                    DispatchQueue.main.async {
                        let mapped = TunnelController.sessionStartError(error)
                        self.log.error("session start failed: \(mapped.code, privacy: .public)")
                        completion(mapped)
                    }
                }
            case .timedOut:
                self.stopSession(manager, timeout: Timeout.sessionStop) { _ in }
                completion(TunnelError.stage("network_protection_failed", "session_start"))
            case .cancelled:
                completion(TunnelError("connection_cancelled"))
            }
        }
    }

    /// The provider's startTunnel error (TunnelError.nsError), directly or as
    /// the underlying error; anything else is a session start failure.
    static func sessionStartError(_ error: Error?) -> TunnelError {
        if let mapped = TunnelError(systemError: error) { return mapped }
        guard let nsError = error as NSError? else {
            return TunnelError.stage("network_protection_failed", "session_start")
        }
        return TunnelError.stage("network_protection_failed", "session_start", osError: nsError.code)
    }

    /// Stops the session and waits until it has ended. Completes with false
    /// on timeout. Counted as a stop of this application until its status
    /// notifications have passed (ExternalStop).
    private func stopSession(
        _ manager: NETunnelProviderManager,
        timeout: TimeInterval,
        completion: @escaping (Bool) -> Void
    ) {
        guard TunnelController.isRunning(manager.connection.status) else {
            completion(true)
            return
        }
        appStops += 1
        manager.connection.stopVPNTunnel()
        waitForStatus(manager, timeout: timeout, attempt: nil, decide: { status, _ in
            TunnelController.isRunning(status) ? .pending : .satisfied
        }) { outcome in
            // An unconfirmed stop may still end later.
            let grace = TunnelController.appStopGrace + (outcome == .satisfied ? 0 : timeout)
            DispatchQueue.main.asyncAfter(deadline: .now() + grace) {
                self.appStops -= 1
            }
            completion(outcome == .satisfied)
        }
    }

    /// The release marker (TunnelIPC.configurationReleasedKey), saved with
    /// on-demand off by an explicit Disconnect or an uninstall.
    private static func markReleased(_ manager: NETunnelProviderManager) {
        guard let configuration = manager.protocolConfiguration as? NETunnelProviderProtocol else { return }
        var providerConfiguration = configuration.providerConfiguration ?? [:]
        providerConfiguration[TunnelIPC.configurationReleasedKey] = true
        configuration.providerConfiguration = providerConfiguration
        manager.protocolConfiguration = configuration
    }

    private static func isMarkedReleased(_ manager: NETunnelProviderManager) -> Bool {
        let configuration = (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        return configuration?[TunnelIPC.configurationReleasedKey] as? Bool ?? false
    }

    // MARK: Waiting

    /// Re-evaluates `decide` on every status notification and every 250 ms
    /// until it settles, the attempt is cancelled or `timeout` elapses.
    private func waitForStatus(
        _ manager: NETunnelProviderManager,
        timeout: TimeInterval,
        attempt: ConnectAttempt?,
        decide: @escaping (NEVPNStatus, TimeInterval) -> WaitDecision,
        completion: @escaping (WaitOutcome) -> Void
    ) {
        let startedAt = Date()
        var finished = false
        poll {
            if finished { return true }
            let elapsed = Date().timeIntervalSince(startedAt)
            var outcome: WaitOutcome?
            if attempt?.isCancelled == true {
                outcome = .cancelled
            } else {
                switch decide(manager.connection.status, elapsed) {
                case .satisfied: outcome = .satisfied
                case .failed: outcome = .failed
                case .pending: outcome = elapsed >= timeout ? .timedOut : nil
                }
            }
            guard let result = outcome else { return false }
            finished = true
            completion(result)
            return true
        }
    }

    private func poll(interval: TimeInterval = 0.25, _ step: @escaping () -> Bool) {
        if step() { return }
        let identifier = UUID()
        pollers[identifier] = step
        schedulePoll(identifier, interval: interval)
    }

    private func schedulePoll(_ identifier: UUID, interval: TimeInterval) {
        DispatchQueue.main.asyncAfter(deadline: .now() + interval) { [weak self] in
            guard let self = self, let step = self.pollers[identifier] else { return }
            if step() {
                self.pollers[identifier] = nil
            } else {
                self.schedulePoll(identifier, interval: interval)
            }
        }
    }

    private func runPollers() {
        for identifier in Array(pollers.keys) {
            guard let step = pollers[identifier] else { continue }
            if step() { pollers[identifier] = nil }
        }
    }

    // MARK: Provider messages

    private func sendMessage(
        _ session: NETunnelProviderSession,
        method: String,
        args: JSONValue?,
        secret: JSONValue?,
        timeout: TimeInterval,
        completion: @escaping (Result<JSONValue, TunnelError>) -> Void
    ) {
        let request = TunnelRequest(method: method, args: args, secret: secret)
        var message: Data
        do {
            message = try request.encoded()
        } catch {
            completion(.failure(TunnelError("invalid_request")))
            return
        }
        var finished = false
        let finish: (Result<JSONValue, TunnelError>) -> Void = { result in
            guard !finished else { return }
            finished = true
            if secret != nil { IdentityKeychain.wipe(&message) }
            completion(result)
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + timeout) {
            finish(.failure(TunnelError.stage("broker_response_timeout", "provider_message")))
        }
        do {
            try session.sendProviderMessage(message) { response in
                DispatchQueue.main.async {
                    guard let response = response else {
                        finish(.failure(TunnelError.stage("broker_unavailable", "provider_message")))
                        return
                    }
                    guard let reply = try? TunnelReply.decode(response), reply.id == request.id else {
                        finish(.failure(TunnelError("broker_protocol_error")))
                        return
                    }
                    if reply.ok {
                        finish(.success(reply.result ?? .null))
                    } else {
                        finish(.failure(reply.error ?? TunnelError("broker_protocol_error")))
                    }
                }
            }
        } catch {
            finish(.failure(TunnelError.stage(
                "broker_unavailable", "provider_message", osError: (error as NSError).code
            )))
        }
    }

    // MARK: Uninstall

    private func performUninstall(completion: @escaping (TunnelError?) -> Void) {
        NETunnelProviderManager.loadAllFromPreferences { managers, error in
            DispatchQueue.main.async {
                if let error = error {
                    completion(TunnelController.configurationError(error, stage: "vpn_configuration", isNew: false))
                    return
                }
                let identifier = TunnelController.providerBundleIdentifier
                let ours = (managers ?? []).filter {
                    ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == identifier
                }
                if let running = ours.first(where: { TunnelController.isRunning($0.connection.status) }) {
                    self.manager = running
                }
                self.removeConfigurations(ours, firstError: nil) { error in
                    self.manager = nil
                    self.managerSaved = false
                    self.managerLoaded = true
                    self.refreshStatus()
                    SystemExtensionActivator.shared.deactivate { deactivationError in
                        completion(error ?? deactivationError)
                    }
                }
            }
        }
    }

    private func removeConfigurations(
        _ managers: [NETunnelProviderManager],
        firstError: TunnelError?,
        completion: @escaping (TunnelError?) -> Void
    ) {
        guard let manager = managers.first else {
            completion(firstError)
            return
        }
        let remaining = Array(managers.dropFirst())
        let remove = { (stepError: TunnelError?) in
            let release: () -> Void = {
                self.stopSession(manager, timeout: Timeout.sessionStop) { stopped in
                    manager.removeFromPreferences { removeError in
                        DispatchQueue.main.async {
                            var error = firstError ?? stepError
                            if error == nil && !stopped { error = TunnelError("tunnel_failure") }
                            if error == nil, let removeError = removeError as NSError? {
                                error = TunnelError.stage(
                                    "network_protection_failed", "vpn_configuration", osError: removeError.code
                                )
                            }
                            self.removeConfigurations(remaining, firstError: error, completion: completion)
                        }
                    }
                }
            }
            guard manager === self.manager, TunnelController.isRunning(manager.connection.status),
                  let session = manager.connection as? NETunnelProviderSession else {
                release()
                return
            }
            // Lets the provider drop its restore record before it stops.
            let family = TunnelFamily.of(self.savedOwner ?? TunnelOwner.none)
            self.sendMessage(
                session, method: family.method("disconnect"), args: nil, secret: nil,
                timeout: Timeout.control
            ) { _ in release() }
        }
        guard manager.isOnDemandEnabled else {
            remove(nil)
            return
        }
        manager.isOnDemandEnabled = false
        TunnelController.markReleased(manager)
        manager.saveToPreferences { error in
            DispatchQueue.main.async {
                remove(error.map {
                    TunnelError.stage("network_protection_failed", "on_demand_disable", osError: ($0 as NSError).code)
                })
            }
        }
    }
}

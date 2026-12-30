// SPDX-License-Identifier: MPL-2.0
//
// The FuzeVPN packet tunnel provider: one long-lived session per system
// start, with the phases `standby` (Windows "prepared": fail-closed
// settings, packets drained), `connecting` and `tunnel`, owned by one engine
// family at a time (wireguard-channel spec 14.3, DESIGN.md 2.4-2.7).
//
// The provider owns the session state, the network settings of the standby
// phase, the packet drain, the restore record, the API relay, the local
// trace and the server authorization gate. Engine controllers (WireGuard
// family, OpenVPN) own their engines and the settings of their tunnels.

import Foundation
import Network
import NetworkExtension
import os

final class PacketTunnelProvider: NEPacketTunnelProvider, TunnelHost {
    static let settingsTimeout: TimeInterval = 20
    static let stopTimeout: TimeInterval = 10

    let localTrace: LocalTrace
    let restoreRecord: RestoreRecord
    let ledger: SessionLedger
    let options = SessionOptionsStore(SessionProtection.failClosed)
    let cancellation = ConnectCancellation()
    let drain = StandbyDrain()
    let pathObserver = PathObserver()
    let workQueue = DispatchQueue(label: "com.fuzevpn.app.tunnel.work", qos: .userInitiated)
    let statusQueue = DispatchQueue(label: "com.fuzevpn.app.tunnel.status", qos: .userInitiated,
                                    attributes: .concurrent)
    private let settingsQueue = DispatchQueue(label: "com.fuzevpn.app.tunnel.settings", qos: .userInitiated)

    // Created once in init, after super.init (they refer to the provider).
    private(set) var resolver: DirectResolver!
    private(set) var relay: ApiRelay!
    private(set) var domainRoutes: SplitDomainRoutes!
    private(set) var wireGuard: WireGuardController!
    private(set) var openVpn: OpenVpnController!

    /// Held while the phase and the drain that follows it change; taken
    /// before `stateLock`.
    private let sessionLock = NSLock()

    // Session state, guarded by `stateLock`.
    let stateLock = NSLock()
    private(set) var owner: TunnelOwner = .none
    private(set) var phase: TunnelPhase = .standby
    private(set) var engineRunning = false
    private(set) var peerHealthy: Bool?
    private(set) var splitRangesUnrouted = false
    /// Told apart by every change of the owner's phase.
    private var sessionSerial: UInt64 = 0
    /// Only this intermediate phase belongs to a spontaneous engine stop.
    private var interruption = EngineHandoff.Interruption()
    /// Also distinguishes two users taking turns on the same live session.
    var mutationTarget: SessionMutation? {
        didSet { localTrace.bind(mutationTarget) }
    }
    var connectInFlight = false
    var pendingSerial = 0
    private var providerGeneration = UUID()
    private(set) var planInForce = PlanInForce()
    private var cachedUtun: Int32 = -1
    /// stopTunnel began: nothing starts and nothing is written any more.
    var stopping = false
    /// The restore record is replayed until the application takes over.
    var replayPending = false
    /// The work queue serves a replay, which gives way to a request that
    /// takes the recovery over (`replayInterrupted`).
    var replayInFlight = false
    var replayInterrupted = false
    /// Requests that take the recovery over, waiting or being served.
    var pendingTakeovers = 0
    /// Last request of the application (monotonic ms).
    var applicationSeenAtMs: UInt64 = 0
    /// startTunnel refused a start without a request: nothing to stop.
    private var startRefused = false
    /// When the application announced that it restarts the session
    /// (TunnelMethod.sessionRestarting).
    var restartAnnouncedAtMs: UInt64?

    // Recovery without the application, used on the work queue only.
    private var recoverySchedule = RecoverySchedule()
    /// The next recovery step; nil when none is due.
    private var recoveryTimer: DispatchWorkItem?

    override init() {
        let directory = ExtensionStorage.directory()
        localTrace = LocalTrace(directory: directory)
        let files = RestoreSession(directory: directory)
        restoreRecord = RestoreRecord(directory: directory, session: files)
        ledger = SessionLedger(directory: directory, session: files)
        super.init()
        // A lookup or a relayed connection can outlive the provider, which macOS
        // releases after stopTunnel while the process goes on.
        let resolver = DirectResolver(currentPath: { [weak self] in self?.pathObserver.resolverPath })
        self.resolver = resolver
        relay = ApiRelay(physicalInterface: { [weak self] in self?.pathObserver.physicalInterface })
        domainRoutes = SplitDomainRoutes()
        openVpn = OpenVpnController(host: self)
        wireGuard = WireGuardController(host: self, services: WireGuardServices(
            trace: localTrace,
            resolver: resolver,
            domainRoutes: domainRoutes,
            options: options,
            cancellation: cancellation,
            sessionOwner: { [unowned self] in self.currentOwner },
            sessionPhase: { [unowned self] in self.currentPhase },
            isOpenVpnRunning: { [unowned self] in self.openVpn.isEngineRunning },
            stopOpenVpn: { [unowned self] in self.openVpn.stopForHandoff() }
        ))
    }

    var controllers: [EngineController] { [wireGuard, openVpn] }

    var currentOwner: TunnelOwner {
        stateLock.lock()
        defer { stateLock.unlock() }
        return owner
    }

    var currentPhase: TunnelPhase {
        stateLock.lock()
        defer { stateLock.unlock() }
        return phase
    }

    var isStopping: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return stopping
    }

    func setOwner(_ newOwner: TunnelOwner) {
        stateLock.lock()
        if owner != newOwner { planInForce.forget() }
        owner = newOwner
        stateLock.unlock()
    }

    /// Called with stateLock held, alongside the phase, owner and plan.
    func confirmedProtection(_ protection: SessionProtection) -> TunnelAppliedProtection? {
        guard !stopping else { return nil }
        let configuration = protocolConfiguration
        // The LAN exception is implemented by explicit excluded routes.
        // A system-wide local exemption would bypass the acknowledged plan.
        guard !configuration.excludeLocalNetworks else { return nil }
        return planInForce.confirmed(protection, phase: phase, running: engineRunning,
                                     includeAllNetworks: configuration.includeAllNetworks,
                                     enforceRoutes: configuration.enforceRoutes)
    }

    // MARK: TunnelHost

    func utunFileDescriptor() -> Int32? {
        stateLock.lock()
        let cached = cachedUtun
        let stopped = stopping
        stateLock.unlock()
        // The process outlives the session: from now on, a utun may be the
        // next session's.
        guard !stopped else { return nil }
        if cached >= 0 && PacketTunnelProvider.interfaceName(of: cached) != nil { return cached }
        let found = fz_find_utun_fd()
        guard found >= 0 else { return nil }
        stateLock.lock()
        defer { stateLock.unlock() }
        guard !stopping else { return nil }
        cachedUtun = found
        return found
    }

    private static func interfaceName(of fd: Int32) -> String? {
        var buffer = [CChar](repeating: 0, count: 64)
        let result = buffer.withUnsafeMutableBufferPointer { pointer -> Int32 in
            guard let base = pointer.baseAddress else { return -1 }
            return fz_utun_name(fd, base, UInt32(pointer.count))
        }
        guard result == 0 else { return nil }
        return buffer.withUnsafeBufferPointer { pointer -> String? in
            guard let base = pointer.baseAddress else { return nil }
            let name = String(cString: base)
            return name.isEmpty ? nil : name
        }
    }

    func utunInterfaceName() -> String? {
        guard let fd = utunFileDescriptor() else { return nil }
        return PacketTunnelProvider.interfaceName(of: fd)
    }

    /// The completions run on `settingsQueue`: the next settings wait for
    /// them.
    func applyNetworkSettings(_ plan: RoutePlan, ifCurrent isCurrent: @escaping () -> Bool,
                              completion: @escaping (Error?) -> Void) {
        stateLock.lock()
        let generation = providerGeneration
        stateLock.unlock()
        settingsQueue.async { [weak self] in
            guard let self = self, isCurrent() else {
                completion(NSError(domain: TunnelIPC.errorDomain, code: Int(ECANCELED)))
                return
            }
            self.stateLock.lock()
            guard !self.stopping, generation == self.providerGeneration else {
                self.stateLock.unlock()
                completion(NSError(domain: TunnelIPC.errorDomain, code: Int(ECANCELED)))
                return
            }
            let begun = self.planInForce.begin(plan)
            self.stateLock.unlock()
            guard let number = begun else {
                completion(nil)
                return
            }
            let error = PlanInForce.waitForSettings(timeout: PacketTunnelProvider.settingsTimeout) { reply in
                self.setTunnelNetworkSettings(RoutePlanner.networkSettings(plan)) { reply($0) }
            }
            if let error = error {
                if (error as NSError).code == Int(ETIMEDOUT) {
                    TunnelLog.provider.error("provider settings_timeout")
                }
                completion(error)
                return
            }
            self.stateLock.lock()
            let accepted = !self.stopping && self.planInForce.accepted(plan, number: number)
            self.stateLock.unlock()
            completion(accepted ? nil : NSError(domain: TunnelIPC.errorDomain, code: Int(ECANCELED)))
        }
    }

    func enterStandby(completion: @escaping (TunnelError?) -> Void) {
        let plan = RoutePlanner.standbyPlan(options.current, learned: [])
        stateLock.lock()
        let serial = sessionSerial
        stateLock.unlock()
        applyNetworkSettings(plan, ifCurrent: { true }) { [weak self] error in
            guard let self = self else {
                completion(TunnelError("tunnel_failure"))
                return
            }
            if let error = error {
                TunnelLog.provider.error("provider standby_settings_failed")
                let failure = PacketTunnelProvider.settingsFailure(error)
                self.localTrace.record(area: "broker", event: "standby_failed", code: failure.code)
                completion(failure)
                return
            }
            self.markStandby(ifSerial: serial)
            completion(nil)
        }
    }

    /// network_protection_failed with the `setTunnelNetworkSettings` error.
    static func settingsFailure(_ error: Error) -> TunnelError {
        WireGuardFailure.networkProtectionFailure(osError: (error as NSError).code).error()
    }

    /// Leaves alone a session whose phase changed since `serial`: standby
    /// settings can be answered after their wait ended, during the next
    /// connection.
    private func markStandby(ifSerial serial: UInt64) {
        setSession(owner: nil, phase: .standby, engineRunning: false, ifSerial: serial)
    }

    /// Standby re-application from the provider's own handlers; waits.
    func enterStandbyAndWait() -> TunnelError? {
        let done = DispatchSemaphore(value: 0)
        let lock = NSLock()
        var result: TunnelError?
        enterStandby { error in
            lock.lock()
            result = error
            lock.unlock()
            done.signal()
        }
        guard done.wait(timeout: .now() + PacketTunnelProvider.settingsTimeout + 1) == .success else {
            return WireGuardFailure.networkProtectionFailure(osError: Int(ETIMEDOUT)).error()
        }
        lock.lock()
        defer { lock.unlock() }
        return result
    }

    var protection: TunnelProtectionSettings {
        options.current.settings
    }

    func updateSession(owner newOwner: TunnelOwner, phase newPhase: TunnelPhase, engineRunning running: Bool) {
        setSession(owner: newOwner, phase: newPhase, engineRunning: running, ifSerial: nil)
    }

    /// nil keeps the owner; `expected` changes nothing once the phase
    /// changed since that serial.
    private func setSession(owner newOwner: TunnelOwner?, phase newPhase: TunnelPhase, engineRunning running: Bool,
                            ifSerial expected: UInt64?) {
        // One change at a time, so that the drain ends as the last phase
        // wants it.
        sessionLock.lock()
        stateLock.lock()
        if let expected = expected, expected != sessionSerial {
            stateLock.unlock()
            sessionLock.unlock()
            return
        }
        sessionSerial &+= 1
        if let newOwner = newOwner, newOwner != owner {
            planInForce.forget()
            owner = newOwner
        }
        phase = newPhase
        engineRunning = running
        if !running {
            peerHealthy = nil
            splitRangesUnrouted = false
        }
        stateLock.unlock()
        if newPhase == .standby {
            // Drain only in standby: no engine reads the utun.
            if let fd = utunFileDescriptor() { drain.start(fileDescriptor: fd) }
        } else {
            drain.stop()
        }
        sessionLock.unlock()
        if newPhase == .tunnel {
            // The control plane is reachable through the tunnel again.
            relay.deactivate()
        }
    }

    func updatePeerHealth(_ healthy: Bool?) {
        stateLock.lock()
        peerHealthy = healthy
        stateLock.unlock()
    }

    func updateUnroutedRanges(_ unrouted: Bool) {
        stateLock.lock()
        splitRangesUnrouted = unrouted
        stateLock.unlock()
    }

    func trace(area: String, event: String, code: String?) {
        localTrace.record(area: area, event: event, code: code)
    }

    /// The engine no longer owns the utun. Keep the drain stopped until
    /// settlement on the work queue, but allow the API relay immediately.
    func engineReleasedTunnel(owner stoppedOwner: TunnelOwner) {
        stateLock.lock()
        defer { stateLock.unlock() }
        guard !stopping else { return }
        interruption.withdraw(stopped: stoppedOwner, owner: owner, serial: &sessionSerial, phase: &phase,
                              running: &engineRunning, healthy: &peerHealthy, unrouted: &splitRangesUnrouted)
    }

    func engineDidStopUnexpectedly(owner stoppedOwner: TunnelOwner, error: TunnelError,
                                   ifCurrent isCurrent: @escaping () -> Bool) {
        TunnelLog.provider.error("provider engine_stopped \(error.code, privacy: .public)")
        // On the work queue: a connection in progress ends first, and what
        // it leaves is checked where nothing can change it.
        workQueue.async { [weak self] in
            guard let self = self, !self.isStopping, isCurrent() else { return }
            self.stateLock.lock()
            let interrupted = self.interruption.pending(serial: self.sessionSerial, phase: self.phase)
            let ended = self.owner == stoppedOwner && (self.phase == .tunnel || interrupted)
            if ended {
                self.engineRunning = false
                self.peerHealthy = nil
            }
            self.stateLock.unlock()
            if ended { self.settleStoppedEngine(owner: stoppedOwner, error: error) }
        }
    }

    /// The engine of the tunnel is gone (work queue only). Without the kill
    /// switch the session ends, also with IPv4 only: its standby would block
    /// IPv6 alone, under a VPN that macOS shows connected.
    private func settleStoppedEngine(owner stoppedOwner: TunnelOwner, error: TunnelError) {
        guard options.current.killSwitch else {
            cancelTunnelWithError(error.nsError)
            return
        }
        // Before the standby settings, which the system may refuse: the
        // session no longer claims a tunnel, a prepare arms the standby and
        // the API relay can start.
        updateSession(owner: stoppedOwner, phase: .standby, engineRunning: false)
        if enterStandbyAndWait() != nil {
            TunnelLog.provider.error("provider standby_after_stop_failed")
        }
        // Nothing else leaves this standby while the application is closed.
        // A request of the application that waits already does.
        stateLock.lock()
        let takenOver = pendingTakeovers > 0
        if !takenOver { replayPending = true }
        stateLock.unlock()
        guard !takenOver else { return }
        scheduleRecovery(afterMs: recoverySchedule.delayAfterEngineStop(nowMs: MonotonicClock.nowMs()))
    }

    func physicalInterfaceIndex() -> UInt32 {
        pathObserver.current.interfaceIndex
    }

    func isPhysicalNetworkAvailable() -> Bool {
        pathObserver.current.satisfied
    }

    // MARK: Lifecycle

    override func startTunnel(options startOptions: [String: NSObject]?,
                              completionHandler: @escaping (Error?) -> Void) {
        reopenAfterStop()
        _ = currentRecord()
        let (persistedOwner, persistedProtection) = persistedConfiguration()
        // Decided before anything runs, so that a refused start starts
        // nothing and applies no network settings.
        let decision: OnDemandStart
        var request: TunnelRequest?
        let startUser = startOptions?[TunnelIPC.startUserKey] as? String
        if let raw = startOptions?[TunnelIPC.startOptionKey] {
            guard let text = raw as? String, let data = text.data(using: .utf8),
                  let decoded = try? TunnelRequest.decode(data),
                  PacketTunnelProvider.prepareMethods.contains(decoded.method) else {
                completionHandler(TunnelError("invalid_request", details: ["stage": .string("start_options")]).nsError)
                return
            }
            let saved = savedConfiguration
            localTrace.checkStart(decoded, user: startUser, saved: saved)
            // A start already admitted by one desktop can arrive after a
            // different desktop saved its manager. Manual takeovers and
            // older runners use the existing release check.
            let staleStart: Bool
            if startOptions?[TunnelIPC.startUserKey] != nil {
                staleStart = !SessionMutation.matchesStart(decoded, user: startUser, saved: saved)
            } else {
                staleStart = RestorePolicy.isAbandoned(
                    decoded, epoch: saved?[TunnelIPC.configurationEpochKey] as? String,
                    released: persistedRelease())
            }
            if staleStart {
                refuseStart(RestorePolicy.startRequiresApp, completion: completionHandler)
                return
            }
            if (startOptions?[TunnelIPC.startResumeKey] as? NSNumber)?.boolValue == true,
               RestorePolicy.refusesResume(
                   previous: ledger.load(), boot: BootSession.current(), released: persistedRelease()) {
                refuseStart(RestorePolicy.stoppedOutsideApp, completion: completionHandler)
                return
            }
            decision = .standby
            request = strengthened(decoded, by: persistedProtection)
        } else {
            // Without the application (on demand, System Settings, the VPN
            // menu, scutil).
            decision = RestorePolicy.onDemandStart(
                previous: ledger.load(), boot: BootSession.current(), released: persistedRelease(),
                killSwitch: persistedProtection.killSwitch, hasRecord: restoreRecord.exists)
            if case .refuse(let code) = decision {
                refuseStart(code, completion: completionHandler)
                return
            }
        }
        FuzeEngine.installLogger()
        localTrace.stage("broker_ready")
        pathObserver.start { [weak self] current in
            guard let self = self else { return }
            for controller in self.controllers { controller.defaultPathDidChange() }
            if current.satisfied { self.recoverAfterNetworkChange() }
        }
        let transaction = restoreRecord.sessionID
        workQueue.async { [weak self, request] in
            guard let self = self else {
                completionHandler(TunnelError("tunnel_failure").nsError)
                return
            }
            guard transaction == self.restoreRecord.sessionID else {
                completionHandler(TunnelError("connection_cancelled").nsError)
                return
            }
            if let request = request {
                let saved = self.savedConfiguration
                self.localTrace.checkStart(request, user: startUser, saved: saved)
                if let user = startUser,
                   !SessionMutation.matchesStart(request, user: user, saved: saved) {
                    self.refuseStart(RestorePolicy.startRequiresApp, completion: completionHandler)
                    return
                }
                self.startWithRequest(request, completion: completionHandler)
            } else {
                self.startOnDemand(decision, owner: persistedOwner, protection: persistedProtection,
                                   completion: completionHandler)
            }
        }
    }

    /// A new start: not stopping, nothing sealed or cancelled. NE normally
    /// creates a provider per session. Should it ever reuse one, what the
    /// last session left must not pass for the protection of this one; the
    /// engines were stopped with it, and nothing else is reset.
    private func reopenAfterStop() {
        let sessionUser = savedConfiguration?[TunnelIPC.configurationUserKey] as? String
        stateLock.lock()
        mutationTarget = sessionUser.map { SessionMutation(user: $0, generation: UUID().uuidString) }
        stopping = false
        replayPending = false
        startRefused = false
        restartAnnouncedAtMs = nil
        providerGeneration = UUID()
        planInForce.forget()
        owner = .none
        phase = .standby
        engineRunning = false
        peerHealthy = nil
        sessionSerial &+= 1
        stateLock.unlock()
        drain.reopen()
        cancellation.reopen()
        restoreRecord.reopen()
        ledger.reopen()
    }

    /// A restore record that the application gave up while no session ran to
    /// be told (RestorePolicy.isCurrent). An unreadable configuration says
    /// nothing about it.
    func currentRecord() -> RestoreRecord.Lookup {
        guard let saved = savedConfiguration,
              let user = saved[TunnelIPC.configurationUserKey] as? String, !user.isEmpty else { return .unavailable }
        return restoreRecord.current(epoch: saved[TunnelIPC.configurationEpochKey] as? String, user: user)
    }

    /// A start without the user that the restore policy refuses: the
    /// extension applies no network settings. With includeAllNetworks, macOS
    /// may drop traffic all the same while the on-demand rule is on, which
    /// only the application or the removal of the configuration ends.
    private func refuseStart(_ code: String, completion: @escaping (Error?) -> Void) {
        if code == RestorePolicy.stoppedOutsideApp {
            ledger.confirmRelease(marked: persistedRelease(), deleting: restoreRecord)
            // This start acquired the files from the previous provider,
            // including the duty to finish a user stop after its grace.
            if let previous = ledger.load(), previous.state == .stopped,
               let at = previous.atMs, RestorePolicy.releasedByUser(previous, boot: BootSession.current()) {
                let now = MonotonicClock.nowMs()
                let elapsed = now - min(now, at)
                let grace = RestorePolicy.restartDurationMs
                let remaining = grace - min(elapsed, grace)
                DispatchQueue.global(qos: .utility).asyncAfter(
                    deadline: .now() + .milliseconds(Int(remaining))
                ) { [ledger = self.ledger, restoreRecord = self.restoreRecord] in
                    ledger.confirmRelease(marked: false, deleting: restoreRecord)
                }
            }
        }
        stateLock.lock()
        startRefused = true
        stateLock.unlock()
        TunnelLog.provider.info("provider on_demand_refused \(code, privacy: .public)")
        localTrace.record(area: "broker", event: "start_refused", code: code, once: true)
        completion(TunnelError(code).nsError)
    }

    /// The start request with every protection of the configuration `saved`
    /// that it leaves out. Any process may start the session, and what macOS
    /// does with its start options is not known; the application always
    /// saves the configuration first, so its own requests change nothing
    /// here. A difference is not refused: it could also be a save that this
    /// process does not see yet, and the connection that follows carries its
    /// own options. After a release, nothing is owed.
    private func strengthened(_ request: TunnelRequest, by saved: SessionProtection) -> TunnelRequest {
        guard !persistedRelease(), var arguments = request.args?.objectValue,
              let asked = SessionProtection.decode(ArgumentMap(arguments)) else { return request }
        let protection = asked.atLeast(saved)
        guard protection != asked else { return request }
        TunnelLog.provider.error("provider start_options_mismatch")
        arguments.merge(protection.arguments) { _, stronger in stronger }
        var result = request
        result.args = .object(arguments)
        return result
    }

    /// First request of the session (a prepare-class request).
    private func startWithRequest(_ request: TunnelRequest, completion: @escaping (Error?) -> Void) {
        noteApplicationRequest()
        processSerial(request) { reply in
            if reply.ok {
                self.ledger.markRunning()
                completion(nil)
                self.followStandby()
            } else {
                completion((reply.error ?? TunnelError("tunnel_failure")).nsError)
            }
        }
    }

    /// Start without a request that the restore policy accepted: on demand
    /// after a crash, a restart, a logout or a user switch.
    private func startOnDemand(_ decision: OnDemandStart, owner persistedOwner: TunnelOwner,
                               protection persistedProtection: SessionProtection,
                               completion: @escaping (Error?) -> Void) {
        options.current = persistedProtection
        // The owner of the connection to restore: the saved one may be that
        // of a later attempt that never connected.
        let restoredOwner = decision == .replay
            ? currentRecord().request.flatMap { RestorePolicy.owner(ofRecord: $0.method) } : nil
        setOwner(restoredOwner ?? persistedOwner)
        if let error = enterStandbyAndWait() {
            completion(error.nsError)
            return
        }
        ledger.markRunning()
        // DESIGN 2.6: reconnect by itself only behind the kill switch, until
        // it succeeds or the application takes over (armed before the
        // session is up, so that the application's first request ends it).
        if decision == .replay {
            stateLock.lock()
            replayPending = true
            stateLock.unlock()
        }
        completion(nil)
        if decision == .replay { scheduleRecovery(afterMs: 0) }
    }

    // MARK: Recovery without the application (work queue only)

    /// A session in standby that must not stay so: nobody disconnected it.
    private var holdsStandby: Bool {
        guard !ledger.isReleased else { return false }
        stateLock.lock()
        defer { stateLock.unlock() }
        return !stopping && phase == .standby && owner != .none
    }

    private func scheduleRecovery(afterMs delay: UInt64) {
        recoveryTimer?.cancel()
        let item = DispatchWorkItem { [weak self] in
            self?.recover()
        }
        recoveryTimer = item
        workQueue.asyncAfter(deadline: .now() + .milliseconds(Int(delay)), execute: item)
    }

    /// One recovery step: standby settings the system refused are applied
    /// again, then the restore record is replayed unless the application
    /// drives the recovery. A failure is tried again after 5 s, 15 s, 30 s,
    /// 1 min, 2 min, then every 5 min, and at once on a network change or a
    /// wake (RecoverySchedule), until a replay succeeds, the record is gone,
    /// the session stops or the application takes over. Without the kill
    /// switch, the session ends once the application is gone.
    private func recover() {
        recoveryTimer?.cancel()
        recoveryTimer = nil
        guard holdsStandby else {
            endReplay()
            return
        }
        let now = MonotonicClock.nowMs()
        let killSwitch = options.current.killSwitch
        if killSwitch && enterStandbyAndWait() != nil {
            recoverySchedule.attemptStarted(nowMs: now)
            scheduleRecovery(afterMs: recoverySchedule.delayAfterFailure())
            return
        }
        let hasRecord = restoreRecord.exists
        stateLock.lock()
        let step = RestorePolicy.recoveryStep(
            killSwitch: killSwitch, hasRecord: hasRecord, replayPending: replayPending,
            requestWaiting: pendingTakeovers > 0, applicationSilentForMs: now &- min(now, applicationSeenAtMs))
        if step == .replay {
            replayPending = true
            replayInFlight = true
            replayInterrupted = false
        }
        stateLock.unlock()
        switch step {
        case .wait: endReplay()
        case .leaveToApplication(let delay): scheduleRecovery(afterMs: delay)
        case .replay: replayRestoreRecord()
        case .endSession:
            TunnelLog.provider.info("provider idle_session_ended")
            // With an error: an end without one is a stop of the user.
            cancelTunnelWithError(TunnelError("tunnel_failure").nsError)
        }
    }

    /// Replays the restore record, with the protection the session holds.
    private func replayRestoreRecord() {
        let record: TunnelRequest
        switch currentRecord() {
        case .found(let current):
            record = current
        case .unavailable:
            // Retry storage failures just like network failures. The same
            // generation check runs again on the bytes successfully read.
            recoverySchedule.attemptStarted(nowMs: MonotonicClock.nowMs())
            stateLock.lock()
            replayInFlight = false
            let retry = replayPending && !stopping
            stateLock.unlock()
            if retry { scheduleRecovery(afterMs: recoverySchedule.delayAfterFailure()) }
            return
        case .invalid, .missing:
            endReplay()
            return
        }
        recoverySchedule.attemptStarted(nowMs: MonotonicClock.nowMs())
        var failure: TunnelError?
        processSerial(RestorePolicy.replay(of: record, protection: options.current.arguments),
                      acceptedBefore: true) { reply in
            failure = reply.ok ? nil : (reply.error ?? TunnelError("tunnel_failure"))
        }
        guard let error = failure else {
            endReplay()
            return
        }
        TunnelLog.provider.error("provider restore_failed \(error.code, privacy: .public)")
        stateLock.lock()
        replayInFlight = false
        let retry = replayPending && !stopping
        stateLock.unlock()
        // Otherwise the request that took over follows on this queue.
        if retry { scheduleRecovery(afterMs: recoverySchedule.delayAfterFailure()) }
    }

    private func endReplay() {
        stateLock.lock()
        replayPending = false
        replayInFlight = false
        stateLock.unlock()
    }

    /// A newly satisfied path, another interface or address, or a wake: a
    /// recovery that is due is tried now, at most every 5 s. Without the kill switch there
    /// is none, only the wait for the application.
    private func recoverAfterNetworkChange() {
        workQueue.async { [weak self] in
            guard let self = self, self.recoveryTimer != nil, self.options.current.killSwitch else { return }
            let delay = self.recoverySchedule.delayAfterNetworkChange(nowMs: MonotonicClock.nowMs())
            self.scheduleRecovery(afterMs: delay)
        }
    }

    /// After a request that took the recovery over: a session it leaves in
    /// standby is looked at again, in case the application is gone by then.
    func followStandby() {
        recoveryTimer?.cancel()
        recoveryTimer = nil
        guard holdsStandby else { return }
        let current = options.current
        let standby = RoutePlanner.standbyPlan(current, learned: [])
        stateLock.lock()
        let applied = planInForce.plan == standby
        stateLock.unlock()
        scheduleRecovery(
            afterMs: applied || !current.killSwitch
                ? RecoverySchedule.applicationSilenceMs : recoverySchedule.delayAfterFailure())
    }

    func noteApplicationRequest() {
        let now = MonotonicClock.nowMs()
        stateLock.lock()
        applicationSeenAtMs = now
        stateLock.unlock()
    }

    /// providerConfiguration as the application saved it last. Read when
    /// needed: NE updates protocolConfiguration when the application saves.
    var savedConfiguration: [String: Any]? {
        (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
    }

    /// Owner and protection saved by the application in providerConfiguration:
    /// {"owner", "protection"}, the latter with the flags and the splitTunnel
    /// keys of a prepare. An unreadable split policy leaves the LAN exception
    /// at most.
    private func persistedConfiguration() -> (TunnelOwner, SessionProtection) {
        guard let configuration = savedConfiguration else { return (.none, .failClosed) }
        let persistedOwner = (configuration[TunnelIPC.configurationOwnerKey] as? String)
            .flatMap { TunnelOwner(rawValue: $0) } ?? TunnelOwner.none
        var value: JSONValue?
        switch configuration[TunnelIPC.configurationProtectionKey] {
        case let data as Data:
            value = try? JSONDecoder().decode(JSONValue.self, from: data)
        case let text as String:
            value = text.data(using: .utf8).flatMap { try? JSONDecoder().decode(JSONValue.self, from: $0) }
        case let other?:
            value = JSONValue(any: other)
        case nil:
            value = nil
        }
        guard let map = value?.objectValue else { return (persistedOwner, .failClosed) }
        let arguments = ArgumentMap(map)
        var protection = SessionProtection.decode(arguments) ?? SessionProtection(settings: TunnelProtectionSettings(
            killSwitch: arguments.bool("killSwitch", default: true),
            dnsProtection: arguments.bool("dnsProtection", default: true),
            webRtcProtection: arguments.bool("webRtcProtection", default: true),
            ipv4Only: arguments.bool("ipv4Only", default: false),
            allowLocalNetwork: false))
        if arguments.bool("allowLocalNetwork", default: false) && !protection.split.isActive {
            protection.split = SplitTunnelPolicy.decode(mode: "exclude", ranges: [], domains: [], allowLan: true)
                ?? SplitTunnelPolicy()
        }
        return (persistedOwner, protection)
    }

    /// The application's release marker in providerConfiguration (saved by
    /// its explicit Disconnect, its uninstall or a first start that failed,
    /// with on-demand off; the next prepare or connect drops it).
    func persistedRelease() -> Bool {
        savedConfiguration?[TunnelIPC.configurationReleasedKey] as? Bool ?? false
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        stateLock.lock()
        let refused = startRefused
        let announcedAt = restartAnnouncedAtMs
        stopping = true
        replayPending = false
        cachedUtun = -1
        stateLock.unlock()
        guard !refused else {
            completionHandler()
            return
        }
        localTrace.stage("shutdown_pending")
        let restart = RestorePolicy.isRestart(announcedMsAgo: announcedAt.map { MonotonicClock.nowMs() &- $0 })
        let kind = RestorePolicy.stopKind(reason, restart: restart)
        let released = RestorePolicy.releasesAtStop(kind) || persistedRelease()
        // Sealed first: a connect or a start that ends after this point
        // writes neither the record nor a running session.
        restoreRecord.seal()
        ledger.seal(kind, released: released)
        // Also cancels a connect that has not armed its token yet.
        cancellation.shutdown()
        // A Mac that restarts also stops with a user reason (a session one
        // when it is domain-joined): the record stays, and the next start
        // without the application decides (RestorePolicy). A release deletes
        // it now, and a stop that no restart followed deletes it later, even
        // if nothing starts the session again.
        if released {
            restoreRecord.delete()
        } else if kind == .user {
            let delay = DispatchTimeInterval.milliseconds(Int(RestorePolicy.restartDurationMs))
            DispatchQueue.global(qos: .utility).asyncAfter(
                deadline: .now() + delay
            ) { [ledger = self.ledger, restoreRecord = self.restoreRecord] in
                ledger.confirmRelease(marked: false, deleting: restoreRecord)
            }
        }
        TunnelLog.provider.info("provider stop_reason \(reason.rawValue, privacy: .public)")
        DispatchQueue.global(qos: .userInitiated).async { [self] in
            let group = DispatchGroup()
            for controller in controllers {
                group.enter()
                controller.stopEngine { group.leave() }
            }
            if group.wait(timeout: .now() + PacketTunnelProvider.stopTimeout) == .timedOut {
                localTrace.stage("shutdown_unconfirmed")
            }
            FuzeEngine.stopAll()
            drain.close()
            relay.deactivate(release: true)
            domainRoutes.clear()
            domainRoutes.forget()
            pathObserver.stop()
            // A worker can report a rejected push while stopping. Its
            // cleanup on workQueue may still be behind a settings wait.
            // Finish it before macOS can start another provider.
            restoreRecord.finishStop(released: released)
            localTrace.stage("shutdown_complete")
            completionHandler()
        }
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        let group = DispatchGroup()
        for controller in controllers {
            group.enter()
            controller.systemWillSleep { group.leave() }
        }
        group.notify(queue: .global(qos: .userInitiated)) {
            completionHandler()
        }
    }

    override func wake() {
        for controller in controllers { controller.systemDidWake() }
        recoverAfterNetworkChange()
    }

    // MARK: App messages

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)? = nil) {
        receiveAppMessage(messageData) { reply in
            completionHandler?(reply.encoded())
        }
    }
}

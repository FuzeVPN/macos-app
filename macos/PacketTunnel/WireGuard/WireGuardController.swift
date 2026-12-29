// SPDX-License-Identifier: MPL-2.0
//
// WireGuard-family engine controller: every `wireguard.*` provider method
// of wireguard-channel spec 14.5 that has a provider part. Plain WireGuard,
// Stealth (WireGuard behind the in-process Xray relay) and AmneziaWG all run
// in the Go engine on the provider's utun. The connect state machines live
// in WireGuardConnect.swift.
//
// Threading: requests arrive on the provider's serial work queue (connect,
// reconnect, disconnect, suspend, identity notifications) or on its
// concurrent status queue (trafficStatistics). Engine handles and runtime
// state are guarded by `lock`; a generation counter makes every runtime
// observation that raced with a stop harmless. Path changes arrive on the
// path observer's queue and wakes on the system's wake thread, at the same
// time as requests; `pathLock` serializes the path updates of the engines and
// is taken before `lock`, never inside it. So is `sampleLock`, for the peer
// health samples of the runtime timer and of `session.status`.

import Foundation
import os
import NetworkExtension

/// Provider services the controller relies on.
struct WireGuardServices {
    let trace: LocalTrace
    let resolver: DirectResolver
    let domainRoutes: SplitDomainRoutes
    let options: SessionOptionsStore
    let cancellation: ConnectCancellation
    let sessionOwner: () -> TunnelOwner
    let sessionPhase: () -> TunnelPhase
    /// Whether the OpenVPN engine runs.
    let isOpenVpnRunning: () -> Bool
    /// False if Core could not confirm that its worker ended.
    let stopOpenVpn: () -> Bool
}

/// Bounded wait for an asynchronous completion.
final class WireGuardWaitSlot<Value> {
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

/// The successful result only, never the arguments or credentials. A
/// timed-out caller must identify its own request and the same live engine.
struct WireGuardReceipt {
    let id: String
    let generation: UInt64
    let mutationGeneration: String?
    let result: JSONValue

    init?(_ request: TunnelRequest, reply: TunnelReply, generation: UInt64) {
        guard request.wireGuardDeadlineMs != nil, TunnelMethod.usesWireGuardDeadline(request.method),
              UUID(uuidString: request.id) != nil, reply.id == request.id, reply.ok,
              reply.result?.boolValue != false else { return nil }
        id = request.id
        self.generation = generation
        mutationGeneration = reply.mutationGeneration
        result = reply.result ?? .null
    }

    func confirmed(for requestedID: String?, currentGeneration: UInt64) -> JSONValue? {
        requestedID == id && generation == currentGeneration ? result : nil
    }
}

final class WireGuardController: EngineController {
    struct ReconnectCache {
        var configuration: WireGuardConfiguration
        var binding: IdentityBinding
    }

    struct AmneziaWgCache {
        var configuration: AmneziaWgConfiguration
        var binding: IdentityBinding
    }

    /// An engine that stopped by itself leaves the traffic without a way out
    /// until a tick sees it: the period stays short, and the leeway lets
    /// macOS group the wake-ups with others.
    static let runtimePeriod: TimeInterval = 1
    static let runtimeLeeway = DispatchTimeInterval.milliseconds(250)

    let methodPrefix = TunnelMethod.wireguardPrefix
    let concurrentMethods: Set<String> = [TunnelMethod.wireguard("trafficStatistics")]

    unowned let host: TunnelHost
    let services: WireGuardServices

    let lock = NSLock()
    let runtimeQueue = DispatchQueue(label: "com.fuzevpn.mac.tunnel.wireguard.runtime", qos: .utility)
    /// Serializes the path updates of the relay and of the tunnel: each reads
    /// the interface while holding it, so that the last update applies the
    /// latest path.
    private let pathLock = NSLock()
    /// Held from the reading of a peer health sample until it is applied, so
    /// that samples apply in the order they were read: an older one would
    /// pass for new traffic and clear a stall.
    private let sampleLock = NSLock()

    // Guarded by `lock`.
    var tunnelHandle: Int32 = -1
    var stealthHandle: Int32 = -1
    var activeKind: TunnelOwner = .none
    var activePeer = WireGuardActivePeer()
    var peerHealthy: Bool?
    var lastStatus: EngineStatus?
    var lastStatusAt: UInt64 = 0
    var connectedAt: UInt64 = 0
    var reconnectCount = 0
    var generation: UInt64 = 0
    private var receipt: WireGuardReceipt?
    var diagnosticPhase = "unknown"
    var cleanupState = "not_requested"
    var reconnectCache: ReconnectCache?
    var amneziaWgCache: AmneziaWgCache?
    var runtimeTimer: DispatchSourceTimer?
    var tunnelAddressing: TunnelAddressing?

    private lazy var stealthAvailable: Bool = {
        // A build without the verified Xray-core reports "xray": null.
        guard let info = FuzeEngine.info(), let xray = info["xray"] else { return false }
        return !xray.isNull
    }()

    init(host: TunnelHost, services: WireGuardServices) {
        self.host = host
        self.services = services
    }

    var isStealthAvailable: Bool { stealthAvailable }

    // MARK: EngineController

    var isEngineRunning: Bool {
        lock.lock()
        defer { lock.unlock() }
        return tunnelHandle >= 0 || stealthHandle >= 0
    }

    var isAmneziaWgRunning: Bool {
        lock.lock()
        defer { lock.unlock() }
        return tunnelHandle >= 0 && activeKind == .amneziawg
    }

    func handle(_ request: TunnelRequest) -> TunnelReply {
        let name = String(request.method.dropFirst(methodPrefix.count))
        switch name {
        case "connect", "connectStealth":
            return connect(request, stealth: name == "connectStealth")
        case "connectAmneziaWg":
            return connectAmneziaWg(request)
        case "reconnect":
            return reconnect(request)
        case "disconnect", "suspendForMigration":
            return endConnection(request, release: name == "disconnect")
        case "trafficStatistics":
            return .success(request.id, trafficStatistics())
        case "resetIdentity", "recreateIdentityForAccount", "prepareIdentityForAccount":
            // The application changed the WireGuard identity: a cached
            // configuration must never reconnect with another key.
            if name != "prepareIdentityForAccount" {
                lock.lock()
                reconnectCache = nil
                lock.unlock()
            }
            return .success(request.id)
        case "resetAmneziaWgIdentity":
            if isAmneziaWgRunning { return .failure(request.id, WireGuardFailure.tunnelActive.error()) }
            lock.lock()
            amneziaWgCache = nil
            lock.unlock()
            return .success(request.id)
        case "prepareConnection", "prepareAmneziaWgConnection":
            // Handled by the provider (protection options and standby).
            return .success(request.id)
        default:
            return .failure(request.id, TunnelError("invalid_request", details: ["stage": .string("unknown_method")]))
        }
    }

    func stopEngine(completion: @escaping () -> Void) {
        stopForHandoff()
        completion()
    }

    func stopForHandoff() {
        stopEngines()
        services.domainRoutes.clear()
        host.updatePeerHealth(nil)
    }

    func systemWillSleep(completion: @escaping () -> Void) {
        // The session survives sleep (disconnectOnSleep is false); the engine
        // rebinds its sockets on wake.
        completion()
    }

    func systemDidWake() {
        renewPath(woke: true)
    }

    func defaultPathDidChange() {
        renewPath(woke: false)
    }

    private func renewPath(woke: Bool) {
        // The relay first, so that what the tunnel sends once its sockets are
        // open again reaches the relay's entry over the new path.
        repinRelay(logged: true)
        pathLock.lock()
        defer { pathLock.unlock() }
        lock.lock()
        let handle = tunnelHandle
        lock.unlock()
        guard handle >= 0 else { return }
        let boundInterface = host.physicalInterfaceIndex()
        if woke {
            FuzeEngine.systemWoke(handle, boundInterface: boundInterface)
        } else {
            FuzeEngine.pathChanged(handle, boundInterface: boundInterface)
        }
    }

    /// Once a tunnel started with the physical interface `started` has its
    /// handle: a path change during the start found no tunnel to update.
    func renewPath(ifChangedFrom started: UInt32) {
        pathLock.lock()
        defer { pathLock.unlock() }
        let boundInterface = host.physicalInterfaceIndex()
        guard boundInterface != started else { return }
        lock.lock()
        let handle = tunnelHandle
        lock.unlock()
        guard handle >= 0 else { return }
        FuzeEngine.pathChanged(handle, boundInterface: boundInterface)
    }

    /// Pins the Stealth relay's next entry connections to the current
    /// physical interface (0 when none is known: not pinned) and closes the
    /// open ones. Called after a path change or a wake (`logged`), and once
    /// after the relay starts for a change that found no relay to update.
    func repinRelay(logged: Bool) {
        pathLock.lock()
        defer { pathLock.unlock() }
        lock.lock()
        let relay = stealthHandle
        lock.unlock()
        guard relay >= 0 else { return }
        if logged { TunnelLog.wireguard.info("stealth path_changed") }
        FuzeEngine.stealthPathChanged(relay, boundInterface: host.physicalInterfaceIndex())
    }

    func diagnosticSnapshot() -> [String: JSONValue] {
        lock.lock()
        defer { lock.unlock() }
        let now = MonotonicClock.nowMs()
        var result: [String: JSONValue] = [
            "phase": .string(diagnosticPhase),
            "cleanup_state": .string(cleanupState),
            "reconnect_count": .int(Int64(min(reconnectCount, 1_000_000))),
        ]
        let running = tunnelHandle >= 0
        // The version-1 report cannot name AmneziaWG.
        result["protocol"] = .string(running && activeKind != .amneziawg ? "wireguard" : "unknown")
        result["amneziawg"] = .bool(activeKind == .amneziawg)
        var checks: [JSONValue] = []
        if running, let status = lastStatus {
            let limit: UInt64 = 604_800_000
            let freshness = now &- lastStatusAt
            if freshness <= limit { result["freshness_ms"] = .int(Int64(freshness)) }
            let duration = now &- connectedAt
            if connectedAt != 0 && duration <= limit { result["connection_duration_ms"] = .int(Int64(duration)) }
            let maximumBytes: UInt64 = 9_007_199_254_740_991
            if status.txBytes <= maximumBytes { result["bytes_sent"] = .int(Int64(status.txBytes)) }
            if status.rxBytes <= maximumBytes { result["bytes_received"] = .int(Int64(status.rxBytes)) }
            if status.handshake > 0 {
                let nowUnix = UInt64(max(0, Date().timeIntervalSince1970))
                if let age = WireGuardPeerStats(status).diagnosticHandshakeAgeMs(nowUnix: nowUnix) {
                    result["handshake_age_ms"] = .int(age)
                }
                checks.append(.object(["id": .string("handshake"), "result": .string("passed")]))
            }
        }
        if !checks.isEmpty { result["checks"] = .array(checks) }
        return result
    }

    // MARK: Engine state

    /// Stops the WireGuard-family engines (tunnel first, then relay).
    func stopEngines() {
        // A sample accepted just before this stop must publish its health
        // before ownership changes, never after the next engine does.
        sampleLock.lock()
        lock.lock()
        let stopped = takeEnginesLocked()
        lock.unlock()
        sampleLock.unlock()
        finishStop(stopped)
    }

    /// Stops the engines only if no other operation replaced them since
    /// `expected` was observed. Returns the generation this stop left, nil
    /// when nothing was done.
    func stopEngines(ifGeneration expected: UInt64,
                     closeTunnel: (Int32) -> Void = FuzeEngine.stopTunnel,
                     closeRelay: (Int32) -> Void = FuzeEngine.stopStealth) -> UInt64? {
        sampleLock.lock()
        lock.lock()
        guard generation == expected else {
            lock.unlock()
            sampleLock.unlock()
            return nil
        }
        // Keep the handle visible to a handoff until the utun is free.
        // No other stop can advance the generation under sampleLock.
        let kind = activeKind
        let handle = tunnelHandle
        lock.unlock()
        if handle >= 0 { closeTunnel(handle) }
        host.engineReleasedTunnel(owner: kind)
        lock.lock()
        let stopped = takeEnginesLocked()
        let left = generation
        lock.unlock()
        sampleLock.unlock()
        stopped.timer?.cancel()
        if stopped.relay >= 0 { closeRelay(stopped.relay) }
        return left
    }

    private func takeEnginesLocked() -> (tunnel: Int32, relay: Int32, timer: DispatchSourceTimer?) {
        let result = (tunnel: tunnelHandle, relay: stealthHandle, timer: runtimeTimer)
        receipt = nil
        tunnelHandle = -1
        stealthHandle = -1
        activeKind = .none
        activePeer.stopped()
        peerHealthy = nil
        lastStatus = nil
        runtimeTimer = nil
        tunnelAddressing = nil
        generation &+= 1
        if result.tunnel >= 0 || result.relay >= 0 {
            cleanupState = "completed"
            diagnosticPhase = "cleanup"
        }
        return result
    }

    private func finishStop(_ stopped: (tunnel: Int32, relay: Int32, timer: DispatchSourceTimer?)) {
        stopped.timer?.cancel()
        if stopped.tunnel >= 0 { FuzeEngine.stopTunnel(stopped.tunnel) }
        if stopped.relay >= 0 { FuzeEngine.stopStealth(stopped.relay) }
    }

    // MARK: Runtime

    func startRuntime() {
        let timer = DispatchSource.makeTimerSource(queue: runtimeQueue)
        timer.schedule(deadline: .now() + WireGuardController.runtimePeriod,
                       repeating: WireGuardController.runtimePeriod,
                       leeway: WireGuardController.runtimeLeeway)
        timer.setEventHandler { [weak self] in
            self?.runtimeTick()
        }
        lock.lock()
        let previous = runtimeTimer
        runtimeTimer = timer
        lock.unlock()
        previous?.cancel()
        timer.resume()
    }

    private enum Observation {
        /// No tunnel runs, or it was replaced during the reading.
        case none
        case peer(healthy: Bool)
        /// The engine of `generation` stopped by itself.
        case stopped(kind: TunnelOwner, generation: UInt64)
    }

    /// Reads one status sample of the running tunnel and applies it to the
    /// peer health.
    private func observeEngine(read: ((Int32) -> EngineStatus?)? = nil) -> Observation {
        sampleLock.lock()
        defer { sampleLock.unlock() }
        lock.lock()
        let handle = activePeer.isActive ? tunnelHandle : -1
        let expected = generation
        let kind = activeKind
        lock.unlock()
        guard handle >= 0 else { return .none }
        let reading: EngineStatus?
        if let read = read { reading = read(handle) }
        else { reading = try? FuzeEngine.status(handle).get() }
        let networkAvailable = host.isPhysicalNetworkAvailable()
        lock.lock()
        guard generation == expected, tunnelHandle == handle else {
            lock.unlock()
            return .none
        }
        let now = MonotonicClock.nowMs()
        guard let sample = reading, sample.stoppedCode == FuzeCode.ok else {
            // A status request can notice the stop before the timer. Keep
            // final byte counts when available, never the former handshake
            // or health. Only the timer closes the engine and its relay.
            peerHealthy = false
            lastStatus = reading
            lastStatus?.lastHandshakeUnixSeconds = 0
            lastStatus?.lastHandshakeNanoseconds = 0
            lastStatusAt = now
            lock.unlock()
            host.updatePeerHealth(false)
            return .stopped(kind: kind, generation: expected)
        }
        lastStatus = sample
        lastStatusAt = now
        let healthy = activePeer.observe(WireGuardPeerStats(sample), networkAvailable: networkAvailable, nowMs: now)
        peerHealthy = healthy
        lock.unlock()
        host.updatePeerHealth(healthy)
        return .peer(healthy: healthy)
    }

    /// One observation: peer health, or the detection of an engine that
    /// stopped by itself. The Stealth relay never stops by itself: an
    /// unreachable entry shows as missing traffic (peer health).
    private func runtimeTick() {
        guard case .stopped(let kind, let expected) = observeEngine() else { return }
        // The engine stopped without being asked to. Stopping the Stealth
        // relay takes up to 2 s: the next connection may have begun by then,
        // with its own gate, peer health and settings. This gate is the one
        // of `expected`: a connection opens its own after a new generation.
        let gate = services.domainRoutes.gate
        guard let left = stopEngines(ifGeneration: expected) else { return }
        let error = WireGuardFailure.serviceFailure.error()
        TunnelLog.wireguard.error("wireguard engine_stopped")
        services.trace.record(area: "wireguard", event: "engine_stopped", code: error.code)
        services.domainRoutes.clear(ifGate: gate)
        host.engineDidStopUnexpectedly(owner: kind, error: error) { [weak self] in
            self?.isGeneration(left) ?? false
        }
    }

    func isGeneration(_ expected: UInt64) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return generation == expected
    }

    /// One peer health observation for `session.status` (nil = unknown).
    /// Runtime cleanup may still be pending when a stop is observed here.
    func observePeerHealth(read: ((Int32) -> EngineStatus?)? = nil) -> Bool? {
        switch observeEngine(read: read) {
        case .none:
            return nil
        case .peer(let healthy):
            return healthy
        case .stopped:
            return false
        }
    }

    func rememberConnection(_ request: TunnelRequest, reply: TunnelReply) {
        lock.lock()
        defer { lock.unlock() }
        guard tunnelHandle >= 0, activePeer.isActive,
              let success = WireGuardReceipt(request, reply: reply, generation: generation) else { return }
        receipt = success
    }

    func confirmConnection(for id: String?) -> WireGuardReceipt? {
        guard case .peer(true) = observeEngine() else { return nil }
        lock.lock()
        defer { lock.unlock() }
        guard let receipt = receipt, receipt.confirmed(for: id, currentGeneration: generation) != nil else { return nil }
        return receipt
    }

    /// `{received, sent}` of the running tunnel, or null.
    func trafficStatistics() -> JSONValue {
        lock.lock()
        let handle = tunnelHandle
        let active = activePeer.isActive
        lock.unlock()
        guard handle >= 0, active, services.sessionPhase() == .tunnel,
              case .success(let sample) = FuzeEngine.status(handle), sample.stoppedCode == FuzeCode.ok else {
            return .null
        }
        return .object([
            "received": .int(Int64(clamping: sample.rxBytes)),
            "sent": .int(Int64(clamping: sample.txBytes)),
        ])
    }

    // MARK: Settings helpers

    /// Applies settings and waits; returns the NSError code on failure
    /// (ECANCELED when `isCurrent` refused them at their turn).
    func applySettingsAndWait(_ plan: RoutePlan, deadline: UInt64 = .max,
                              ifCurrent isCurrent: @escaping () -> Bool = { true }) -> Int? {
        guard MonotonicClock.nowMs() < deadline else { return Int(ETIMEDOUT) }
        let slot = WireGuardWaitSlot<Int?>()
        host.applyNetworkSettings(plan, ifCurrent: {
            MonotonicClock.nowMs() < deadline && isCurrent()
        }) { error in
            slot.fill(error.map { ($0 as NSError).code })
        }
        guard let result = slot.wait(timeout: WireGuardDeadlines.settingsWait(until: deadline)) else {
            return Int(ETIMEDOUT)
        }
        return result ?? nil
    }

    /// Re-applies the standby settings of the current options and waits.
    func enterStandbyAndWait(deadline: UInt64 = .max) -> TunnelError? {
        let slot = WireGuardWaitSlot<TunnelError?>()
        host.enterStandby { error in
            slot.fill(error)
        }
        guard let result = slot.wait(timeout: WireGuardDeadlines.settingsWait(until: deadline)) else {
            return TunnelError.stage("network_protection_failed", "network_settings", osError: Int(ETIMEDOUT))
        }
        return result ?? nil
    }

    static func osError(of error: TunnelError) -> Int {
        Int(error.details?["os_error"]?.intValue ?? 0)
    }

    /// Whether the tunnel of `expected` is still the one of the session.
    private func isTunnelCurrent(generation expected: UInt64) -> Bool {
        lock.lock()
        let current = generation == expected && tunnelHandle >= 0
        lock.unlock()
        return current && services.sessionPhase() == .tunnel
    }

    /// Re-applies the tunnel settings after split domains learned addresses,
    /// and waits. False when they are not in force. A tunnel that stops
    /// meanwhile keeps the standby settings that follow it.
    func reapplyTunnelSettings(generation expected: UInt64) -> Bool {
        lock.lock()
        let addressing = tunnelAddressing
        lock.unlock()
        guard let addressing = addressing, isTunnelCurrent(generation: expected) else { return false }
        let plan = RoutePlanner.tunnelPlan(services.options.current, addressing: addressing,
                                           learned: services.domainRoutes.prefixes)
        let failure = applySettingsAndWait(plan, ifCurrent: { [weak self] in
            self?.isTunnelCurrent(generation: expected) ?? false
        })
        guard let code = failure else { return true }
        if code != Int(ECANCELED) {
            TunnelLog.wireguard.error("wireguard domain_routes_apply_failed")
            services.trace.record(area: "wireguard", event: "domain_routes_failed")
        }
        return false
    }

    // MARK: Disconnect and suspend

    /// Withdraw the live session before stopping the tunnel and Stealth
    /// relay. The drain must still wait for both engines to release the utun.
    static func finish(owner: TunnelOwner, release: Bool, publish: (TunnelOwner, TunnelPhase, Bool) -> Void,
                       stop: () -> Void, armStandby: () -> TunnelError?) -> TunnelError? {
        guard owner != .openvpn else { return nil }
        return EngineHandoff.prepare(
            from: owner, to: release ? .none : owner, publish: publish,
            stop: { stop(); return true }, configure: {}, armStandby: armStandby)
    }

    private func endConnection(_ request: TunnelRequest, release: Bool) -> TunnelReply {
        if let error = WireGuardController.finish(
            owner: services.sessionOwner(), release: release, publish: host.updateSession,
            stop: {
                lock.lock()
                reconnectCache = nil
                amneziaWgCache = nil
                lock.unlock()
                stopForHandoff()
            }, armStandby: { enterStandbyAndWait() }
        ) {
            return .failure(request.id, WireGuardFailure.networkProtectionFailure(
                osError: WireGuardController.osError(of: error)).error())
        }
        return .success(request.id)
    }
}

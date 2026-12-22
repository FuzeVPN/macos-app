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
// time as requests; `relayPathLock` serializes the Stealth relay's path
// updates and is taken before `lock`, never inside it.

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
    /// Stops the OpenVPN engine, keeping the session; returns once stopped.
    let stopOpenVpn: () -> Void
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

final class WireGuardController: EngineController {
    struct ReconnectCache {
        var configuration: WireGuardConfiguration
        var binding: IdentityBinding
    }

    struct AmneziaWgCache {
        var configuration: AmneziaWgConfiguration
        var binding: IdentityBinding
    }

    static let runtimePeriod: TimeInterval = 1
    static let settingsTimeout: TimeInterval = 20

    let methodPrefix = TunnelMethod.wireguardPrefix
    let concurrentMethods: Set<String> = [TunnelMethod.wireguard("trafficStatistics")]

    unowned let host: TunnelHost
    let services: WireGuardServices

    let lock = NSLock()
    let runtimeQueue = DispatchQueue(label: "com.fuzevpn.mac.tunnel.wireguard.runtime", qos: .utility)
    /// Serializes the relay's path updates: each reads the interface while
    /// holding it, so that the last update applies the latest path.
    private let relayPathLock = NSLock()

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

    func handle(_ request: TunnelRequest, reply: @escaping (TunnelReply) -> Void) {
        let name = String(request.method.dropFirst(methodPrefix.count))
        switch name {
        case "connect", "connectStealth":
            reply(connect(request, stealth: name == "connectStealth"))
        case "connectAmneziaWg":
            reply(connectAmneziaWg(request))
        case "reconnect":
            reply(reconnect(request))
        case "disconnect":
            reply(disconnect(request))
        case "suspendForMigration":
            reply(suspendForMigration(request))
        case "trafficStatistics":
            reply(.success(request.id, trafficStatistics()))
        case "resetIdentity", "recreateIdentityForAccount", "prepareIdentityForAccount":
            // The application changed the WireGuard identity: a cached
            // configuration must never reconnect with another key.
            if name != "prepareIdentityForAccount" {
                lock.lock()
                reconnectCache = nil
                lock.unlock()
            }
            reply(.success(request.id))
        case "resetAmneziaWgIdentity":
            if isAmneziaWgRunning {
                reply(.failure(request.id, WireGuardFailure.tunnelActive.error()))
            } else {
                lock.lock()
                amneziaWgCache = nil
                lock.unlock()
                reply(.success(request.id))
            }
        case "prepareConnection", "prepareAmneziaWgConnection":
            // Handled by the provider (protection options and standby).
            reply(.success(request.id))
        default:
            reply(.failure(request.id, TunnelError("invalid_request", details: ["stage": .string("unknown_method")])))
        }
    }

    func stopEngine(completion: @escaping () -> Void) {
        stopEngines()
        services.domainRoutes.clear()
        host.updatePeerHealth(nil)
        completion()
    }

    func systemWillSleep(completion: @escaping () -> Void) {
        // The session survives sleep (disconnectOnSleep is false); the engine
        // rebinds its sockets on wake.
        completion()
    }

    func systemDidWake() {
        defaultPathDidChange()
    }

    func defaultPathDidChange() {
        // The relay first, so that the keepalives of the tunnel rebind below
        // reach its entry over the new path.
        repinRelay(logged: true)
        lock.lock()
        let handle = tunnelHandle
        lock.unlock()
        if handle >= 0 { FuzeEngine.pathChanged(handle) }
    }

    /// Pins the Stealth relay's next entry connections to the current
    /// physical interface (0 when none is known: not pinned) and closes the
    /// open ones. Called after a path change or a wake (`logged`), and once
    /// after the relay starts for a change that found no relay to update.
    func repinRelay(logged: Bool) {
        relayPathLock.lock()
        defer { relayPathLock.unlock() }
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
                let age = nowUnix >= status.handshake ? (nowUnix - status.handshake) * 1000 : 0
                if age <= limit {
                    result["handshake_age_ms"] = .int(Int64(age))
                    checks.append(.object(["id": .string("handshake"), "result": .string("passed")]))
                }
            }
        }
        if !checks.isEmpty { result["checks"] = .array(checks) }
        return result
    }

    // MARK: Engine state

    /// Stops the WireGuard-family engines (tunnel first, then relay).
    func stopEngines() {
        lock.lock()
        let stopped = takeEnginesLocked()
        lock.unlock()
        finishStop(stopped)
    }

    /// Stops the engines only if no other operation replaced them since
    /// `expected` was observed. Returns false when nothing was done.
    @discardableResult
    func stopEngines(ifGeneration expected: UInt64) -> Bool {
        lock.lock()
        guard generation == expected else {
            lock.unlock()
            return false
        }
        let stopped = takeEnginesLocked()
        lock.unlock()
        finishStop(stopped)
        return true
    }

    private func takeEnginesLocked() -> (tunnel: Int32, relay: Int32, timer: DispatchSourceTimer?) {
        let result = (tunnel: tunnelHandle, relay: stealthHandle, timer: runtimeTimer)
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
                       repeating: WireGuardController.runtimePeriod)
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

    /// One status sample: peer health, or the detection of an engine that
    /// stopped by itself. The Stealth relay never stops by itself: an
    /// unreachable entry shows as missing traffic (peer health).
    private func runtimeTick() {
        lock.lock()
        let handle = tunnelHandle
        let expected = generation
        let kind = activeKind
        lock.unlock()
        guard handle >= 0 else { return }
        if case .success(let sample) = FuzeEngine.status(handle), sample.stoppedCode == FuzeCode.ok {
            lock.lock()
            guard generation == expected else {
                lock.unlock()
                return
            }
            let now = MonotonicClock.nowMs()
            lastStatus = sample
            lastStatusAt = now
            let healthy = activePeer.observe(WireGuardPeerStats(sample), nowMs: now)
            peerHealthy = healthy
            lock.unlock()
            host.updatePeerHealth(healthy)
            return
        }
        // The engine stopped without being asked to.
        guard stopEngines(ifGeneration: expected) else { return }
        TunnelLog.wireguard.error("wireguard engine_stopped")
        services.domainRoutes.clear()
        host.updatePeerHealth(nil)
        host.engineDidStopUnexpectedly(owner: kind, error: WireGuardFailure.serviceFailure.error())
    }

    /// One peer health observation for `session.status` (nil = unknown).
    func observePeerHealth() -> Bool? {
        lock.lock()
        let handle = tunnelHandle
        let expected = generation
        let active = activePeer.isActive
        let previous = peerHealthy
        lock.unlock()
        guard handle >= 0, active else { return nil }
        guard case .success(let sample) = FuzeEngine.status(handle), sample.stoppedCode == FuzeCode.ok else {
            return previous
        }
        lock.lock()
        defer { lock.unlock() }
        guard generation == expected else { return peerHealthy }
        let now = MonotonicClock.nowMs()
        lastStatus = sample
        lastStatusAt = now
        let healthy = activePeer.observe(WireGuardPeerStats(sample), nowMs: now)
        peerHealthy = healthy
        return healthy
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
    func applySettingsAndWait(_ settings: NEPacketTunnelNetworkSettings,
                              ifCurrent isCurrent: @escaping () -> Bool = { true }) -> Int? {
        let slot = WireGuardWaitSlot<Int?>()
        host.applyNetworkSettings(settings, ifCurrent: isCurrent) { error in
            slot.fill(error.map { ($0 as NSError).code })
        }
        guard let result = slot.wait(timeout: WireGuardController.settingsTimeout) else {
            return Int(ETIMEDOUT)
        }
        return result ?? nil
    }

    /// Re-applies the standby settings of the current options and waits.
    func enterStandbyAndWait() -> TunnelError? {
        let slot = WireGuardWaitSlot<TunnelError?>()
        host.enterStandby { error in
            slot.fill(error)
        }
        guard let result = slot.wait(timeout: WireGuardController.settingsTimeout) else {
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
        let failure = applySettingsAndWait(RoutePlanner.networkSettings(plan), ifCurrent: { [weak self] in
            self?.isTunnelCurrent(generation: expected) ?? false
        })
        guard let code = failure else { return true }
        if code != Int(ECANCELED) {
            TunnelLog.wireguard.error("wireguard domain_routes_apply_failed")
        }
        return false
    }

    // MARK: Disconnect and suspend

    private func disconnect(_ request: TunnelRequest) -> TunnelReply {
        lock.lock()
        reconnectCache = nil
        amneziaWgCache = nil
        lock.unlock()
        stopEngines()
        services.domainRoutes.clear()
        host.updatePeerHealth(nil)
        host.updateSession(owner: .none, phase: .standby, engineRunning: false)
        if let error = enterStandbyAndWait() {
            return .failure(request.id, WireGuardFailure.networkProtectionFailure(
                osError: WireGuardController.osError(of: error)).error())
        }
        return .success(request.id)
    }

    /// Stops the engines and clears the caches, keeping the session and its
    /// standby protection whatever the kill switch.
    private func suspendForMigration(_ request: TunnelRequest) -> TunnelReply {
        lock.lock()
        reconnectCache = nil
        amneziaWgCache = nil
        lock.unlock()
        stopEngines()
        services.domainRoutes.clear()
        host.updatePeerHealth(nil)
        host.updateSession(owner: services.sessionOwner(), phase: .standby, engineRunning: false)
        if let error = enterStandbyAndWait() {
            return .failure(request.id, WireGuardFailure.networkProtectionFailure(
                osError: WireGuardController.osError(of: error)).error())
        }
        return .success(request.id)
    }
}

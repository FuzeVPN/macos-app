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
    let options = SessionOptionsStore(SessionProtection.failClosed)
    let cancellation = ConnectCancellation()
    let drain = StandbyDrain()
    let pathObserver = PathObserver()
    let workQueue = DispatchQueue(label: "com.fuzevpn.mac.tunnel.work", qos: .userInitiated)
    let statusQueue = DispatchQueue(label: "com.fuzevpn.mac.tunnel.status", qos: .userInitiated,
                                    attributes: .concurrent)
    private let settingsQueue = DispatchQueue(label: "com.fuzevpn.mac.tunnel.settings", qos: .userInitiated)

    // Created once in init, after super.init (they refer to the provider).
    private(set) var resolver: DirectResolver!
    private(set) var relay: ApiRelay!
    private(set) var domainRoutes: SplitDomainRoutes!
    private(set) var wireGuard: WireGuardController!
    private(set) var openVpn: OpenVpnController!

    // Session state, guarded by `stateLock`.
    let stateLock = NSLock()
    private(set) var owner: TunnelOwner = .none
    private(set) var phase: TunnelPhase = .standby
    private(set) var engineRunning = false
    private(set) var peerHealthy: Bool?
    var connectInFlight = false
    var pendingSerial = 0
    private var lastStandbyPlan: RoutePlan?
    private(set) var appliedDns: [String] = []
    /// Interface addresses of the last settings applied without error.
    private(set) var appliedIpv4: [String] = []
    private(set) var appliedIpv6: [String] = []
    private var cachedUtun: Int32 = -1
    var apiAddresses: (addresses: [String], at: UInt64)?
    /// "wireguard" or "openvpn" while a cancellable request is served.
    var cancellableFamily: String?

    override init() {
        let directory = ExtensionStorage.directory()
        localTrace = LocalTrace(directory: directory)
        restoreRecord = RestoreRecord(directory: directory)
        super.init()
        let resolver = DirectResolver(
            interfaceIndex: { [unowned self] in self.physicalInterfaceIndex() },
            interfaceName: { [unowned self] in self.pathObserver.current.interfaceName })
        self.resolver = resolver
        relay = ApiRelay(physicalInterface: { [unowned self] in self.pathObserver.physicalInterface })
        domainRoutes = SplitDomainRoutes(resolver: resolver)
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
            stopOpenVpn: { [unowned self] in self.stopController(self.openVpn) }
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

    func setOwner(_ newOwner: TunnelOwner) {
        stateLock.lock()
        owner = newOwner
        stateLock.unlock()
    }

    /// Stops one controller's engine and waits (bounded).
    func stopController(_ controller: EngineController) {
        let done = DispatchSemaphore(value: 0)
        controller.stopEngine { done.signal() }
        if done.wait(timeout: .now() + PacketTunnelProvider.stopTimeout) == .timedOut {
            TunnelLog.provider.error("provider engine_stop_timeout")
        }
    }

    // MARK: TunnelHost

    func utunFileDescriptor() -> Int32? {
        stateLock.lock()
        let cached = cachedUtun
        stateLock.unlock()
        if cached >= 0 && PacketTunnelProvider.interfaceName(of: cached) != nil { return cached }
        let found = fz_find_utun_fd()
        guard found >= 0 else { return nil }
        stateLock.lock()
        cachedUtun = found
        stateLock.unlock()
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

    func applyNetworkSettings(_ settings: NEPacketTunnelNetworkSettings?, completion: @escaping (Error?) -> Void) {
        stateLock.lock()
        lastStandbyPlan = nil
        stateLock.unlock()
        applySerialized(settings, completion: completion)
    }

    /// Applies settings one at a time; completions run on NE's queue.
    private func applySerialized(_ settings: NEPacketTunnelNetworkSettings?,
                                 completion: @escaping (Error?) -> Void) {
        settingsQueue.async { [weak self] in
            guard let self = self else {
                completion(NSError(domain: TunnelIPC.errorDomain, code: Int(ECANCELED)))
                return
            }
            let done = DispatchSemaphore(value: 0)
            let servers = settings?.dnsSettings?.servers ?? []
            let ipv4 = settings?.ipv4Settings?.addresses ?? []
            let ipv6 = settings?.ipv6Settings?.addresses ?? []
            self.setTunnelNetworkSettings(settings) { [weak self] error in
                if error == nil, let self = self {
                    self.stateLock.lock()
                    self.appliedDns = servers
                    self.appliedIpv4 = ipv4
                    self.appliedIpv6 = ipv6
                    self.stateLock.unlock()
                }
                completion(error)
                done.signal()
            }
            if done.wait(timeout: .now() + PacketTunnelProvider.settingsTimeout) == .timedOut {
                TunnelLog.provider.error("provider settings_timeout")
            }
        }
    }

    func enterStandby(completion: @escaping (TunnelError?) -> Void) {
        let plan = RoutePlanner.standbyPlan(options.current, learned: [])
        stateLock.lock()
        let unchanged = lastStandbyPlan == plan
        stateLock.unlock()
        if unchanged {
            markStandby()
            completion(nil)
            return
        }
        applySerialized(RoutePlanner.networkSettings(plan)) { [weak self] error in
            guard let self = self else {
                completion(TunnelError("tunnel_failure"))
                return
            }
            if let error = error {
                TunnelLog.provider.error("provider standby_settings_failed")
                completion(PacketTunnelProvider.settingsFailure(error))
                return
            }
            self.stateLock.lock()
            self.lastStandbyPlan = plan
            self.stateLock.unlock()
            self.markStandby()
            completion(nil)
        }
    }

    /// network_protection_failed with the `setTunnelNetworkSettings` error.
    static func settingsFailure(_ error: Error) -> TunnelError {
        WireGuardFailure.networkProtectionFailure(osError: (error as NSError).code).error()
    }

    private func markStandby() {
        stateLock.lock()
        let currentOwner = owner
        stateLock.unlock()
        updateSession(owner: currentOwner, phase: .standby, engineRunning: false)
        updatePeerHealth(nil)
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
        stateLock.lock()
        owner = newOwner
        phase = newPhase
        engineRunning = running
        if !running { peerHealthy = nil }
        stateLock.unlock()
        if newPhase == .standby {
            // Drain only in standby: no engine reads the utun.
            if let fd = utunFileDescriptor() { drain.start(fileDescriptor: fd) }
        } else {
            drain.stop()
        }
        if newPhase == .tunnel {
            // The control plane is reachable through the tunnel again.
            relay.deactivate()
            clearApiAddresses()
        }
    }

    func updatePeerHealth(_ healthy: Bool?) {
        stateLock.lock()
        peerHealthy = healthy
        stateLock.unlock()
    }

    func trace(area: String, event: String, code: String?) {
        localTrace.record(area: area, event: event, code: code)
    }

    func engineDidStopUnexpectedly(owner stoppedOwner: TunnelOwner, error: TunnelError) {
        TunnelLog.provider.error("provider engine_stopped \(error.code, privacy: .public)")
        stateLock.lock()
        engineRunning = false
        peerHealthy = nil
        stateLock.unlock()
        let current = options.current
        if current.killSwitch || current.ipv4Only {
            // Keep the protection; the application reconnects or disconnects.
            enterStandby { failure in
                if failure != nil {
                    TunnelLog.provider.error("provider standby_after_stop_failed")
                }
            }
        } else {
            cancelTunnelWithError(error.nsError)
        }
    }

    func physicalInterfaceIndex() -> UInt32 {
        pathObserver.current.interfaceIndex
    }

    // MARK: Lifecycle

    override func startTunnel(options startOptions: [String: NSObject]?,
                              completionHandler: @escaping (Error?) -> Void) {
        FuzeEngine.installLogger()
        localTrace.stage("broker_ready")
        pathObserver.start { [weak self] _, _ in
            guard let self = self else { return }
            for controller in self.controllers { controller.defaultPathDidChange() }
            self.clearApiAddresses()
        }
        var request: TunnelRequest?
        if let raw = startOptions?[TunnelIPC.startOptionKey] {
            guard let text = raw as? String, let data = text.data(using: .utf8),
                  let decoded = try? TunnelRequest.decode(data),
                  PacketTunnelProvider.prepareMethods.contains(decoded.method) else {
                completionHandler(TunnelError("invalid_request", details: ["stage": .string("start_options")]).nsError)
                return
            }
            request = decoded
        }
        workQueue.async { [weak self] in
            guard let self = self else {
                completionHandler(TunnelError("tunnel_failure").nsError)
                return
            }
            if let request = request {
                self.startWithRequest(request, completion: completionHandler)
            } else {
                self.startOnDemand(completion: completionHandler)
            }
        }
    }

    /// First request of the session (a prepare-class request).
    private func startWithRequest(_ request: TunnelRequest, completion: @escaping (Error?) -> Void) {
        processSerial(request) { reply in
            if reply.ok {
                completion(nil)
            } else {
                completion((reply.error ?? TunnelError("tunnel_failure")).nsError)
            }
        }
    }

    /// Start without a request: on demand, or after a reboot or a crash.
    private func startOnDemand(completion: @escaping (Error?) -> Void) {
        let (persistedOwner, persistedProtection) = persistedConfiguration()
        options.current = persistedProtection
        setOwner(persistedOwner)
        if let error = enterStandbyAndWait() {
            completion(error.nsError)
            return
        }
        completion(nil)
        // DESIGN 2.6: reconnect by itself only behind the kill switch.
        guard persistedProtection.killSwitch, let record = restoreRecord.load() else { return }
        workQueue.async { [weak self] in
            self?.processSerial(record) { reply in
                if !reply.ok {
                    TunnelLog.provider.error("provider restore_failed \(reply.error?.code ?? "unknown", privacy: .public)")
                }
            }
        }
    }

    /// Owner and protection saved by the application in providerConfiguration:
    /// {"owner", "protection": {flags}, "split": {"mode", "routes", "domains",
    /// "lan"} when a split policy is active}.
    func persistedConfiguration() -> (TunnelOwner, SessionProtection) {
        guard let tunnelProtocol = protocolConfiguration as? NETunnelProviderProtocol,
              let configuration = tunnelProtocol.providerConfiguration else {
            return (.none, .failClosed)
        }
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
        // The split policy is saved beside the flags; an unreadable one keeps
        // the LAN-only policy above (never a wider exception).
        if let split = configuration["split"] as? [String: Any],
           let mode = split["mode"] as? String,
           let policy = SplitTunnelPolicy.decode(
               mode: mode,
               ranges: split["routes"] as? [String] ?? [],
               domains: split["domains"] as? [String] ?? [],
               allowLan: split["lan"] as? Bool ?? false) {
            protection.split = policy
        }
        return (persistedOwner, protection)
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        localTrace.stage("shutdown_pending")
        cancellation.request()
        switch reason {
        case .userInitiated, .configurationRemoved, .configurationDisabled, .userLogout, .userSwitch:
            // An explicit stop, an uninstall or another user: the keys of the
            // last connection must not outlive the session.
            restoreRecord.delete()
        default:
            break
        }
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
            drain.stop()
            relay.deactivate(release: true)
            domainRoutes.clear()
            pathObserver.stop()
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
        clearApiAddresses()
        for controller in controllers { controller.systemDidWake() }
    }

    // MARK: App messages

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)? = nil) {
        receiveAppMessage(messageData) { reply in
            completionHandler?(reply.encoded())
        }
    }

    // MARK: API addresses

    func clearApiAddresses() {
        stateLock.lock()
        apiAddresses = nil
        stateLock.unlock()
    }
}

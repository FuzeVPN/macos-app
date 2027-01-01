// SPDX-License-Identifier: MPL-2.0
//
// Observes the physical network with NWPathMonitor. macOS is expected to
// keep the provider's own sockets out of its tunnel, so the monitor of this
// process reports the physical interfaces; tunnel interfaces are skipped
// anyway. The index feeds IP_BOUND_IF for the outer sockets (OpenVPN, the
// Stealth relay's entry connections, direct DNS); the interface feeds
// requiredInterface for the API relay. The Stealth relay receives each
// reported change through fuze_stealth_path_changed.
//
// The monitor may not tell another network on the same interface, and macOS
// keeps a connection from an address that is gone open without a word: the
// addresses are followed in SCDynamicStore.

import Foundation
import Network
import SystemConfiguration

final class PathObserver {
    struct State: Equatable {
        var satisfied = false
        var interfaceIndex: UInt32 = 0
        var interfaceName: String?
    }

    /// What the connections of the physical interface rely on.
    struct Addressing: Equatable {
        /// Without the link-local ones.
        var ipv4: Set<String> = []
        /// Also without those macOS replaces by itself (temporary) or stops
        /// using (deprecated): the stable one of a network tells it apart.
        var ipv6: Set<String> = []
        var routers: Set<String> = []
    }

    /// What the callback of the store reaches, which can outlive the observer.
    private final class Link {
        weak var observer: PathObserver?

        init(_ observer: PathObserver) { self.observer = observer }
    }

    /// A new address comes with several changes of the store.
    private static let addressBurst = DispatchTimeInterval.milliseconds(500)

    /// Created by each start(): a cancelled monitor never runs again.
    private var monitor: NWPathMonitor?
    private let queue = DispatchQueue(label: "com.fuzevpn.app.tunnel.path")
    private let lock = NSLock()
    private var state = State()
    private var interface: NWInterface?
    private var ipv6Only = false
    private var started = false
    /// Whether the first path since start() was seen: only that one is not
    /// reported.
    private var delivered = false
    private var onChange: ((State) -> Void)?
    private var store: SCDynamicStore?
    // `queue` only.
    private var addressing = Addressing()
    private var addressCheckScheduled = false

    deinit {
        if let store = store { _ = SCDynamicStoreSetDispatchQueue(store, nil) }
    }

    /// `onChange` runs on a private queue after every change of the
    /// physical interface or of its availability, the return of an
    /// interface after a period without one included (not for the first
    /// path), and after the loss of an address its connections can use.
    func start(onChange: @escaping (State) -> Void) {
        let monitor = NWPathMonitor()
        lock.lock()
        if started {
            lock.unlock()
            return
        }
        started = true
        delivered = false
        self.monitor = monitor
        self.onChange = onChange
        store = makeStore()
        lock.unlock()
        monitor.pathUpdateHandler = { [weak self, weak monitor] path in
            guard let monitor = monitor else { return }
            self?.update(path, from: monitor)
        }
        monitor.start(queue: queue)
    }

    func stop() {
        lock.lock()
        let running = monitor
        let followed = store
        monitor = nil
        store = nil
        started = false
        onChange = nil
        lock.unlock()
        running?.cancel()
        if let followed = followed {
            // On the queue, which may be reading it.
            queue.async { _ = SCDynamicStoreSetDispatchQueue(followed, nil) }
        }
    }

    var current: State {
        lock.lock()
        defer { lock.unlock() }
        return state
    }

    /// Physical interface for NWParameters.requiredInterface.
    var physicalInterface: NWInterface? {
        lock.lock()
        defer { lock.unlock() }
        return interface
    }

    /// Only a live, satisfied path may supply the DNS service and the socket
    /// binding. Read them together with the address-family preference.
    var resolverPath: DirectResolver.Path? {
        lock.lock()
        defer { lock.unlock() }
        guard started, delivered, state.satisfied, let name = state.interfaceName else { return nil }
        return DirectResolver.Path(interfaceIndex: state.interfaceIndex, interfaceName: name, ipv6Only: ipv6Only)
    }

    private static func isTunnel(_ name: String, _ type: NWInterface.InterfaceType) -> Bool {
        name.hasPrefix("utun") || name.hasPrefix("ipsec") || name.hasPrefix("ppp") ||
            name.hasPrefix("lo") || type == .loopback
    }

    /// Position of the physical interface in the list of a path, which macOS
    /// orders by preference: the first of a known type, or else the first
    /// that is no tunnel. A ppp one comes last, when nothing else is listed:
    /// it is the link of a Mac on PPPoE or a modem, but also an L2TP VPN.
    static func physicalIndex(among interfaces: [(name: String, type: NWInterface.InterfaceType)]) -> Int? {
        interfaces.firstIndex { !isTunnel($0.name, $0.type) && $0.type != .other }
            ?? interfaces.firstIndex { !isTunnel($0.name, $0.type) }
            ?? interfaces.firstIndex { $0.name.hasPrefix("ppp") }
    }

    private func update(_ path: Network.NWPath, from source: NWPathMonitor) {
        let interfaces = path.availableInterfaces
        let physical = PathObserver.physicalIndex(among: interfaces.map { (name: $0.name, type: $0.type) })
            .map { interfaces[$0] }
        var next = State()
        next.satisfied = path.status == .satisfied && physical != nil
        if let physical = physical {
            next.interfaceIndex = UInt32(clamping: physical.index)
            next.interfaceName = physical.name
        }
        lock.lock()
        guard monitor === source else {
            lock.unlock()
            return
        }
        let previous = state
        let first = !delivered
        delivered = true
        state = next
        interface = physical
        ipv6Only = next.satisfied && path.supportsIPv6 && !path.supportsIPv4
        let handler = onChange
        lock.unlock()
        guard first || previous != next else {
            scheduleAddressCheck()
            return
        }
        addressing = readAddressing(of: next)
        if !first { handler?(next) }
    }

    // MARK: Addresses

    /// The store, whose changes of addresses arrive on `queue`. Without it
    /// only the changes of the path are reported.
    private func makeStore() -> SCDynamicStore? {
        let link = Link(self)
        var context = SCDynamicStoreContext(
            version: 0,
            info: Unmanaged.passUnretained(link).toOpaque(),
            retain: { UnsafeRawPointer(Unmanaged<Link>.fromOpaque($0).retain().toOpaque()) },
            release: { Unmanaged<Link>.fromOpaque($0).release() },
            copyDescription: nil)
        let created = withExtendedLifetime(link) {
            SCDynamicStoreCreate(nil, "com.fuzevpn.app.tunnel.path" as CFString, { _, _, info in
                guard let info = info else { return }
                Unmanaged<Link>.fromOpaque(info).takeUnretainedValue().observer?.scheduleAddressCheck()
            }, &context)
        }
        guard let store = created else { return nil }
        let patterns = ["State:/Network/Interface/[^/]+/IPv[46]", "State:/Network/Service/[^/]+/IPv4"]
        _ = SCDynamicStoreSetNotificationKeys(store, nil, patterns as CFArray)
        _ = SCDynamicStoreSetDispatchQueue(store, queue)
        return store
    }

    private func scheduleAddressCheck() {
        guard !addressCheckScheduled else { return }
        addressCheckScheduled = true
        queue.asyncAfter(deadline: .now() + PathObserver.addressBurst) { [weak self] in
            guard let self = self else { return }
            self.addressCheckScheduled = false
            self.checkAddresses()
        }
    }

    private func checkAddresses() {
        lock.lock()
        let current = state
        let handler = onChange
        lock.unlock()
        let previous = addressing
        addressing = readAddressing(of: current)
        if current.satisfied && PathObserver.endsConnections(from: previous, to: addressing) {
            handler?(current)
        }
    }

    private func readAddressing(of state: State) -> Addressing {
        lock.lock()
        let store = self.store
        lock.unlock()
        guard let store = store, let name = state.interfaceName else { return Addressing() }
        return PathObserver.addressing(interfaceName: name, keys: { pattern in
            SCDynamicStoreCopyKeyList(store, pattern as CFString) as? [String] ?? []
        }, value: { key in
            SCDynamicStoreCopyValue(store, key as CFString) as? [String: Any]
        })
    }

    static func addressing(interfaceName: String, keys: (String) -> [String],
                           value: (String) -> [String: Any]?) -> Addressing {
        var result = Addressing()
        let ipv4 = value("State:/Network/Interface/\(interfaceName)/IPv4")?["Addresses"] as? [String] ?? []
        result.ipv4 = Set(ipv4.filter { !$0.hasPrefix("169.254.") })
        let settings = value("State:/Network/Interface/\(interfaceName)/IPv6")
        let ipv6 = settings?["Addresses"] as? [String] ?? []
        let flags = settings?["Flags"] as? [Int] ?? []
        for (index, address) in ipv6.enumerated() where !address.lowercased().hasPrefix("fe80") {
            // IN6_IFF_TEMPORARY and IN6_IFF_DEPRECATED (netinet6/in6_var.h).
            if index < flags.count && flags[index] & (0x80 | 0x10) != 0 { continue }
            result.ipv6.insert(address)
        }
        for key in keys("State:/Network/Service/[^/]+/IPv4") {
            guard let service = value(key), service["InterfaceName"] as? String == interfaceName,
                  let router = service["Router"] as? String else { continue }
            result.routers.insert(router)
        }
        return result
    }

    /// Whether connections opened under `previous` may be dead under
    /// `current`: an address or a router is gone. An address that comes in
    /// addition ends none, but the first IPv4 one may give a way to a server
    /// that had none.
    static func endsConnections(from previous: Addressing, to current: Addressing) -> Bool {
        !previous.ipv4.isSubset(of: current.ipv4) || !previous.ipv6.isSubset(of: current.ipv6) ||
            !previous.routers.isSubset(of: current.routers) ||
            (previous.ipv4.isEmpty && !current.ipv4.isEmpty)
    }
}

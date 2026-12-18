// SPDX-License-Identifier: MPL-2.0
//
// Observes the physical network with NWPathMonitor. The provider's own
// sockets are not routed into its tunnel, so the monitor of this process
// reports the physical interfaces; tunnel interfaces are skipped anyway.
// The index feeds IP_BOUND_IF for the outer sockets (engine, Stealth relay,
// direct DNS, API relay).

import Foundation
import Network

final class PathObserver {
    struct State: Equatable {
        var satisfied = false
        var interfaceIndex: UInt32 = 0
        var interfaceName: String?
    }

    private let monitor = NWPathMonitor()
    private let queue = DispatchQueue(label: "com.fuzevpn.mac.tunnel.path")
    private let lock = NSLock()
    private var state = State()
    private var interface: NWInterface?
    private var started = false
    private var onChange: ((State, State) -> Void)?

    /// `onChange` runs on a private queue after every change of the
    /// physical interface or of its availability (not for the first path).
    func start(onChange: @escaping (State, State) -> Void) {
        lock.lock()
        if started {
            lock.unlock()
            return
        }
        started = true
        self.onChange = onChange
        lock.unlock()
        monitor.pathUpdateHandler = { [weak self] path in
            self?.update(path)
        }
        monitor.start(queue: queue)
    }

    func stop() {
        lock.lock()
        let wasStarted = started
        started = false
        onChange = nil
        lock.unlock()
        if wasStarted { monitor.cancel() }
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

    private static func isTunnel(_ interface: NWInterface) -> Bool {
        let name = interface.name
        return name.hasPrefix("utun") || name.hasPrefix("ipsec") || name.hasPrefix("ppp") ||
            name.hasPrefix("lo") || interface.type == .loopback
    }

    private func update(_ path: Network.NWPath) {
        let physical = path.availableInterfaces.first { interface in
            !PathObserver.isTunnel(interface) && interface.type != .other
        } ?? path.availableInterfaces.first { !PathObserver.isTunnel($0) }
        var next = State()
        next.satisfied = path.status == .satisfied && physical != nil
        if let physical = physical {
            next.interfaceIndex = UInt32(clamping: physical.index)
            next.interfaceName = physical.name
        }
        lock.lock()
        let previous = state
        let hadPath = interface != nil || previous.satisfied
        state = next
        interface = physical
        let handler = onChange
        lock.unlock()
        if hadPath && previous != next {
            handler?(previous, next)
        }
    }
}

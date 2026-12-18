// SPDX-License-Identifier: MPL-2.0
//
// Hints for Dart's reconnect logic, the macOS sources of the Windows
// `networkAvailable` and `systemResumed` notifications:
// - the network path becomes usable, or a usable path changes interfaces or
//   gateways (bursts coalesced over 500 ms; the initial path is not a change);
// - the Mac wakes from sleep.
// Both are only hints: Dart never treats them as evidence against a running
// tunnel, so the tunnel's own interface changes are not filtered.

import AppKit
import Foundation
import Network

final class ConnectivityMonitor {
    static let shared = ConnectivityMonitor()

    /// Called on the main queue.
    var onNetworkAvailable: (() -> Void)?
    var onSystemResumed: (() -> Void)?

    private let monitor = NWPathMonitor()
    private let queue = DispatchQueue(label: "com.fuzevpn.connectivity")
    private var started = false
    // Monitor queue only.
    private var initialized = false
    private var lastSatisfied = false
    private var lastSignature = ""
    private var scheduled = false
    private var wakeObserver: NSObjectProtocol?

    private init() {}

    /// Main thread.
    func start() {
        guard !started else { return }
        started = true
        monitor.pathUpdateHandler = { [weak self] path in self?.update(path) }
        monitor.start(queue: queue)
        wakeObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didWakeNotification, object: nil, queue: .main
        ) { [weak self] _ in
            self?.onSystemResumed?()
        }
    }

    private func update(_ path: Network.NWPath) {
        let satisfied = path.status == .satisfied
        let interfaces = path.availableInterfaces.map { $0.name }.sorted().joined(separator: ",")
        let gateways = path.gateways.map { "\($0)" }.sorted().joined(separator: ",")
        let signature = interfaces + "|" + gateways
        defer {
            initialized = true
            lastSatisfied = satisfied
            lastSignature = signature
        }
        guard initialized, satisfied else { return }
        if lastSatisfied && signature == lastSignature { return }
        guard !scheduled else { return }
        scheduled = true
        queue.asyncAfter(deadline: .now() + 0.5) { [weak self] in
            guard let self = self else { return }
            self.scheduled = false
            DispatchQueue.main.async { self.onNetworkAvailable?() }
        }
    }
}

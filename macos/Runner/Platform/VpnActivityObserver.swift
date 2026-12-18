// SPDX-License-Identifier: MPL-2.0
//
// Follows the FuzeVPN VPN connection from the interface process:
// - holds a user-initiated activity while the VPN is engaged, so App Nap and
//   timer throttling of a hidden menu-bar app never delay Dart's reconnect
//   and health timers;
// - refreshes the native trace mirror when the tunnel comes up or goes down
//   (NativeTrace).
// It only observes; the VPN itself belongs to TunnelController.

import Foundation
import NetworkExtension

final class VpnActivityObserver {
    static let shared = VpnActivityObserver()

    private var activity: NSObjectProtocol?
    private var managers: [NETunnelProviderManager] = []
    private var observers: [NSObjectProtocol] = []
    private var lastStatus: NEVPNStatus?
    private var mirrorRefreshing = false

    private init() {}

    /// Main thread.
    func start() {
        guard observers.isEmpty else { return }
        let center = NotificationCenter.default
        observers.append(center.addObserver(forName: .NEVPNStatusDidChange, object: nil, queue: .main) {
            [weak self] notification in
            guard let connection = notification.object as? NEVPNConnection else { return }
            self?.apply(connection.status)
        })
        // A configuration created or removed later (by TunnelController) has
        // a new connection object: reload to keep receiving its changes.
        observers.append(center.addObserver(forName: .NEVPNConfigurationChange, object: nil, queue: .main) {
            [weak self] _ in
            self?.reload()
        })
        reload()
    }

    private func reload() {
        TunnelManagerProbe.observe(timeout: 10) { [weak self] observation in
            guard let self = self, let observation = observation else { return }
            self.managers = observation.managers
            self.apply(observation.status ?? .invalid)
        }
    }

    private func apply(_ status: NEVPNStatus) {
        let previous = lastStatus
        lastStatus = status
        if TunnelManagerProbe.isEngaged(status) {
            if activity == nil {
                activity = ProcessInfo.processInfo.beginActivity(
                    options: .userInitiatedAllowingIdleSystemSleep,
                    reason: "FuzeVPN supervises the VPN connection")
            }
        } else if let current = activity {
            ProcessInfo.processInfo.endActivity(current)
            activity = nil
        }
        if status != previous && (status == .connected || status == .disconnecting) {
            refreshMirror()
        }
    }

    private func refreshMirror() {
        guard !mirrorRefreshing else { return }
        mirrorRefreshing = true
        NativeTrace.refreshMirror { [weak self] in
            self?.mirrorRefreshing = false
        }
    }
}

// SPDX-License-Identifier: MPL-2.0
//
// Follows the FuzeVPN VPN connection from the interface process:
// - holds a user-initiated activity while the VPN is engaged and for a while
//   after its session ended (ActivityHold), so App Nap and timer throttling of
//   a hidden menu-bar app never delay Dart's health and reconnect timers;
// - refreshes the native trace mirror when the tunnel comes up or goes down
//   (NativeTrace).
// It only observes; the VPN itself belongs to TunnelController.

import Foundation
import NetworkExtension

final class VpnActivityObserver {
    static let shared = VpnActivityObserver()

    private var activity: NSObjectProtocol?
    private var hold = ActivityHold()
    private var holdTimer: DispatchWorkItem?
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
        updateActivity(engaged: TunnelManagerProbe.isEngaged(status))
        if status != previous && (status == .connected || status == .disconnecting) {
            refreshMirror()
        }
    }

    private func updateActivity(engaged: Bool) {
        let remaining = hold.update(engaged: engaged, now: ProcessInfo.processInfo.systemUptime)
        if hold.isHeld, activity == nil {
            activity = ProcessInfo.processInfo.beginActivity(
                options: .userInitiatedAllowingIdleSystemSleep,
                reason: "FuzeVPN supervises the VPN connection")
        } else if !hold.isHeld, let current = activity {
            ProcessInfo.processInfo.endActivity(current)
            activity = nil
        }
        guard let remaining = remaining else {
            holdTimer?.cancel()
            holdTimer = nil
            return
        }
        // Repeated status notifications share the same end-of-session deadline.
        guard holdTimer == nil else { return }
        let timer = DispatchWorkItem { [weak self] in
            guard let self = self, let status = self.lastStatus else { return }
            self.holdTimer = nil
            self.updateActivity(engaged: TunnelManagerProbe.isEngaged(status))
        }
        holdTimer = timer
        DispatchQueue.main.asyncAfter(deadline: .now() + remaining, execute: timer)
    }

    private func refreshMirror() {
        guard !mirrorRefreshing else { return }
        mirrorRefreshing = true
        NativeTrace.refreshMirror { [weak self] in
            self?.mirrorRefreshing = false
        }
    }
}

/// How long the activity is held. A session that ends by itself, without the
/// kill switch, is brought back by Dart's timers alone (AppController: five
/// attempts, 3 to 48 s apart, then one every 5 minutes), and each attempt that
/// reaches the extension is a session again. A wanted stop is not told apart:
/// a few minutes without App Nap cost nothing that matters.
struct ActivityHold {
    static let afterSession: TimeInterval = 420

    private(set) var isHeld = false
    private var endedAt: TimeInterval?

    /// `now` is the system uptime. Returns when to update again, if the
    /// activity is held although no session is engaged.
    mutating func update(engaged: Bool, now: TimeInterval) -> TimeInterval? {
        guard !engaged else {
            isHeld = true
            endedAt = nil
            return nil
        }
        guard isHeld else { return nil }
        let since = endedAt ?? now
        endedAt = since
        let remaining = ActivityHold.afterSession - (now - since)
        if remaining > 0 { return remaining }
        isHeld = false
        endedAt = nil
        return nil
    }
}

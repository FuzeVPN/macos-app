// SPDX-License-Identifier: MPL-2.0
//
// Passive, read-only observations of the FuzeVPN VPN configuration for
// diagnostics and lifecycle code. Never creates, saves or starts anything.

import Foundation
import NetworkExtension

enum TunnelManagerProbe {
    /// Bundle identifier of the packet tunnel provider: the same value the
    /// tunnel controller uses to create and find its configuration.
    static var tunnelBundleIdentifier: String {
        TunnelController.providerBundleIdentifier
    }

    struct Observation {
        /// A FuzeVPN configuration exists.
        let configured: Bool
        /// Status of its connection (nil without configuration).
        let status: NEVPNStatus?
        let enabled: Bool
        /// The loaded managers, kept so their connections keep posting
        /// NEVPNStatusDidChange.
        let managers: [NETunnelProviderManager]
    }

    static func isEngaged(_ status: NEVPNStatus) -> Bool {
        switch status {
        case .connecting, .connected, .reasserting, .disconnecting:
            return true
        case .invalid, .disconnected:
            return false
        @unknown default:
            return false
        }
    }

    private final class Once {
        private var completion: ((Observation?) -> Void)?
        init(_ completion: @escaping (Observation?) -> Void) { self.completion = completion }
        /// Main queue only.
        func call(_ value: Observation?) {
            let pending = completion
            completion = nil
            pending?(value)
        }
    }

    /// Completes on the main queue; nil when loading failed or timed out.
    static func observe(timeout: TimeInterval, completion: @escaping (Observation?) -> Void) {
        let once = Once(completion)
        DispatchQueue.main.asyncAfter(deadline: .now() + timeout) { once.call(nil) }
        let expected = tunnelBundleIdentifier
        NETunnelProviderManager.loadAllFromPreferences { managers, error in
            DispatchQueue.main.async {
                guard error == nil else {
                    once.call(nil)
                    return
                }
                let ours = (managers ?? []).filter { manager in
                    guard let configuration = manager.protocolConfiguration as? NETunnelProviderProtocol else {
                        return false
                    }
                    return configuration.providerBundleIdentifier == expected
                }
                let selected = ours.first { $0.connection.status != .invalid } ?? ours.first
                if let manager = selected {
                    once.call(Observation(configured: true, status: manager.connection.status,
                                          enabled: manager.isEnabled, managers: ours))
                } else {
                    once.call(Observation(configured: false, status: nil, enabled: false, managers: []))
                }
            }
        }
    }
}

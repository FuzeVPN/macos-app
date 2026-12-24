// SPDX-License-Identifier: MPL-2.0
//
// Identity strings of `fuzevpn/window`: the device label sent at enrollment
// and the opaque identifier of the physical network.

import CryptoKit
import Foundation
import SystemConfiguration

enum DeviceIdentity {
    /// "FuzeVPN <version> -- macOS <major>.<minor>". Like the Windows label
    /// it names the product and the system, never the computer or the user.
    static func deviceName() -> String {
        var version = (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "")
            .trimmingCharacters(in: .whitespaces)
        if let separator = version.firstIndex(of: "+") { version = String(version[..<separator]) }
        let os = ProcessInfo.processInfo.operatingSystemVersion
        let product = version.isEmpty ? "FuzeVPN" : "FuzeVPN \(version)"
        return "\(product) -- macOS \(os.majorVersion).\(os.minorVersion)"
    }
}

/// SHA-256 (lowercase hex) of the SystemConfiguration NetworkSignature of the
/// physical primary IPv4 service, or nil. The VPN's own interface is never
/// used, so the identifier is the same with and without the tunnel. No
/// SSID/BSSID (they need Location permission). nil is always safe: automatic
/// protocol selection then restarts from WireGuard.
enum PhysicalNetwork {
    private static let virtualPrefixes = [
        "utun", "ipsec", "ppp", "gif", "stf", "bridge", "lo", "awdl", "llw", "vmnet", "feth", "tun", "tap",
    ]

    static func isPhysical(_ interface: String) -> Bool {
        !interface.isEmpty && !virtualPrefixes.contains { interface.hasPrefix($0) }
    }

    static func identifier() -> String? {
        guard let store = SCDynamicStoreCreate(nil, "FuzeVPN" as CFString, nil, nil) else { return nil }
        func dictionary(_ key: String) -> [String: Any]? {
            SCDynamicStoreCopyValue(store, key as CFString) as? [String: Any]
        }
        func signature(of service: String) -> String? {
            guard let ipv4 = dictionary("State:/Network/Service/\(service)/IPv4"),
                  let interface = ipv4["InterfaceName"] as? String, isPhysical(interface),
                  ipv4["Router"] is String,
                  let signature = ipv4["NetworkSignature"] as? String, !signature.isEmpty else { return nil }
            return signature
        }
        if let primary = dictionary("State:/Network/Global/IPv4")?["PrimaryService"] as? String,
           let value = signature(of: primary) {
            return digest(value)
        }
        // The primary service is the tunnel (or absent): the user's service
        // order decides among the physical services.
        let order = dictionary("Setup:/Network/Global/IPv4")?["ServiceOrder"] as? [String] ?? []
        for service in order {
            if let value = signature(of: service) { return digest(value) }
        }
        // No order winner: only an unambiguous network is identified.
        let pattern = "State:/Network/Service/[^/]+/IPv4" as CFString
        let keys = SCDynamicStoreCopyKeyList(store, pattern) as? [String] ?? []
        var signatures = Set<String>()
        for key in keys {
            let parts = key.split(separator: "/")
            guard parts.count == 5 else { continue }
            if let value = signature(of: String(parts[3])) { signatures.insert(value) }
        }
        return signatures.count == 1 ? signatures.first.map(digest) : nil
    }

    /// Not anonymous: the few values a router address can take are quickly
    /// tried. The digest stays on this Mac (automatic network memory);
    /// anything that sends it needs a keyed digest first.
    private static func digest(_ value: String) -> String {
        SHA256.hash(data: Data(value.utf8)).map { String(format: "%02x", $0) }.joined()
    }
}

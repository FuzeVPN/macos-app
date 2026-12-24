// SPDX-License-Identifier: MPL-2.0
//
// Split tunnel policy and protection options, decoded from the Dart
// arguments with the Windows rules (split_tunnel_policy.h,
// split_tunnel_arguments.h, DecodeProtectionOptions). The extension is the
// authoritative validator: a malformed value rejects the whole request.

import Foundation

/// Read-only view of a Dart argument map.
struct ArgumentMap {
    let values: [String: JSONValue]

    init(_ values: [String: JSONValue]) {
        self.values = values
    }

    init?(_ value: JSONValue?) {
        guard let map = value?.objectValue else { return nil }
        values = map
    }

    func has(_ key: String) -> Bool { values[key] != nil }

    func string(_ key: String) -> String? { values[key]?.stringValue }

    /// A list whose items are all strings; nil when absent or malformed.
    func stringList(_ key: String) -> [String]? {
        guard let items = values[key]?.arrayValue else { return nil }
        var result: [String] = []
        result.reserveCapacity(items.count)
        for item in items {
            guard let text = item.stringValue else { return nil }
            result.append(text)
        }
        return result
    }

    /// Only the string items of a list (server_authorization MapTextList).
    func stringItems(_ key: String) -> [String] {
        (values[key]?.arrayValue ?? []).compactMap { $0.stringValue }
    }

    /// Bool, or the default when absent or not a bool (Windows BoolArgument).
    func bool(_ key: String, default defaultValue: Bool) -> Bool {
        values[key]?.boolValue ?? defaultValue
    }

    /// Integer (never a floating-point number).
    func integer(_ key: String) -> Int64? { values[key]?.intValue }

    func object(_ key: String) -> [String: JSONValue]? { values[key]?.objectValue }
}

enum SplitTunnelMode: String {
    case off
    case exclude
    case include
}

struct SplitTunnelPolicy: Equatable {
    static let maximumPrefixes = 16
    static let maximumDomains = 16
    static let maximumDomainText = 253

    var mode: SplitTunnelMode = .off
    var prefixes: [IpPrefix] = []
    /// Resolved by the provider (SplitDomainRoutes); never static routes.
    var domains: [String] = []
    var allowLan = false

    var isActive: Bool {
        switch mode {
        case .exclude: return !prefixes.isEmpty || !domains.isEmpty || allowLan
        case .include: return !prefixes.isEmpty || !domains.isEmpty
        case .off: return false
        }
    }

    // MARK: Domains

    /// Canonical lowercase ASCII name, at least two labels, no trailing dot.
    static func isCanonicalDomain(_ name: String) -> Bool {
        let bytes = Array(name.utf8)
        guard !bytes.isEmpty, bytes.count <= maximumDomainText else { return false }
        let labels = bytes.split(separator: UInt8(ascii: "."), omittingEmptySubsequences: false)
        for label in labels {
            guard !label.isEmpty, label.count <= 63,
                  label.first != UInt8(ascii: "-"), label.last != UInt8(ascii: "-") else { return false }
            for character in label {
                let allowed = (character >= UInt8(ascii: "a") && character <= UInt8(ascii: "z")) ||
                    (character >= UInt8(ascii: "0") && character <= UInt8(ascii: "9")) ||
                    character == UInt8(ascii: "-") || character == UInt8(ascii: "_")
                if !allowed { return false }
            }
        }
        guard labels.count >= 2, let last = labels.last else { return false }
        // A numeric top-level label would make an IPv4 literal look like a name.
        let numericTop = last.allSatisfy { $0 >= UInt8(ascii: "0") && $0 <= UInt8(ascii: "9") }
        return !numericTop
    }

    /// `name` is `domain` itself or one of its subdomains.
    static func domainCovers(_ domain: String, _ name: String) -> Bool {
        if name.utf8.count == domain.utf8.count { return name == domain }
        return name.utf8.count > domain.utf8.count && name.hasSuffix("." + domain)
    }

    static func isReservedDomain(_ name: String) -> Bool {
        ["localhost", "local", "invalid", "arpa", "onion"].contains { domainCovers($0, name) }
    }

    static func normalizeDomains(_ domains: [String]) -> [String] {
        let ordered = domains.sorted { left, right in
            left.utf8.count != right.utf8.count
                ? left.utf8.count < right.utf8.count
                : Array(left.utf8).lexicographicallyPrecedes(Array(right.utf8))
        }
        var result: [String] = []
        for domain in ordered where !result.contains(where: { domainCovers($0, domain) }) {
            result.append(domain)
        }
        return result.sorted { Array($0.utf8).lexicographicallyPrecedes(Array($1.utf8)) }
    }

    // MARK: Decoding

    /// DecodeSplitTunnelPolicy: an inert request normalizes to off.
    static func decode(mode: String, ranges: [String], domains: [String], allowLan: Bool) -> SplitTunnelPolicy? {
        guard ranges.count <= maximumPrefixes, domains.count <= maximumDomains else { return nil }
        var result = SplitTunnelPolicy()
        switch mode {
        case "", "off": result.mode = .off
        case "exclude": result.mode = .exclude
        case "include": result.mode = .include
        default: return nil
        }
        var prefixes: [IpPrefix] = []
        for text in ranges {
            guard let prefix = IpPrefix.parse(text), prefix.isAllowedSplitTunnelPrefix else { return nil }
            prefixes.append(prefix)
        }
        for domain in domains {
            guard isCanonicalDomain(domain), !isReservedDomain(domain) else { return nil }
        }
        if result.mode != .off {
            result.prefixes = IpPrefix.normalize(prefixes)
            result.domains = normalizeDomains(domains)
        }
        result.allowLan = result.mode == .exclude && allowLan
        if !result.isActive { result = SplitTunnelPolicy() }
        return result
    }

    /// DecodeSplitTunnelArguments: absent keys mean off; a present but
    /// malformed value rejects the request.
    static func decode(arguments: ArgumentMap) -> SplitTunnelPolicy? {
        var mode = ""
        var ranges: [String] = []
        var domains: [String] = []
        var allowLan = false
        if arguments.has("splitTunnelMode") {
            guard let value = arguments.string("splitTunnelMode") else { return nil }
            mode = value
        }
        if arguments.has("splitTunnelRoutes") {
            guard let list = arguments.stringList("splitTunnelRoutes"), list.count <= maximumPrefixes else { return nil }
            ranges = list
        }
        if arguments.has("splitTunnelDomains") {
            guard let list = arguments.stringList("splitTunnelDomains"), list.count <= maximumDomains else { return nil }
            domains = list
        }
        if arguments.has("splitTunnelLan") {
            guard let value = arguments.values["splitTunnelLan"]?.boolValue else { return nil }
            allowLan = value
        }
        return decode(mode: mode, ranges: ranges, domains: domains, allowLan: allowLan)
    }

    // MARK: Reports

    /// Stable code of the connect reply listing included ranges of a family
    /// the tunnel does not carry.
    static let unroutedRangesCode = "split_tunnel_ranges_unrouted"

    /// Included ranges whose family `fullTunnel` has no route for.
    func unroutedPrefixes(fullTunnel: [String]) -> [IpPrefix] {
        var ipv4 = false
        var ipv6 = false
        for text in fullTunnel {
            if let prefix = IpPrefix.parse(text) {
                if prefix.ipv6 { ipv6 = true } else { ipv4 = true }
            }
        }
        guard mode == .include else { return [] }
        return prefixes.filter { !($0.ipv6 ? ipv6 : ipv4) }
    }

    /// Connect reply: null, or the unrouted-ranges map.
    func connectReply(fullTunnel: [String]) -> JSONValue {
        let unrouted = unroutedPrefixes(fullTunnel: fullTunnel)
        guard !unrouted.isEmpty else { return .null }
        return .object([
            "code": .string(SplitTunnelPolicy.unroutedRangesCode),
            "splitTunnelUnroutedRanges": .array(unrouted.map { .string($0.text) }),
        ])
    }
}

/// Protection options of the session (NetworkProtectionOptions).
struct SessionProtection: Equatable {
    var killSwitch = true
    var dnsProtection = true
    var webRtcProtection = true
    var ipv4Only = false
    var split = SplitTunnelPolicy()

    static let failClosed = SessionProtection()

    /// Non-secret form persisted by the app in providerConfiguration.
    var settings: TunnelProtectionSettings {
        TunnelProtectionSettings(
            killSwitch: killSwitch,
            dnsProtection: dnsProtection,
            webRtcProtection: webRtcProtection,
            ipv4Only: ipv4Only,
            allowLocalNetwork: split.allowLan
        )
    }

    init() {}

    /// Restores the persisted flags and the LAN exception only: the fallback
    /// of an on-demand start whose persisted split policy (ranges, domains)
    /// cannot be decoded.
    init(settings: TunnelProtectionSettings) {
        killSwitch = settings.killSwitch
        dnsProtection = settings.dnsProtection
        webRtcProtection = settings.webRtcProtection
        ipv4Only = settings.ipv4Only
        if settings.allowLocalNetwork {
            split = SplitTunnelPolicy.decode(mode: "exclude", ranges: [], domains: [], allowLan: true) ?? SplitTunnelPolicy()
        }
    }

    /// DecodeProtectionOptions: flags default when absent or not a bool;
    /// the split arguments must be valid.
    static func decode(_ arguments: ArgumentMap) -> SessionProtection? {
        var result = SessionProtection()
        result.killSwitch = arguments.bool("killSwitch", default: true)
        result.dnsProtection = arguments.bool("dnsProtection", default: true)
        result.webRtcProtection = arguments.bool("webRtcProtection", default: true)
        result.ipv4Only = arguments.bool("ipv4Only", default: false)
        guard let split = SplitTunnelPolicy.decode(arguments: arguments) else { return nil }
        result.split = split
        return result
    }

    /// The options of a connection resumed without its own, by a reconnect
    /// with `arguments`: those the session holds, set by the prepare that
    /// came before, with the IPv4-only choice of the request. The ones saved
    /// with the connection may be older than the user's last change.
    func resumed(by arguments: ArgumentMap?) -> SessionProtection {
        var result = self
        result.ipv4Only = arguments?.bool("ipv4Only", default: ipv4Only) ?? ipv4Only
        return result
    }

    /// These options with every protection of `saved` that they leave out.
    /// Two split policies that differ leave none: neither may open what the
    /// other keeps in the tunnel.
    func atLeast(_ saved: SessionProtection) -> SessionProtection {
        var result = self
        result.killSwitch = killSwitch || saved.killSwitch
        result.dnsProtection = dnsProtection || saved.dnsProtection
        result.webRtcProtection = webRtcProtection || saved.webRtcProtection
        result.ipv4Only = ipv4Only || saved.ipv4Only
        if split != saved.split { result.split = SplitTunnelPolicy() }
        return result
    }

    /// The options as arguments of a request: the inverse of `decode`.
    var arguments: [String: JSONValue] {
        [
            "killSwitch": .bool(killSwitch),
            "dnsProtection": .bool(dnsProtection),
            "webRtcProtection": .bool(webRtcProtection),
            "ipv4Only": .bool(ipv4Only),
            "splitTunnelMode": .string(split.mode.rawValue),
            "splitTunnelRoutes": .array(split.prefixes.map { .string($0.text) }),
            "splitTunnelDomains": .array(split.domains.map { .string($0) }),
            "splitTunnelLan": .bool(split.allowLan),
        ]
    }
}

/// Thread-safe holder of the session protection options, shared by the
/// provider (standby settings) and the engine controllers.
final class SessionOptionsStore {
    private let lock = NSLock()
    private var value: SessionProtection

    init(_ value: SessionProtection) {
        self.value = value
    }

    var current: SessionProtection {
        get {
            lock.lock()
            defer { lock.unlock() }
            return value
        }
        set {
            lock.lock()
            value = newValue
            lock.unlock()
        }
    }

    /// Overrides the IPv4-only flag (reconnect argument).
    func setIpv4Only(_ ipv4Only: Bool) {
        lock.lock()
        value.ipv4Only = ipv4Only
        lock.unlock()
    }
}

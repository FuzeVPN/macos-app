// SPDX-License-Identifier: MPL-2.0
//
// Decoding and validation of the WireGuard-family connect arguments (port
// of the Windows DecodeConfiguration, IsValidConfiguration,
// DecodeStealthAttempt, fuzevpn_stealth::Decode/Encode,
// DecodeAmneziaWgConfiguration and ParseWireGuardEndpoint), and the JSON
// profiles handed to the engine (go-engine spec 5.1, 6.1, 9.1).

import Darwin
import Foundation

// MARK: - Endpoint

struct WireGuardEndpoint: Equatable {
    var host: String
    var port: String
    var numeric: Bool
    var ipv6: Bool

    /// IPv4 or IPv6 literal (no zone); nil when not numeric.
    static func numericHostFamily(_ host: String) -> Bool? {
        guard !host.isEmpty, !host.contains("\0"), host.utf8.count < 46 else { return nil }
        var v4 = in_addr()
        if inet_pton(AF_INET, host, &v4) == 1 { return false }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, host, &v6) == 1 { return true }
        return nil
    }

    /// ParseWireGuardEndpoint.
    static func parse(_ value: String) -> WireGuardEndpoint? {
        guard !value.isEmpty, value.utf8.count <= 261 else { return nil }
        var host: String
        var port: String
        let bracketed = value.hasPrefix("[")
        if bracketed {
            guard let close = value.firstIndex(of: "]") else { return nil }
            let after = value.index(after: close)
            guard after < value.endIndex, value[after] == ":" else { return nil }
            host = String(value[value.index(after: value.startIndex)..<close])
            port = String(value[value.index(after: after)...])
        } else {
            let colons = value.indices.filter { value[$0] == ":" }
            guard colons.count == 1, let colon = colons.first else { return nil }
            host = String(value[value.startIndex..<colon])
            port = String(value[value.index(after: colon)...])
        }
        guard !port.isEmpty, port.utf8.count <= 5 else { return nil }
        var number = 0
        for c in port.utf8 {
            guard c >= UInt8(ascii: "0"), c <= UInt8(ascii: "9") else { return nil }
            number = number * 10 + Int(c - UInt8(ascii: "0"))
        }
        guard number >= 1, number <= 65535 else { return nil }
        let family = numericHostFamily(host)
        if bracketed && family != true { return nil }
        if family == nil {
            guard let canonical = BootstrapDNS.canonicalHost(host) else { return nil }
            // Do not reinterpret malformed numeric IPv4 as DNS.
            if canonical.utf8.allSatisfy({ ($0 >= UInt8(ascii: "0") && $0 <= UInt8(ascii: "9")) || $0 == UInt8(ascii: ".") }) {
                return nil
            }
            host = canonical
        }
        return WireGuardEndpoint(host: host, port: port, numeric: family != nil, ipv6: family == true)
    }
}

// MARK: - Address checks

enum WireGuardAddress {
    /// IsIPv4Cidr: strict dotted quad and a 0..32 length.
    static func isIpv4Cidr(_ value: String) -> Bool {
        let parts = value.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, !parts[0].isEmpty, !parts[1].isEmpty,
              parts[1].utf8.allSatisfy({ $0 >= UInt8(ascii: "0") && $0 <= UInt8(ascii: "9") }),
              parts[1].utf8.count <= 3, let length = Int(parts[1]), length <= 32 else { return false }
        return IpPrefix.parseIpv4(Array(parts[0].utf8)[...]) != nil
    }

    /// IsWireGuardDnsAddress: a numeric resolver.
    static func isDnsAddress(_ value: String) -> Bool {
        WireGuardEndpoint.numericHostFamily(value) != nil
    }

    /// IsWireGuardUlaHostCidr: one fc00::/7 host as "/128".
    static func isUlaHostCidr(_ value: String) -> Bool {
        guard value.hasSuffix("/128") else { return false }
        let host = String(value.dropLast(4))
        guard WireGuardEndpoint.numericHostFamily(host) == true else { return false }
        var address = in6_addr()
        guard inet_pton(AF_INET6, host, &address) == 1 else { return false }
        let first = withUnsafeBytes(of: &address) { $0[0] }
        return (first & 0xfe) == 0xfc
    }

    /// IsAddressValue: 1 to 96 address characters.
    static func isAddressValue(_ value: String, allowSlash: Bool) -> Bool {
        guard !value.isEmpty, value.utf8.count <= 96 else { return false }
        return value.utf8.allSatisfy { c in
            (c >= UInt8(ascii: "0") && c <= UInt8(ascii: "9")) || (c >= UInt8(ascii: "a") && c <= UInt8(ascii: "f")) ||
                (c >= UInt8(ascii: "A") && c <= UInt8(ascii: "F")) || c == UInt8(ascii: ".") || c == UInt8(ascii: ":") ||
                (allowSlash && c == UInt8(ascii: "/"))
        }
    }
}

// MARK: - Plain WireGuard

struct WireGuardConfiguration {
    var address = ""
    var addresses: [String] = []
    var serverPublicKey = ""
    var endpoint = ""
    var dns: [String] = []
    var allowedIps: [String] = []
    var protection = SessionProtection()
    var stealth = false

    var isDualStack: Bool { addresses.count == 2 }

    /// DecodeConfiguration.
    static func decode(_ arguments: ArgumentMap) -> WireGuardConfiguration? {
        guard let address = arguments.string("address"),
              let serverPublicKey = arguments.string("serverPublicKey"),
              let endpoint = arguments.string("endpoint"),
              let dns = arguments.stringList("dns"),
              let allowedIps = arguments.stringList("allowedIps") else { return nil }
        var result = WireGuardConfiguration()
        result.address = address
        if arguments.has("addresses") {
            guard let addresses = arguments.stringList("addresses") else { return nil }
            result.addresses = addresses
        } else {
            result.addresses = [address]
        }
        result.serverPublicKey = serverPublicKey
        result.endpoint = endpoint
        result.dns = dns
        result.allowedIps = allowedIps
        guard let protection = SessionProtection.decode(arguments) else { return nil }
        result.protection = protection
        return result
    }

    /// IsValidConfiguration (the private key is checked by the caller).
    var isValid: Bool {
        guard KeyMaterial.isWireGuardKey(serverPublicKey), WireGuardAddress.isIpv4Cidr(address),
              WireGuardEndpoint.parse(endpoint) != nil,
              !dns.isEmpty, dns.count <= 8, !allowedIps.isEmpty, allowedIps.count <= 16,
              !addresses.isEmpty, addresses.count <= 2, addresses[0] == address else { return false }
        guard dns.allSatisfy(WireGuardAddress.isDnsAddress),
              allowedIps.allSatisfy({ WireGuardAddress.isAddressValue($0, allowSlash: true) }) else { return false }
        if addresses.count == 2 {
            return WireGuardAddress.isUlaHostCidr(addresses[1]) && allowedIps == ["0.0.0.0/0", "::/0"]
        }
        return allowedIps == ["0.0.0.0/0"]
    }

    /// Resolvers handed to the tunnel: without IPv6 when IPv4 only.
    var effectiveDns: [String] {
        protection.ipv4Only ? dns.filter { !$0.contains(":") } : dns
    }

    /// Whether the tunnel carries IPv6.
    var carriesIpv6: Bool { isDualStack && !protection.ipv4Only }

    /// Interface addresses for the engine, which takes host prefixes only:
    /// the IPv4 address as a /32 (the API may announce a wider CIDR, which
    /// only NEIPv4Settings uses) and the IPv6 ULA host as given (/128).
    var engineAddresses: [String] {
        let slash = address.firstIndex(of: "/") ?? address.endIndex
        let host = String(address[..<slash]) + "/32"
        return carriesIpv6 ? [host, addresses[1]] : [host]
    }

    var engineAllowedIps: [String] { carriesIpv6 ? ["0.0.0.0/0", "::/0"] : ["0.0.0.0/0"] }

    /// Families the engine actually carries, including after a resume with
    /// a different IPv4-only setting.
    var fullTunnel: [String] { engineAllowedIps }
}

// MARK: - Stealth

struct StealthProfile {
    static let rawType = "vless-reality-raw"
    static let xhttpType = "vless-reality-xhttp"

    var address = ""
    var port: UInt16 = 0
    var persistentKeepalive: UInt16 = 0
    var maxParallelConnections: UInt16 = 0
    var type = ""
    var uuid = ""
    var serverName = ""
    var publicKey = ""
    var shortId = ""
    var path = ""

    private static func isLowerHex(_ c: UInt8) -> Bool {
        (c >= UInt8(ascii: "0") && c <= UInt8(ascii: "9")) || (c >= UInt8(ascii: "a") && c <= UInt8(ascii: "f"))
    }

    static func isValidUuid(_ uuid: String) -> Bool {
        let bytes = Array(uuid.utf8)
        guard bytes.count == 36, uuid != "00000000-0000-0000-0000-000000000000" else { return false }
        for (index, c) in bytes.enumerated() {
            let separator = index == 8 || index == 13 || index == 18 || index == 23
            if separator ? c != UInt8(ascii: "-") : !isLowerHex(c) { return false }
        }
        return true
    }

    /// detail::ValidProfile.
    var isValid: Bool {
        guard let host = IpPrefix.parseHost(address), !host.isNonUnicastOrLocal,
              port != 0, persistentKeepalive != 0,
              maxParallelConnections != 0, maxParallelConnections <= 3,
              StealthProfile.isValidUuid(uuid),
              !shortId.isEmpty, shortId.utf8.count <= 16, shortId.utf8.count % 2 == 0,
              shortId.utf8.allSatisfy(StealthProfile.isLowerHex) else { return false }
        // Strict unpadded base64url of 32 bytes; the last two bits are unused.
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".utf8)
        let key = Array(publicKey.utf8)
        guard key.count == 43, key.allSatisfy({ alphabet.contains($0) }),
              let last = key.last, let lastIndex = alphabet.firstIndex(of: last), lastIndex % 4 == 0 else {
            return false
        }
        let name = serverName
        guard let canonical = BootstrapDNS.canonicalHost(name), name == canonical,
              name.utf8.count >= 4, name.contains("."),
              !name.utf8.allSatisfy({ ($0 >= UInt8(ascii: "0") && $0 <= UInt8(ascii: "9")) || $0 == UInt8(ascii: ".") }),
              name != "fuzevpn.com", !name.hasSuffix(".fuzevpn.com") else { return false }
        if type == StealthProfile.rawType { return path.isEmpty }
        let pathAlphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_/".utf8)
        return type == StealthProfile.xhttpType && path.utf8.count >= 2 && path.utf8.count <= 65 &&
            path.hasPrefix("/") && path.utf8.allSatisfy { pathAlphabet.contains($0) }
    }

    /// fuzevpn_stealth::Decode: exactly 10 (raw) or 12 (xhttp) members.
    static func decode(_ fields: [String: JSONValue]) -> StealthProfile? {
        func text(_ key: String) -> String? { fields[key]?.stringValue }
        func number(_ key: String) -> UInt16 {
            guard let value = fields[key]?.intValue, value > 0, value <= 65535 else { return 0 }
            return UInt16(value)
        }
        guard let type = text("type"), let fingerprint = text("fingerprint"), fingerprint == "chrome",
              let address = text("address"), let uuid = text("uuid"), let name = text("serverName"),
              let key = text("publicKey"), let shortId = text("shortId") else { return nil }
        let xhttp = type == xhttpType
        let mode = text("mode")
        let path = text("path")
        guard fields.count == (xhttp ? 12 : 10) else { return nil }
        if xhttp && (mode != "auto" || path == nil) { return nil }
        var result = StealthProfile()
        result.address = address
        result.port = number("port")
        result.persistentKeepalive = number("persistentKeepalive")
        result.maxParallelConnections = number("maxParallelConnections")
        result.type = type
        result.uuid = uuid
        result.serverName = name
        result.publicKey = key
        result.shortId = shortId
        if xhttp { result.path = path ?? "" }
        return result.isValid ? result : nil
    }

    /// fuzevpn_stealth::Encode: the relay JSON, or nil.
    func encode(endpoint: String) -> [UInt8]? {
        guard isValid, WireGuardEndpoint.parse(endpoint) != nil else { return nil }
        var json = JSONWriter()
        json.begin()
        json.string("address", address)
        json.number("port", Int64(port))
        json.string("type", type)
        json.string("uuid", uuid)
        json.string("serverName", serverName)
        json.string("publicKey", publicKey)
        json.string("shortId", shortId)
        json.string("fingerprint", "chrome")
        if !path.isEmpty {
            json.string("path", path)
            json.string("mode", "auto")
        }
        json.number("maxParallelConnections", Int64(maxParallelConnections))
        json.string("endpoint", endpoint)
        return json.finish()
    }
}

struct StealthAttempt {
    var account: String
    var clientPublicKey: String
    var transport: StealthProfile

    /// DecodeStealthAttempt.
    static func decode(_ arguments: ArgumentMap) -> StealthAttempt? {
        guard let account = arguments.string("accountId"), KeyMaterial.isAccountId(account),
              let publicKey = arguments.string("clientPublicKey"), KeyMaterial.isWireGuardKey(publicKey),
              let fields = arguments.object("stealth"),
              let transport = StealthProfile.decode(fields) else { return nil }
        return StealthAttempt(account: account, clientPublicKey: publicKey, transport: transport)
    }
}

// MARK: - AmneziaWG

struct AmneziaWgConfiguration {
    static let endpointPort = ":51821"

    var account = ""
    var endpoint = ""
    var address = ""
    /// Canonical rendering of the private IPv6 host, or empty.
    var addressIpv6 = ""
    var serverPublicKey = ""
    var headerProtectionKey = ""
    var persistentKeepalive: Int64 = 0
    var dns: [String] = []
    var headers: [UInt64] = [0, 0, 0, 0]
    var protection = SessionProtection()

    var isDualStack: Bool { !addressIpv6.isEmpty }

    /// CanonicalAmneziaWgIpv4.
    static func isCanonicalIpv4(_ text: String) -> Bool {
        guard let host = IpPrefix.parseHost(text), !host.ipv6, !host.isNonUnicastOrLocal else { return false }
        return host.text == text + "/32"
    }

    /// PrivateAmneziaWgIpv6Host: the service's own rendering of the host.
    static func privateIpv6Host(_ text: String) -> String? {
        guard text.hasSuffix("/128"),
              let host = IpPrefix.parseHost(String(text.dropLast(4))), host.ipv6,
              IpPrefix.make("fc00::/7").contains(host) else { return nil }
        return host.text
    }

    /// fuzevpn_awg::ParseNumber + canonical decimal check.
    static func header(_ text: String) -> UInt64? {
        guard !text.isEmpty, text.utf8.count <= 20,
              text.utf8.allSatisfy({ $0 >= UInt8(ascii: "0") && $0 <= UInt8(ascii: "9") }),
              let value = UInt64(text), value <= UInt64(UInt32.max), String(value) == text else { return nil }
        return value
    }

    /// DecodeAmneziaWgConfiguration.
    static func decode(_ arguments: ArgumentMap) -> AmneziaWgConfiguration? {
        guard let account = arguments.string("accountId"), KeyMaterial.isAccountId(account),
              let deviceId = arguments.string("deviceId"), KeyMaterial.isAccountId(deviceId),
              let server = arguments.string("serverPublicKey"), KeyMaterial.isAmneziaWgKey(server),
              let endpoint = arguments.string("endpoint"), endpoint.hasSuffix(endpointPort),
              isCanonicalIpv4(String(endpoint.dropLast(endpointPort.count))),
              let addresses = arguments.stringList("addresses"),
              !addresses.isEmpty, addresses.count <= 2,
              addresses[0].hasSuffix("/32"), isCanonicalIpv4(String(addresses[0].dropLast(3))),
              let dns = arguments.stringList("dns"),
              !dns.isEmpty, dns.count <= TunnelIPC.maximumAmneziaWgResolvers,
              let routes = arguments.stringList("allowedIps"),
              routes.count == addresses.count, routes[0] == "0.0.0.0/0",
              arguments.integer("mtu") == 1280,
              let keepalive = arguments.integer("persistentKeepaliveSeconds"), keepalive >= 0, keepalive <= 65535,
              let parameters = arguments.object("parameters"), parameters.count == 11 else { return nil }
        var result = AmneziaWgConfiguration()
        if addresses.count == 2 {
            guard routes[1] == "::/0", let canonical = privateIpv6Host(addresses[1]) else { return nil }
            result.addressIpv6 = canonical
        }
        guard dns.allSatisfy(isCanonicalIpv4) else { return nil }
        let map = ArgumentMap(parameters)
        guard let headerKey = map.string("HeaderProtectionKey"), KeyMaterial.isAmneziaWgKey(headerKey),
              map.bool("RandomTrailers", default: false),
              !map.bool("DisableCookies", default: true) else { return nil }
        for index in 0..<4 {
            let suffix = String(index + 1)
            guard map.integer("S" + suffix) == 16,
                  let text = map.string("H" + suffix), let value = header(text) else { return nil }
            for previous in 0..<index where result.headers[previous] == value { return nil }
            result.headers[index] = value
        }
        result.account = account
        result.endpoint = endpoint
        result.address = addresses[0]
        result.serverPublicKey = server
        result.headerProtectionKey = headerKey
        result.persistentKeepalive = keepalive
        result.dns = dns
        guard let protection = SessionProtection.decode(arguments), !protection.split.isActive else { return nil }
        result.protection = protection
        return result
    }

    /// Tunnel addresses with IPv4 only applied.
    func engineAddresses(ipv4Only: Bool) -> [String] {
        isDualStack && !ipv4Only ? [address, addressIpv6] : [address]
    }

    func engineAllowedIps(ipv4Only: Bool) -> [String] {
        isDualStack && !ipv4Only ? ["0.0.0.0/0", "::/0"] : ["0.0.0.0/0"]
    }

    /// The AuthorizeServer request of an AmneziaWG reconnect profile.
    var authorizationRequest: ServerAuthorization.Request {
        var request = ServerAuthorization.Request()
        request.protocolKind = .wireguard
        request.endpoint = endpoint
        request.serverIdentity = serverPublicKey
        request.addresses = [address]
        request.allowedIps = ["0.0.0.0/0"]
        if isDualStack {
            request.addresses.append(addressIpv6)
            request.allowedIps.append("::/0")
        }
        request.dns = dns
        return request
    }
}

// MARK: - Engine profiles

/// Minimal JSON object writer over validated values; the bytes can be wiped.
struct JSONWriter {
    private var bytes: [UInt8] = []
    private var first = true

    mutating func begin() {
        bytes.reserveCapacity(1024)
        bytes.append(UInt8(ascii: "{"))
        first = true
    }

    private mutating func key(_ name: String) {
        if !first { bytes.append(UInt8(ascii: ",")) }
        first = false
        appendQuoted(name)
        bytes.append(UInt8(ascii: ":"))
    }

    private mutating func appendQuoted(_ text: String) {
        bytes.append(UInt8(ascii: "\""))
        for c in text.utf8 {
            switch c {
            case UInt8(ascii: "\""), UInt8(ascii: "\\"):
                bytes.append(UInt8(ascii: "\\"))
                bytes.append(c)
            case 0..<0x20:
                let hex = Array("0123456789abcdef".utf8)
                bytes.append(contentsOf: Array("\\u00".utf8))
                bytes.append(hex[Int(c >> 4)])
                bytes.append(hex[Int(c & 0x0f)])
            default:
                bytes.append(c)
            }
        }
        bytes.append(UInt8(ascii: "\""))
    }

    mutating func string(_ name: String, _ value: String) {
        key(name)
        appendQuoted(value)
    }

    /// A string value given as bytes (secrets), copied without escaping:
    /// callers pass validated base64 only.
    mutating func secret(_ name: String, _ value: [UInt8]) {
        key(name)
        bytes.append(UInt8(ascii: "\""))
        bytes.append(contentsOf: value)
        bytes.append(UInt8(ascii: "\""))
    }

    mutating func number(_ name: String, _ value: Int64) {
        key(name)
        bytes.append(contentsOf: Array(String(value).utf8))
    }

    mutating func bool(_ name: String, _ value: Bool) {
        key(name)
        bytes.append(contentsOf: Array((value ? "true" : "false").utf8))
    }

    mutating func strings(_ name: String, _ values: [String]) {
        key(name)
        bytes.append(UInt8(ascii: "["))
        for (index, value) in values.enumerated() {
            if index > 0 { bytes.append(UInt8(ascii: ",")) }
            appendQuoted(value)
        }
        bytes.append(UInt8(ascii: "]"))
    }

    /// Nested object written by `body`.
    mutating func object(_ name: String, _ body: (inout JSONWriter) -> Void) {
        key(name)
        var nested = JSONWriter()
        nested.begin()
        body(&nested)
        var inner = nested.finish()
        bytes.append(contentsOf: inner)
        SecureMemory.wipe(&inner)
    }

    mutating func finish() -> [UInt8] {
        bytes.append(UInt8(ascii: "}"))
        let result = bytes
        SecureMemory.wipe(&bytes)
        return result
    }
}

enum EngineProfile {
    /// go-engine spec 6.1 (7 members, and `split` for a tunnel with
    /// split-tunnel domains: the handle of their gate).
    static func wireGuard(privateKey: [UInt8], addresses: [String], dns: [String], serverPublicKey: String,
                          endpoint: String, allowedIps: [String], keepalive: Int64, split: Int32?) -> [UInt8] {
        var json = JSONWriter()
        json.begin()
        json.secret("privateKey", privateKey)
        json.strings("addresses", addresses)
        json.strings("dns", dns)
        json.string("serverPublicKey", serverPublicKey)
        json.string("endpoint", endpoint)
        json.strings("allowedIps", allowedIps)
        json.number("persistentKeepaliveSeconds", keepalive)
        if let split = split { json.number("split", Int64(split)) }
        return json.finish()
    }

    /// go-engine spec 5.1 (exactly 9 members). `endpoint` is the one of the
    /// configuration, or its form behind the NAT64 of the network.
    static func amneziaWg(privateKey: [UInt8], configuration: AmneziaWgConfiguration, endpoint: String,
                          ipv4Only: Bool) -> [UInt8] {
        var json = JSONWriter()
        json.begin()
        json.secret("privateKey", privateKey)
        json.strings("addresses", configuration.engineAddresses(ipv4Only: ipv4Only))
        json.strings("dns", configuration.dns)
        json.string("serverPublicKey", configuration.serverPublicKey)
        json.string("endpoint", endpoint)
        json.strings("allowedIps", configuration.engineAllowedIps(ipv4Only: ipv4Only))
        json.number("mtu", 1280)
        json.number("persistentKeepaliveSeconds", configuration.persistentKeepalive)
        json.object("parameters") { parameters in
            for index in 0..<4 { parameters.number("S\(index + 1)", 16) }
            for index in 0..<4 { parameters.string("H\(index + 1)", String(configuration.headers[index])) }
            parameters.string("HeaderProtectionKey", configuration.headerProtectionKey)
            parameters.bool("RandomTrailers", true)
            parameters.bool("DisableCookies", false)
        }
        return json.finish()
    }
}

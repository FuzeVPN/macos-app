// SPDX-License-Identifier: MPL-2.0
//
// Argument decoding shared by the WireGuard and OpenVPN channels, ported from
// the Windows runner so that a request the Windows broker rejects is rejected
// here with the same code before anything is started:
//   * split_tunnel_policy.h / split_tunnel_arguments.h (parsing and
//     normalization only; route arithmetic belongs to the extension),
//   * wireguard_tunnel.cpp (IsAccountID, IsWireGuardKey, DecodeProtectionOptions,
//     DecodeConfiguration, DecodeStealthAttempt, DecodeAmneziaWgConfiguration),
//   * stealth_profile.h (Decode), server_authorization.h (ParseHost,
//     IsNonUnicastOrLocal), api_bootstrap_dns.h (CanonicalHost),
//   * openvpn_tunnel.cpp (ProtectionOptions, Activation) and
//     openvpn_core_module.cpp (Identifier).
// The extension validates every request again; nothing here is trusted there.
//
// Parsers work on UTF-8 bytes, like the C++ code they port, so that non-ASCII
// input can never be normalized into something acceptable.

import Foundation

// MARK: - Identifiers and keys

enum FuzeValidation {
    private static func isIdentifierByte(_ byte: UInt8) -> Bool {
        switch byte {
        case 0x61...0x7a, 0x41...0x5a, 0x30...0x39, 0x2d, 0x5f:
            return true
        default:
            return false
        }
    }

    /// Account and device identifiers: 1-128 characters of [A-Za-z0-9_-]
    /// (IsAccountID, OpenVPN Identifier).
    static func isAccountID(_ value: String) -> Bool {
        let bytes = Array(value.utf8)
        return !bytes.isEmpty && bytes.count <= 128 && bytes.allSatisfy(isIdentifierByte)
    }

    private static func isBase64Byte(_ byte: UInt8) -> Bool {
        switch byte {
        case 0x41...0x5a, 0x61...0x7a, 0x30...0x39, 0x2b, 0x2f:
            return true
        default:
            return false
        }
    }

    /// 44-character standard base64 of a 32-byte key (IsWireGuardKey).
    static func isWireGuardKey(_ value: String) -> Bool {
        let bytes = Array(value.utf8)
        guard bytes.count == 44, bytes[43] == 0x3d,
              bytes[0..<43].allSatisfy(isBase64Byte) else { return false }
        return Data(base64Encoded: value)?.count == 32
    }

    /// WireGuard key that is not all zero (IsAmneziaWgKey).
    static func isAmneziaWgKey(_ value: String) -> Bool {
        isWireGuardKey(value) && value != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    }

    /// Lowercase, dot-separated host name (api_bootstrap_dns.h CanonicalHost).
    /// Returns nil when `input` is not a valid host name.
    static func canonicalHost(_ input: String) -> String? {
        var bytes = Array(input.utf8)
        guard !bytes.isEmpty, bytes.count <= 254 else { return nil }
        if bytes.last == 0x2e { bytes.removeLast() }
        guard !bytes.isEmpty, bytes.count <= 253 else { return nil }
        for index in bytes.indices where bytes[index] >= 0x41 && bytes[index] <= 0x5a {
            bytes[index] += 0x20
        }
        var start = 0
        while start < bytes.count {
            var end = start
            while end < bytes.count && bytes[end] != 0x2e { end += 1 }
            guard end != start, end - start <= 63,
                  bytes[start] != 0x2d, bytes[end - 1] != 0x2d else { return nil }
            for byte in bytes[start..<end] {
                let allowed = (byte >= 0x61 && byte <= 0x7a) ||
                    (byte >= 0x30 && byte <= 0x39) || byte == 0x2d
                guard allowed else { return nil }
            }
            start = end + 1
        }
        guard bytes.last != 0x2e else { return nil }
        return String(decoding: bytes, as: UTF8.self)
    }
}

// MARK: - IP prefixes (split_tunnel_policy.h)

struct IPPrefix: Equatable {
    var isIPv6: Bool
    /// Network byte order, always 16 bytes; IPv4 uses the first four.
    var bytes: [UInt8]
    var length: Int

    static let maximumTextLength = 64

    var bitCount: Int { isIPv6 ? 128 : 32 }

    func bit(_ index: Int) -> Bool {
        (bytes[index / 8] >> (7 - index % 8)) & 1 == 1
    }

    /// True when every bit after the prefix length is zero.
    var isCanonical: Bool {
        guard length >= 0, length <= bitCount, bytes.count == 16 else { return false }
        for index in length..<bitCount where bit(index) { return false }
        for index in (bitCount / 8)..<16 where bytes[index] != 0 { return false }
        return true
    }

    func contains(_ inner: IPPrefix) -> Bool {
        guard isIPv6 == inner.isIPv6, length <= inner.length else { return false }
        for index in 0..<length where bit(index) != inner.bit(index) { return false }
        return true
    }

    func overlaps(_ other: IPPrefix) -> Bool {
        contains(other) || other.contains(self)
    }

    /// "address" (a host) or "address/length"; host bits must be zero
    /// (ParseIpPrefix).
    static func parse(_ text: String) -> IPPrefix? {
        let bytes = Array(text.utf8)
        guard !bytes.isEmpty, bytes.count <= maximumTextLength else { return nil }
        let slash = bytes.firstIndex(of: 0x2f)
        let address = slash.map { Array(bytes[..<$0]) } ?? bytes
        let ipv6 = address.contains(0x3a)
        guard let parsed = ipv6 ? IPAddressText.parseIPv6(address) : IPAddressText.parseIPv4(address) else {
            return nil
        }
        let bits = ipv6 ? 128 : 32
        var length = bits
        if let slash = slash {
            guard let value = IPAddressText.parseDecimal(Array(bytes[(slash + 1)...]), maximum: bits) else {
                return nil
            }
            length = value
        }
        let prefix = IPPrefix(isIPv6: ipv6, bytes: parsed, length: length)
        return prefix.isCanonical ? prefix : nil
    }

    /// A single address of at most 45 characters, as a /32 or /128
    /// (server_authorization.h ParseHost).
    static func parseHost(_ text: String) -> IPPrefix? {
        let bytes = Array(text.utf8)
        guard !bytes.isEmpty, bytes.count <= 45 else { return nil }
        let ipv6 = bytes.contains(0x3a)
        guard let parsed = ipv6 ? IPAddressText.parseIPv6(bytes) : IPAddressText.parseIPv4(bytes) else {
            return nil
        }
        return IPPrefix(isIPv6: ipv6, bytes: parsed, length: ipv6 ? 128 : 32)
    }

    /// Parses a constant of this file; a typo is a programming error.
    static func constant(_ text: String) -> IPPrefix {
        guard let prefix = parse(text) else { preconditionFailure("invalid prefix constant") }
        return prefix
    }

    /// Dotted IPv4 or RFC 5952 IPv6 text of the address part.
    var addressText: String {
        if !isIPv6 {
            return bytes[0..<4].map { String($0) }.joined(separator: ".")
        }
        var groups: [Int] = []
        for index in 0..<8 {
            groups.append(Int(bytes[index * 2]) << 8 | Int(bytes[index * 2 + 1]))
        }
        // Compress the first longest run of at least two zero groups.
        var bestStart = -1
        var bestLength = 0
        var index = 0
        while index < 8 {
            if groups[index] != 0 {
                index += 1
                continue
            }
            var end = index
            while end < 8 && groups[end] == 0 { end += 1 }
            if end - index > bestLength && end - index >= 2 {
                bestStart = index
                bestLength = end - index
            }
            index = end
        }
        var result = ""
        index = 0
        while index < 8 {
            if index == bestStart {
                result += "::"
                index += bestLength
                continue
            }
            if !result.isEmpty && !result.hasSuffix(":") { result += ":" }
            result += String(groups[index], radix: 16)
            index += 1
        }
        return result
    }

    /// "address/length" (FormatIpPrefix).
    var text: String { "\(addressText)/\(length)" }

    /// Lexicographic order of the network bytes (std::array operator<).
    static func bytesPrecede(_ left: IPPrefix, _ right: IPPrefix) -> Bool {
        left.bytes.lexicographicallyPrecedes(right.bytes)
    }
}

enum IPAddressText {
    /// 1-3 decimal digits, no leading zero, at most `maximum` (ParseDecimal).
    static func parseDecimal(_ text: [UInt8], maximum: Int) -> Int? {
        guard !text.isEmpty, text.count <= 3, !(text.count > 1 && text[0] == 0x30) else {
            return nil
        }
        var result = 0
        for byte in text {
            guard byte >= 0x30 && byte <= 0x39 else { return nil }
            result = result * 10 + Int(byte - 0x30)
        }
        return result <= maximum ? result : nil
    }

    /// Strict dotted quad (ParseIpv4). Returns 16 bytes.
    static func parseIPv4(_ text: [UInt8]) -> [UInt8]? {
        let parts = text.split(separator: 0x2e, omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var result = [UInt8](repeating: 0, count: 16)
        for (index, part) in parts.enumerated() {
            guard let octet = parseDecimal(Array(part), maximum: 255) else { return nil }
            result[index] = UInt8(octet)
        }
        return result
    }

    private static func hexValue(_ byte: UInt8) -> UInt32? {
        switch byte {
        case 0x30...0x39: return UInt32(byte - 0x30)
        case 0x61...0x66: return UInt32(byte - 0x61 + 10)
        case 0x41...0x46: return UInt32(byte - 0x41 + 10)
        default: return nil
        }
    }

    private static func parseIPv6Groups(_ text: ArraySlice<UInt8>) -> [UInt16]? {
        if text.isEmpty { return [] }
        var groups: [UInt16] = []
        for group in text.split(separator: 0x3a, omittingEmptySubsequences: false) {
            guard !group.isEmpty, group.count <= 4 else { return nil }
            var value: UInt32 = 0
            for byte in group {
                guard let digit = hexValue(byte) else { return nil }
                value = value * 16 + digit
            }
            groups.append(UInt16(value))
        }
        return groups
    }

    private static func findDoubleColon(_ text: [UInt8], from start: Int) -> Int? {
        guard text.count >= 2, start <= text.count - 2 else { return nil }
        for index in start...(text.count - 2) where text[index] == 0x3a && text[index + 1] == 0x3a {
            return index
        }
        return nil
    }

    /// IPv6 without embedded IPv4 or zone (ParseIpv6). Returns 16 bytes.
    static func parseIPv6(_ text: [UInt8]) -> [UInt8]? {
        guard text.count >= 2, text.count <= 39 else { return nil }
        var head: [UInt16]
        var tail: [UInt16] = []
        if let gap = findDoubleColon(text, from: 0) {
            if findDoubleColon(text, from: gap + 1) != nil { return nil }
            guard let parsedHead = parseIPv6Groups(text[0..<gap]),
                  let parsedTail = parseIPv6Groups(text[(gap + 2)...]),
                  parsedHead.count + parsedTail.count <= 7 else { return nil }
            head = parsedHead
            tail = parsedTail
        } else {
            guard let parsed = parseIPv6Groups(text[...]), parsed.count == 8 else { return nil }
            head = parsed
        }
        var result = [UInt8](repeating: 0, count: 16)
        for (index, group) in head.enumerated() {
            result[index * 2] = UInt8(group >> 8)
            result[index * 2 + 1] = UInt8(group & 0xff)
        }
        for (index, group) in tail.enumerated() {
            let position = 8 - tail.count + index
            result[position * 2] = UInt8(group >> 8)
            result[position * 2 + 1] = UInt8(group & 0xff)
        }
        return result
    }

    /// Addresses that can never be a VPN server or a resolver reached through
    /// it (IsNonUnicastOrLocal).
    static func isNonUnicastOrLocal(_ host: IPPrefix) -> Bool {
        let ranges = host.isIPv6 ? nonUnicastIPv6 : nonUnicastIPv4
        return ranges.contains { $0.contains(host) }
    }

    private static let nonUnicastIPv4: [IPPrefix] = [
        "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
    ].map(IPPrefix.constant)

    private static let nonUnicastIPv6: [IPPrefix] = [
        "::/128", "::1/128", "fe80::/10", "ff00::/8", "::ffff:0:0/96",
    ].map(IPPrefix.constant)
}

// MARK: - Split tunnel (split_tunnel_policy.h, split_tunnel_arguments.h)

struct SplitTunnelPolicy: Equatable {
    enum Mode: String {
        case off
        case exclude
        case include
    }

    static let maximumPrefixes = 16
    static let maximumDomains = 16
    static let maximumDomainText = 253

    var mode: Mode = .off
    var prefixes: [IPPrefix] = []
    var domains: [String] = []
    var allowLan = false

    var isActive: Bool {
        switch mode {
        case .exclude: return !prefixes.isEmpty || !domains.isEmpty || allowLan
        case .include: return !prefixes.isEmpty || !domains.isEmpty
        case .off: return false
        }
    }

    private static let forbiddenPrefixes: [IPPrefix] = [
        "0.0.0.0/8", "127.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4",
        "::/128", "::1/128", "::ffff:0:0/96", "ff00::/8",
    ].map(IPPrefix.constant)

    static func isAllowedPrefix(_ prefix: IPPrefix) -> Bool {
        guard prefix.length > 0, prefix.isCanonical else { return false }
        return !forbiddenPrefixes.contains { $0.overlaps(prefix) }
    }

    /// Sorted, without duplicates or prefixes covered by a wider entry.
    static func normalize(_ prefixes: [IPPrefix]) -> [IPPrefix] {
        let sorted = prefixes.sorted { left, right in
            if left.isIPv6 != right.isIPv6 { return !left.isIPv6 }
            if left.bytes != right.bytes { return IPPrefix.bytesPrecede(left, right) }
            return left.length < right.length
        }
        var result: [IPPrefix] = []
        for prefix in sorted where !result.contains(where: { $0.contains(prefix) }) {
            result.append(prefix)
        }
        return result
    }

    static func isCanonicalDomain(_ name: String) -> Bool {
        let bytes = Array(name.utf8)
        guard !bytes.isEmpty, bytes.count <= maximumDomainText else { return false }
        let labels = bytes.split(separator: 0x2e, omittingEmptySubsequences: false)
        for label in labels {
            guard !label.isEmpty, label.count <= 63,
                  label.first != 0x2d, label.last != 0x2d else { return false }
            for byte in label {
                switch byte {
                case 0x61...0x7a, 0x30...0x39, 0x2d, 0x5f:
                    continue
                default:
                    return false
                }
            }
        }
        // A numeric top-level label would make an IPv4 literal look like a name.
        guard let top = labels.last else { return false }
        let numericTop = top.allSatisfy { $0 >= 0x30 && $0 <= 0x39 }
        return labels.count >= 2 && !numericTop
    }

    /// `name` is `domain` itself or one of its subdomains.
    static func domain(_ domain: String, covers name: String) -> Bool {
        let domainBytes = Array(domain.utf8)
        let nameBytes = Array(name.utf8)
        if nameBytes.count == domainBytes.count { return nameBytes == domainBytes }
        guard nameBytes.count > domainBytes.count else { return false }
        let offset = nameBytes.count - domainBytes.count
        return Array(nameBytes[offset...]) == domainBytes && nameBytes[offset - 1] == 0x2e
    }

    static func isReservedDomain(_ name: String) -> Bool {
        ["localhost", "local", "invalid", "arpa", "onion"].contains { domain($0, covers: name) }
    }

    private static func bytesPrecede(_ left: String, _ right: String) -> Bool {
        Array(left.utf8).lexicographicallyPrecedes(Array(right.utf8))
    }

    static func normalize(domains: [String]) -> [String] {
        let sorted = domains.sorted { left, right in
            let leftCount = left.utf8.count
            let rightCount = right.utf8.count
            return leftCount != rightCount ? leftCount < rightCount : bytesPrecede(left, right)
        }
        var result: [String] = []
        for name in sorted where !result.contains(where: { domain($0, covers: name) }) {
            result.append(name)
        }
        return result.sorted(by: bytesPrecede)
    }

    /// DecodeSplitTunnelPolicy: nil rejects the request; an inert request
    /// normalizes to off.
    static func decode(
        mode modeText: String,
        ranges: [String],
        domains: [String],
        allowLan: Bool
    ) -> SplitTunnelPolicy? {
        guard ranges.count <= maximumPrefixes, domains.count <= maximumDomains else { return nil }
        var result = SplitTunnelPolicy()
        switch modeText {
        case "", "off": result.mode = .off
        case "exclude": result.mode = .exclude
        case "include": result.mode = .include
        default: return nil
        }
        var prefixes: [IPPrefix] = []
        for text in ranges {
            guard let prefix = IPPrefix.parse(text), isAllowedPrefix(prefix) else { return nil }
            prefixes.append(prefix)
        }
        for name in domains {
            guard isCanonicalDomain(name), !isReservedDomain(name) else { return nil }
        }
        if result.mode != .off {
            result.prefixes = normalize(prefixes)
            result.domains = normalize(domains: domains)
        }
        result.allowLan = result.mode == .exclude && allowLan
        if !result.isActive { result = SplitTunnelPolicy() }
        return result
    }

    /// DecodeSplitTunnelArguments: absent keys mean off; a present key of the
    /// wrong type rejects the whole request.
    static func decode(arguments: [String: JSONValue]) -> SplitTunnelPolicy? {
        var mode = ""
        var ranges: [String] = []
        var domains: [String] = []
        var allowLan = false
        if let value = arguments["splitTunnelMode"] {
            guard let text = value.stringValue else { return nil }
            mode = text
        }
        if let value = arguments["splitTunnelRoutes"] {
            guard let list = ChannelArgumentReader.stringList(value), list.count <= maximumPrefixes else {
                return nil
            }
            ranges = list
        }
        if let value = arguments["splitTunnelDomains"] {
            guard let list = ChannelArgumentReader.stringList(value), list.count <= maximumDomains else {
                return nil
            }
            domains = list
        }
        if let value = arguments["splitTunnelLan"] {
            guard let flag = value.boolValue else { return nil }
            allowLan = flag
        }
        return decode(mode: mode, ranges: ranges, domains: domains, allowLan: allowLan)
    }
}

// MARK: - Protection options

/// DecodeProtectionOptions / ProtectionOptions: a flag that is absent or not
/// a bool takes its default; a malformed split rejects the request.
struct ProtectionOptions: Equatable {
    var killSwitch = true
    var dnsProtection = true
    var webRtcProtection = true
    var ipv4Only = false
    var split = SplitTunnelPolicy()

    static let flagKeys = ["killSwitch", "dnsProtection", "webRtcProtection", "ipv4Only"]
    static let splitKeys = ["splitTunnelMode", "splitTunnelRoutes", "splitTunnelDomains", "splitTunnelLan"]

    static func decode(_ arguments: [String: JSONValue]) -> ProtectionOptions? {
        var options = ProtectionOptions()
        options.killSwitch = arguments["killSwitch"]?.boolValue ?? true
        options.dnsProtection = arguments["dnsProtection"]?.boolValue ?? true
        options.webRtcProtection = arguments["webRtcProtection"]?.boolValue ?? true
        options.ipv4Only = arguments["ipv4Only"]?.boolValue ?? false
        guard let split = SplitTunnelPolicy.decode(arguments: arguments) else { return nil }
        options.split = split
        return options
    }

    var settings: TunnelProtectionSettings {
        TunnelProtectionSettings(
            killSwitch: killSwitch,
            dnsProtection: dnsProtection,
            webRtcProtection: webRtcProtection,
            ipv4Only: ipv4Only,
            allowLocalNetwork: split.allowLan
        )
    }

    /// Whether a prepare has traffic to hold back before the tunnel is up:
    /// all of it with the kill switch, IPv6 with IPv4 only.
    var blocksBeforeTunnel: Bool { killSwitch || ipv4Only }

    /// Whether a failed connect keeps the session. Only with the kill switch
    /// (Windows also keeps the IPv6 block of IPv4 only): any other standby
    /// lets IPv4 out in clear, while macOS shows a connected VPN.
    var retainsProtectionAfterFailure: Bool { killSwitch }

    /// Arguments of the prepare request equivalent to `source`: the Dart
    /// protection keys copied unchanged, so that the extension decodes them
    /// with exactly the rules it applies to the connect request itself.
    static func prepareArguments(from source: [String: JSONValue], stealth: Bool) -> JSONValue {
        var arguments: [String: JSONValue] = [:]
        for key in flagKeys + splitKeys {
            if let value = source[key] { arguments[key] = value }
        }
        if stealth { arguments["stealth"] = .bool(true) }
        return .object(arguments)
    }
}

// MARK: - Argument reader helpers

enum ChannelArgumentReader {
    /// A list whose items are all strings; nil for anything else.
    static func stringList(_ value: JSONValue?) -> [String]? {
        guard let items = value?.arrayValue else { return nil }
        var result: [String] = []
        result.reserveCapacity(items.count)
        for item in items {
            guard let text = item.stringValue else { return nil }
            result.append(text)
        }
        return result
    }

    /// Integer argument; a floating-point or boolean value is not an integer
    /// (IntegerArgument accepts only int32 and int64).
    static func integer(_ value: JSONValue?) -> Int64? {
        value?.intValue
    }
}

// MARK: - WireGuard requests

/// Decoded parts of a `connect`/`connectStealth` activation the application
/// needs (DecodeConfiguration is structural; the extension runs
/// IsValidConfiguration after the server authorization).
struct WireGuardActivation {
    var protection: ProtectionOptions

    static func decode(_ arguments: [String: JSONValue]) -> WireGuardActivation? {
        guard arguments["address"]?.stringValue != nil,
              arguments["serverPublicKey"]?.stringValue != nil,
              arguments["endpoint"]?.stringValue != nil,
              ChannelArgumentReader.stringList(arguments["dns"]) != nil,
              ChannelArgumentReader.stringList(arguments["allowedIps"]) != nil else { return nil }
        if let addresses = arguments["addresses"], ChannelArgumentReader.stringList(addresses) == nil {
            return nil
        }
        guard let protection = ProtectionOptions.decode(arguments) else { return nil }
        return WireGuardActivation(protection: protection)
    }
}

/// DecodeStealthAttempt: the account and public key the request claims, and
/// a relay profile that passes stealth_profile.h.
struct StealthAttempt {
    var accountId: String
    var clientPublicKey: String

    static func decode(_ arguments: [String: JSONValue]) -> StealthAttempt? {
        guard let account = arguments["accountId"]?.stringValue,
              FuzeValidation.isAccountID(account),
              let publicKey = arguments["clientPublicKey"]?.stringValue,
              FuzeValidation.isWireGuardKey(publicKey),
              let transport = arguments["stealth"]?.objectValue,
              StealthProfile.isValid(transport) else { return nil }
        return StealthAttempt(accountId: account, clientPublicKey: publicKey)
    }
}

/// stealth_profile.h Decode + ValidProfile.
enum StealthProfile {
    private static func isLowerHex(_ byte: UInt8) -> Bool {
        (byte >= 0x30 && byte <= 0x39) || (byte >= 0x61 && byte <= 0x66)
    }

    private static func isValidUUID(_ text: String) -> Bool {
        let bytes = Array(text.utf8)
        guard bytes.count == 36, text != "00000000-0000-0000-0000-000000000000" else { return false }
        for (index, byte) in bytes.enumerated() {
            let separator = index == 8 || index == 13 || index == 18 || index == 23
            if separator ? byte != 0x2d : !isLowerHex(byte) { return false }
        }
        return true
    }

    /// 1-65535 from an integer value, else 0 (Decode's `number`).
    private static func port(_ value: JSONValue?) -> Int {
        guard let number = value?.intValue, number > 0, number <= 65535 else { return 0 }
        return Int(number)
    }

    private static let base64URLAlphabet =
        Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".utf8)

    private static let pathAlphabet =
        Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_/".utf8)

    static func isValid(_ fields: [String: JSONValue]) -> Bool {
        guard let type = fields["type"]?.stringValue,
              fields["fingerprint"]?.stringValue == "chrome",
              let address = fields["address"]?.stringValue,
              let uuid = fields["uuid"]?.stringValue,
              let serverName = fields["serverName"]?.stringValue,
              let publicKey = fields["publicKey"]?.stringValue,
              let shortId = fields["shortId"]?.stringValue else { return false }
        let xhttp = type == "vless-reality-xhttp"
        let path = fields["path"]?.stringValue
        guard fields.count == (xhttp ? 12 : 10) else { return false }
        if xhttp {
            guard fields["mode"]?.stringValue == "auto", path != nil else { return false }
        }

        guard let host = IPPrefix.parseHost(address), !IPAddressText.isNonUnicastOrLocal(host),
              port(fields["port"]) != 0,
              port(fields["persistentKeepalive"]) != 0 else { return false }
        let parallel = port(fields["maxParallelConnections"])
        guard parallel != 0, parallel <= 3, isValidUUID(uuid) else { return false }
        let shortBytes = Array(shortId.utf8)
        guard !shortBytes.isEmpty, shortBytes.count <= 16, shortBytes.count % 2 == 0,
              shortBytes.allSatisfy(isLowerHex) else { return false }

        // Strict unpadded base64url for 32 bytes; the last two bits are unused.
        let keyBytes = Array(publicKey.utf8)
        guard keyBytes.count == 43, keyBytes.allSatisfy({ base64URLAlphabet.contains($0) }),
              let lastIndex = base64URLAlphabet.firstIndex(of: keyBytes[42]),
              lastIndex % 4 == 0 else { return false }

        let nameBytes = Array(serverName.utf8)
        guard let canonical = FuzeValidation.canonicalHost(serverName), canonical == serverName,
              nameBytes.count >= 4, nameBytes.contains(0x2e),
              !nameBytes.allSatisfy({ ($0 >= 0x30 && $0 <= 0x39) || $0 == 0x2e }),
              serverName != "fuzevpn.com", !serverName.hasSuffix(".fuzevpn.com") else { return false }

        let effectivePath = xhttp ? (path ?? "") : ""
        if type == "vless-reality-raw" { return effectivePath.isEmpty }
        let pathBytes = Array(effectivePath.utf8)
        return xhttp && pathBytes.count >= 2 && pathBytes.count <= 65 && pathBytes.first == 0x2f &&
            pathBytes.allSatisfy { pathAlphabet.contains($0) }
    }
}

/// DecodeAmneziaWgConfiguration: the account whose AmneziaWG identity the
/// connection uses, and its protection options (split must be inactive).
struct AmneziaWgConfiguration {
    static let endpointPort = ":51821"

    var accountId: String
    var protection: ProtectionOptions

    /// Canonical unicast IPv4 text (CanonicalAmneziaWgIpv4).
    private static func isCanonicalIPv4(_ text: String) -> Bool {
        guard let host = IPPrefix.parseHost(text), !host.isIPv6,
              !IPAddressText.isNonUnicastOrLocal(host) else { return false }
        return host.text == text + "/32"
    }

    /// One private (fc00::/7) IPv6 host as "address/128".
    private static func isPrivateIPv6Host(_ text: String) -> Bool {
        guard text.hasSuffix("/128") else { return false }
        let address = String(text.dropLast(4))
        guard let host = IPPrefix.parseHost(address), host.isIPv6 else { return false }
        return IPPrefix.constant("fc00::/7").contains(host)
    }

    /// Decimal text without sign or leading zero, at most UINT32_MAX.
    private static func headerValue(_ text: String) -> UInt64? {
        guard !text.isEmpty, text.utf8.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }),
              let value = UInt64(text), value <= UInt64(UInt32.max),
              String(value) == text else { return nil }
        return value
    }

    static func decode(_ arguments: [String: JSONValue]) -> AmneziaWgConfiguration? {
        guard let account = arguments["accountId"]?.stringValue, FuzeValidation.isAccountID(account),
              let deviceId = arguments["deviceId"]?.stringValue, FuzeValidation.isAccountID(deviceId),
              let server = arguments["serverPublicKey"]?.stringValue,
              FuzeValidation.isAmneziaWgKey(server),
              let endpoint = arguments["endpoint"]?.stringValue,
              endpoint.hasSuffix(endpointPort),
              isCanonicalIPv4(String(endpoint.dropLast(endpointPort.count))),
              let addresses = ChannelArgumentReader.stringList(arguments["addresses"]),
              !addresses.isEmpty, addresses.count <= 2,
              addresses[0].hasSuffix("/32"),
              isCanonicalIPv4(String(addresses[0].dropLast(3))),
              let dns = ChannelArgumentReader.stringList(arguments["dns"]),
              !dns.isEmpty, dns.count <= TunnelIPC.maximumAmneziaWgResolvers,
              let routes = ChannelArgumentReader.stringList(arguments["allowedIps"]),
              routes.count == addresses.count, routes[0] == "0.0.0.0/0",
              ChannelArgumentReader.integer(arguments["mtu"]) == 1280,
              let keepalive = ChannelArgumentReader.integer(arguments["persistentKeepaliveSeconds"]),
              keepalive >= 0, keepalive <= 65535,
              let parameters = arguments["parameters"]?.objectValue,
              parameters.count == 11 else { return nil }
        if addresses.count == 2 {
            guard routes[1] == "::/0", isPrivateIPv6Host(addresses[1]) else { return nil }
        }
        guard dns.allSatisfy(isCanonicalIPv4) else { return nil }
        guard let headerKey = parameters["HeaderProtectionKey"]?.stringValue,
              FuzeValidation.isAmneziaWgKey(headerKey),
              parameters["RandomTrailers"]?.boolValue ?? false,
              !(parameters["DisableCookies"]?.boolValue ?? true) else { return nil }
        var headers: [UInt64] = []
        for index in 1...4 {
            guard ChannelArgumentReader.integer(parameters["S\(index)"]) == 16,
                  let text = parameters["H\(index)"]?.stringValue,
                  let value = headerValue(text),
                  !headers.contains(value) else { return nil }
            headers.append(value)
        }
        guard let protection = ProtectionOptions.decode(arguments), !protection.split.isActive else {
            return nil
        }
        return AmneziaWgConfiguration(accountId: account, protection: protection)
    }
}

// MARK: - OpenVPN requests

/// openvpn_tunnel.cpp Activation (structural; PrepareProfile runs in the
/// extension). Only the parts the application uses are kept.
struct OpenVpnActivation {
    var certificatePem: String
    var protection: ProtectionOptions

    static func decode(_ arguments: [String: JSONValue]) -> OpenVpnActivation? {
        guard let certificate = arguments["certificatePem"]?.stringValue,
              arguments["caCertificatePem"]?.stringValue != nil,
              arguments["tlsCryptV2ClientKey"]?.stringValue != nil,
              arguments["endpoint"]?.stringValue != nil,
              arguments["address"]?.stringValue != nil,
              arguments["serverName"]?.stringValue != nil,
              ChannelArgumentReader.stringList(arguments["ciphers"]) != nil,
              ChannelArgumentReader.stringList(arguments["dns"]) != nil else { return nil }
        for key in ["addresses", "allowedIps"] {
            if let value = arguments[key], ChannelArgumentReader.stringList(value) == nil { return nil }
        }
        guard let protection = ProtectionOptions.decode(arguments) else { return nil }
        return OpenVpnActivation(certificatePem: certificate, protection: protection)
    }
}

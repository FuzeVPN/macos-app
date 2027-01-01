// SPDX-License-Identifier: MPL-2.0
//
// IP prefixes: strict parsing, RFC 5952 formatting, normalization and
// subtraction. Line-by-line port of the Windows split_tunnel_policy.h prefix
// arithmetic so that both platforms compute identical route sets.

import Foundation

struct IpPrefix: Equatable, Hashable {
    var ipv6: Bool = false
    /// Network byte order. IPv4 uses the first four bytes; the rest stay zero.
    var bytes: [UInt8] = [UInt8](repeating: 0, count: 16)
    var length: Int = 0

    static func bits(_ ipv6: Bool) -> Int { ipv6 ? 128 : 32 }

    func bit(_ index: Int) -> Bool {
        ((bytes[index / 8] >> (7 - UInt8(index % 8))) & 1) != 0
    }

    mutating func setBit(_ index: Int, _ value: Bool) {
        let mask = UInt8(0x80) >> UInt8(index % 8)
        if value {
            bytes[index / 8] |= mask
        } else {
            bytes[index / 8] &= ~mask
        }
    }

    /// True when every bit after the prefix length is zero.
    var isCanonical: Bool {
        let total = IpPrefix.bits(ipv6)
        guard length >= 0, length <= total, bytes.count == 16 else { return false }
        var index = length
        while index < total {
            if bit(index) { return false }
            index += 1
        }
        for byte in (total / 8)..<16 where bytes[byte] != 0 { return false }
        return true
    }

    func contains(_ inner: IpPrefix) -> Bool {
        guard ipv6 == inner.ipv6, length <= inner.length else { return false }
        for index in 0..<length where bit(index) != inner.bit(index) { return false }
        return true
    }

    func overlaps(_ other: IpPrefix) -> Bool {
        contains(other) || other.contains(self)
    }

    /// Host prefix (/32 or /128) of this address.
    var host: IpPrefix {
        var copy = self
        copy.length = IpPrefix.bits(ipv6)
        return copy
    }

    /// Canonical text of the address part (RFC 5952 for IPv6).
    var addressText: String { IpPrefix.formatAddress(self) }

    /// "address/length".
    var text: String { "\(addressText)/\(length)" }

    /// Dotted IPv4 netmask of the length (IPv4 only).
    var ipv4Netmask: String {
        var parts: [String] = []
        for octet in 0..<4 {
            let bits = length > octet * 8 ? min(8, length - octet * 8) : 0
            let value = bits == 0 ? 0 : (0xff << (8 - bits)) & 0xff
            parts.append(String(value))
        }
        return parts.joined(separator: ".")
    }
}

// MARK: - Parsing

extension IpPrefix {
    /// Strict decimal: 1 to 3 digits, no leading zero, at most `maximum`.
    static func parseDecimal(_ text: ArraySlice<UInt8>, maximum: Int) -> Int? {
        guard !text.isEmpty, text.count <= 3 else { return nil }
        if text.count > 1 && text.first == UInt8(ascii: "0") { return nil }
        var result = 0
        for character in text {
            guard character >= UInt8(ascii: "0"), character <= UInt8(ascii: "9") else { return nil }
            result = result * 10 + Int(character - UInt8(ascii: "0"))
        }
        return result <= maximum ? result : nil
    }

    static func parseIpv4(_ text: ArraySlice<UInt8>) -> [UInt8]? {
        let parts = text.split(separator: UInt8(ascii: "."), omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var result = [UInt8](repeating: 0, count: 16)
        for (index, part) in parts.enumerated() {
            guard let octet = parseDecimal(part, maximum: 255) else { return nil }
            result[index] = UInt8(octet)
        }
        return result
    }

    private static func hexValue(_ character: UInt8) -> Int? {
        switch character {
        case UInt8(ascii: "0")...UInt8(ascii: "9"): return Int(character - UInt8(ascii: "0"))
        case UInt8(ascii: "a")...UInt8(ascii: "f"): return Int(character - UInt8(ascii: "a")) + 10
        case UInt8(ascii: "A")...UInt8(ascii: "F"): return Int(character - UInt8(ascii: "A")) + 10
        default: return nil
        }
    }

    private static func parseIpv6Groups(_ text: ArraySlice<UInt8>) -> [UInt16]? {
        if text.isEmpty { return [] }
        var groups: [UInt16] = []
        for group in text.split(separator: UInt8(ascii: ":"), omittingEmptySubsequences: false) {
            guard !group.isEmpty, group.count <= 4 else { return nil }
            var value = 0
            for character in group {
                guard let digit = hexValue(character) else { return nil }
                value = value * 16 + digit
            }
            groups.append(UInt16(value))
        }
        return groups
    }

    /// Index of the first "::" at or after `start`, if any.
    private static func doubleColon(in text: ArraySlice<UInt8>, from start: Int) -> Int? {
        var index = start
        while index + 1 < text.endIndex {
            if text[index] == UInt8(ascii: ":") && text[index + 1] == UInt8(ascii: ":") {
                return index
            }
            index += 1
        }
        return nil
    }

    /// Embedded dotted IPv4 and zone identifiers are refused.
    static func parseIpv6(_ text: ArraySlice<UInt8>) -> [UInt8]? {
        guard text.count >= 2, text.count <= 39 else { return nil }
        var head: [UInt16]
        var tail: [UInt16] = []
        if let gap = doubleColon(in: text, from: text.startIndex) {
            if doubleColon(in: text, from: gap + 1) != nil { return nil }
            guard let parsedHead = parseIpv6Groups(text[text.startIndex..<gap]),
                  let parsedTail = parseIpv6Groups(text[(gap + 2)..<text.endIndex]),
                  parsedHead.count + parsedTail.count <= 7 else { return nil }
            head = parsedHead
            tail = parsedTail
        } else {
            guard let parsed = parseIpv6Groups(text), parsed.count == 8 else { return nil }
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

    /// Maximum text length of a split-tunnel prefix.
    static let maximumPrefixText = 64

    /// "address" (a host) or "address/length"; host bits must be zero.
    static func parse(_ text: String) -> IpPrefix? {
        let bytes = Array(text.utf8)
        guard !bytes.isEmpty, bytes.count <= maximumPrefixText else { return nil }
        let slash = bytes.firstIndex(of: UInt8(ascii: "/"))
        let address = bytes[0..<(slash ?? bytes.count)]
        var result = IpPrefix()
        result.ipv6 = address.contains(UInt8(ascii: ":"))
        guard let parsed = result.ipv6 ? parseIpv6(address) : parseIpv4(address) else { return nil }
        result.bytes = parsed
        let total = bits(result.ipv6)
        var length = total
        if let slash = slash {
            guard let value = parseDecimal(bytes[(slash + 1)..<bytes.count], maximum: total) else { return nil }
            length = value
        }
        result.length = length
        return result.isCanonical ? result : nil
    }

    /// A host address without length (at most 45 characters).
    static func parseHost(_ text: String) -> IpPrefix? {
        let bytes = Array(text.utf8)
        guard !bytes.isEmpty, bytes.count <= 45 else { return nil }
        var result = IpPrefix()
        result.ipv6 = bytes.contains(UInt8(ascii: ":"))
        guard let parsed = result.ipv6 ? parseIpv6(bytes[...]) : parseIpv4(bytes[...]) else { return nil }
        result.bytes = parsed
        result.length = bits(result.ipv6)
        return result
    }

    /// A tunnel address "host/length" whose host bits need not be zero.
    static func parseInterfaceAddress(_ text: String) -> IpPrefix? {
        guard let slash = text.firstIndex(of: "/") else { return nil }
        guard var host = parseHost(String(text[text.startIndex..<slash])) else { return nil }
        let lengthText = Array(text[text.index(after: slash)...].utf8)
        guard let length = parseDecimal(lengthText[...], maximum: bits(host.ipv6)) else { return nil }
        host.length = length
        return host
    }

    /// Parses a prefix, ignoring invalid input (for fixed tables).
    static func make(_ text: String) -> IpPrefix {
        parse(text) ?? IpPrefix()
    }
}

// MARK: - Formatting

extension IpPrefix {
    static func formatAddress(_ prefix: IpPrefix) -> String {
        if !prefix.ipv6 {
            return (0..<4).map { String(prefix.bytes[$0]) }.joined(separator: ".")
        }
        var groups = [Int](repeating: 0, count: 8)
        for index in 0..<8 {
            groups[index] = (Int(prefix.bytes[index * 2]) << 8) | Int(prefix.bytes[index * 2 + 1])
        }
        // RFC 5952: compress the first longest run of at least two zero groups.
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
}

// MARK: - Fixed tables and arithmetic

extension IpPrefix {
    /// Ranges a user may never steer (split_tunnel_policy.h).
    static let forbiddenSplitTunnelPrefixes: [IpPrefix] = [
        "0.0.0.0/8", "127.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4",
        "::/128", "::1/128", "::ffff:0:0/96", "ff00::/8",
    ].map { IpPrefix.make($0) }

    /// Fixed, non-routable local ranges (TunnelCrack LocalNet): a hostile
    /// network cannot widen this list.
    static let localNetworkPrefixes: [IpPrefix] = [
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
        "224.0.0.0/24", "239.0.0.0/8", "255.255.255.255/32",
        "fe80::/10", "fc00::/7", "ff01::/16", "ff02::/16",
        "ff03::/16", "ff04::/16", "ff05::/16",
    ].map { IpPrefix.make($0) }

    static let ipv4Default = make("0.0.0.0/0")
    static let ipv6Default = make("::/0")

    var isAllowedSplitTunnelPrefix: Bool {
        guard length != 0, isCanonical else { return false }
        return !IpPrefix.forbiddenSplitTunnelPrefixes.contains { overlaps($0) }
    }

    /// Ordering used by the normalization: IPv4 first, then bytes, then length.
    static func normalizationOrder(_ left: IpPrefix, _ right: IpPrefix) -> Bool {
        if left.ipv6 != right.ipv6 { return !left.ipv6 }
        if left.bytes != right.bytes { return left.bytes.lexicographicallyPrecedes(right.bytes) }
        return left.length < right.length
    }

    /// Drops duplicates and prefixes covered by a wider entry, in a stable order.
    static func normalize(_ prefixes: [IpPrefix]) -> [IpPrefix] {
        var result: [IpPrefix] = []
        // Within each family a canonical range sorts before all its subnets,
        // which are contiguous. Only the last retained range can cover the next.
        for prefix in prefixes.sorted(by: normalizationOrder) {
            if let last = result.last, last.contains(prefix) { continue }
            result.append(prefix)
        }
        return result
    }

    /// `from` minus every range of `remove`, as a minimal set of prefixes.
    static func subtract(_ from: [IpPrefix], _ remove: [IpPrefix]) -> [IpPrefix] {
        var current = from
        for removed in remove {
            var next: [IpPrefix] = []
            next.reserveCapacity(current.count)
            for prefix in current {
                if !prefix.overlaps(removed) {
                    next.append(prefix)
                    continue
                }
                if removed.contains(prefix) { continue }
                // `prefix` strictly contains `removed`: keep each sibling along the path.
                var cursor = prefix
                while cursor.length < removed.length {
                    let depth = cursor.length
                    let bit = removed.bit(depth)
                    var sibling = cursor
                    sibling.length = depth + 1
                    sibling.setBit(depth, !bit)
                    next.append(sibling)
                    cursor.length = depth + 1
                    cursor.setBit(depth, bit)
                }
            }
            current = next
        }
        return current
    }

    /// Host prefixes (/32 or /128) for literal addresses; others are skipped.
    static func hostPrefixes(_ addresses: [String]) -> [IpPrefix] {
        addresses.compactMap { address -> IpPrefix? in
            guard !address.contains("/") else { return nil }
            return parse(address)
        }
    }

    private static let nonUnicastOrLocalV4 = [
        "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
    ].map { IpPrefix.make($0) }
    private static let nonUnicastOrLocalV6 = [
        "::/128", "::1/128", "fe80::/10", "ff00::/8", "::ffff:0:0/96",
    ].map { IpPrefix.make($0) }
    private static let limitedBroadcast = make("255.255.255.255/32")

    /// Addresses that can never be a VPN server or a resolver reached
    /// through it (server_authorization.h IsNonUnicastOrLocal).
    var isNonUnicastOrLocal: Bool {
        let ranges = ipv6 ? IpPrefix.nonUnicastOrLocalV6 : IpPrefix.nonUnicastOrLocalV4
        return ranges.contains { $0.contains(self) }
    }

    /// 255.255.255.255.
    var isLimitedBroadcast: Bool {
        !ipv6 && IpPrefix.limitedBroadcast.contains(self)
    }
}

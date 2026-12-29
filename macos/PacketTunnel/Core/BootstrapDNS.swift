// SPDX-License-Identifier: MPL-2.0
//
// Minimal DNS client logic: the API bootstrap host and WireGuard endpoint
// names before a tunnel exists, and split-tunnel domains. Port of the
// Windows api_bootstrap_dns.h and direct_dns_lookup.h state machines; the
// exchange is supplied by the caller (DirectResolver on the physical
// network, or the tunnel itself for split-tunnel domains). This is
// intentionally not a general-purpose DNS client or proxy.
//
// The split-tunnel domains use `lookUpFamily` only: SplitDomainRoutes asks
// again for what got no answer.

import Foundation

enum BootstrapDNS {
    static let apiHost = "api.fuzevpn.com"
    static let maximumResponse = 8192
    static let maximumAddresses = 8

    struct Address: Equatable {
        var ipv6: Bool
        var bytes: [UInt8]  // 4 or 16 bytes

        /// The /32 or /128 of this address.
        var host: IpPrefix {
            var prefix = IpPrefix()
            prefix.ipv6 = ipv6
            var padded = bytes
            if padded.count < 16 { padded += [UInt8](repeating: 0, count: 16 - padded.count) }
            prefix.bytes = padded
            prefix.length = IpPrefix.bits(ipv6)
            return prefix
        }

        var text: String { host.addressText }
    }

    enum Response {
        case invalid
        case truncated
        case valid
        /// The name does not exist.
        case absent
    }

    enum LookupFamily {
        case both
        case ipv4
        case ipv6
    }

    // MARK: Names

    /// Lowercase LDH name without trailing dot (CanonicalHost). `underscore`:
    /// the name may have some, as those of the split-tunnel domains and the
    /// targets of aliases, but no host of the API or of a VPN server.
    static func canonicalHost(_ input: String, underscore: Bool = false) -> String? {
        var bytes = Array(input.utf8)
        guard !bytes.isEmpty, bytes.count <= 254 else { return nil }
        if bytes.last == UInt8(ascii: ".") { bytes.removeLast() }
        guard !bytes.isEmpty, bytes.count <= 253 else { return nil }
        for index in bytes.indices where bytes[index] >= UInt8(ascii: "A") && bytes[index] <= UInt8(ascii: "Z") {
            bytes[index] += 32
        }
        for label in bytes.split(separator: UInt8(ascii: "."), omittingEmptySubsequences: false) {
            guard !label.isEmpty, label.count <= 63,
                  label.first != UInt8(ascii: "-"), label.last != UInt8(ascii: "-") else { return nil }
            for c in label {
                let allowed = (c >= UInt8(ascii: "a") && c <= UInt8(ascii: "z")) ||
                    (c >= UInt8(ascii: "0") && c <= UInt8(ascii: "9")) || c == UInt8(ascii: "-") ||
                    (underscore && c == UInt8(ascii: "_"))
                if !allowed { return nil }
            }
        }
        if bytes.last == UInt8(ascii: ".") { return nil }
        return String(decoding: bytes, as: UTF8.self)
    }

    private static func put16(_ out: inout [UInt8], _ value: UInt16) {
        out.append(UInt8(value >> 8))
        out.append(UInt8(value & 0xff))
    }

    static func query(id: UInt16, ipv6: Bool, host requested: String) -> [UInt8] {
        guard let host = canonicalHost(requested, underscore: true) else { return [] }
        var result: [UInt8] = []
        for value in [id, UInt16(0x0100), 1, 0, 0, 0] { put16(&result, value) }
        for label in host.utf8.split(separator: UInt8(ascii: "."), omittingEmptySubsequences: false) {
            result.append(UInt8(label.count))
            result.append(contentsOf: label)
        }
        result.append(0)
        put16(&result, ipv6 ? 28 : 1)
        put16(&result, 1)
        return result
    }

    private static func read16(_ data: [UInt8], _ offset: inout Int) -> UInt16? {
        guard offset <= data.count, data.count - offset >= 2 else { return nil }
        let value = (UInt16(data[offset]) << 8) | UInt16(data[offset + 1])
        offset += 2
        return value
    }

    /// Reads a name; compression pointers must point backward.
    static func readName(_ data: [UInt8], _ offset: inout Int) -> String? {
        var name: [UInt8] = []
        var cursor = offset
        var jumped = false
        for _ in 0..<128 {
            guard cursor < data.count else { return nil }
            let length = data[cursor]
            cursor += 1
            if length & 0xc0 == 0xc0 {
                guard cursor < data.count else { return nil }
                let target = (Int(length & 0x3f) << 8) | Int(data[cursor])
                cursor += 1
                // Rejecting forward and self references makes cyclic messages fail.
                if target >= cursor - 2 { return nil }
                if !jumped { offset = cursor }
                jumped = true
                cursor = target
                continue
            }
            if length & 0xc0 != 0 || length > 63 { return nil }
            if length == 0 {
                if !jumped { offset = cursor }
                return name.isEmpty ? nil : String(decoding: name, as: UTF8.self)
            }
            guard cursor <= data.count, Int(length) <= data.count - cursor else { return nil }
            if !name.isEmpty { name.append(UInt8(ascii: ".")) }
            for _ in 0..<Int(length) {
                var c = data[cursor]
                cursor += 1
                if c >= UInt8(ascii: "A") && c <= UInt8(ascii: "Z") { c += 32 }
                let allowed = (c >= UInt8(ascii: "a") && c <= UInt8(ascii: "z")) ||
                    (c >= UInt8(ascii: "0") && c <= UInt8(ascii: "9")) ||
                    c == UInt8(ascii: "-") || c == UInt8(ascii: "_")
                if !allowed { return nil }
                name.append(c)
            }
            if name.count > 253 { return nil }
        }
        return nil
    }

    // MARK: Address policies

    /// API bootstrap: global unicast only.
    static func isPublicAddress(_ address: Address) -> Bool {
        let b = address.bytes
        if address.ipv6 { return (b[0] & 0xe0) == 0x20 }
        let first: UInt8 = b[0]
        let second: UInt8 = b[1]
        switch first {
        case 0, 10, 127, 224...255:
            return false
        case 169:
            return second != 254
        case 172:
            return !(16...31).contains(second)
        case 192:
            return second != 168
        case 100:
            return !(64...127).contains(second)
        default:
            return true
        }
    }

    /// VPN endpoints may legitimately use private or ULA addresses. The
    /// engine takes no loopback, link-local or IPv4-mapped one: such an
    /// answer, typical of a filtering resolver, counts as none.
    static func isEndpointAddress(_ address: Address) -> Bool {
        !address.host.isNonUnicastOrLocal
    }

    // MARK: Parsing

    /// ParseForHost. `alias` receives the canonical end of an incomplete
    /// CNAME chain when the answer carried no address.
    static func parse(
        _ data: [UInt8], id: UInt16, ipv6: Bool, host requested: String, publicOnly: Bool,
        maximumAddresses: Int = BootstrapDNS.maximumAddresses,
        addresses: inout [Address], alias: inout String
    ) -> Response {
        alias = ""
        guard let host = canonicalHost(requested, underscore: true) else { return .invalid }
        guard data.count >= 12, data.count <= maximumResponse else { return .invalid }
        var offset = 0
        guard let receivedId = read16(data, &offset), let flags = read16(data, &offset),
              let questions = read16(data, &offset), let answers = read16(data, &offset),
              read16(data, &offset) != nil, read16(data, &offset) != nil,
              receivedId == id, flags & 0xf800 == 0x8000, questions == 1, answers <= 128 else {
            return .invalid
        }
        guard let question = readName(data, &offset), question == host,
              let type = read16(data, &offset), type == (ipv6 ? 28 : 1),
              let recordClass = read16(data, &offset), recordClass == 1 else {
            return .invalid
        }
        switch flags & 0x000f {
        case 0: break
        case 3: return .absent
        default: return .invalid
        }
        if flags & 0x0200 != 0 { return .truncated }

        struct Record {
            var owner: String
            var alias: String = ""
            var address: Address?
        }
        var records: [Record] = []
        for _ in 0..<Int(answers) {
            guard let owner = readName(data, &offset),
                  let recordType = read16(data, &offset),
                  let recordClassValue = read16(data, &offset),
                  offset <= data.count, data.count - offset >= 4 else { return .invalid }
            offset += 4  // TTL is deliberately unused.
            guard let length = read16(data, &offset), offset <= data.count,
                  Int(length) <= data.count - offset else { return .invalid }
            let end = offset + Int(length)
            var record = Record(owner: owner)
            if recordClassValue == 1 && recordType == 5 {
                guard let target = readName(data, &offset), offset == end else { return .invalid }
                record.alias = target
            } else if recordClassValue == 1 && recordType == (ipv6 ? 28 : 1) && Int(length) == (ipv6 ? 16 : 4) {
                let candidate = Address(ipv6: ipv6, bytes: Array(data[offset..<end]))
                if publicOnly ? isPublicAddress(candidate) : isEndpointAddress(candidate) {
                    record.address = candidate
                }
            }
            offset = end
            records.append(record)
        }
        var chain = [host]
        while let last = chain.last,
              let record = records.first(where: { $0.owner == last && !$0.alias.isEmpty }) {
            guard chain.count < 9, !chain.contains(record.alias) else { return .invalid }
            chain.append(record.alias)
        }
        var candidates: [Address] = []
        for record in records {
            guard let address = record.address, chain.contains(record.owner), !candidates.contains(address) else {
                continue
            }
            if candidates.count >= maximumAddresses { break }
            candidates.append(address)
        }
        for candidate in candidates {
            if addresses.count >= maximumAddresses { break }
            if !addresses.contains(candidate) { addresses.append(candidate) }
        }
        if candidates.isEmpty && chain.count > 1 {
            guard let canonical = canonicalHost(chain[chain.count - 1], underscore: true) else { return .invalid }
            alias = canonical
        }
        return .valid
    }

    // MARK: Lookup state machines

    /// One exchange: query bytes, TCP flag, deadline (monotonic ms) -> reply.
    typealias Exchange = (_ query: [UInt8], _ tcp: Bool, _ deadline: UInt64) -> [UInt8]?

    /// The addresses of one family that one server gives to a name, through
    /// incomplete CNAME answers. Each exchange gets at most `attemptMs` of the
    /// deadline. False without a usable answer: a name that has no address of
    /// this family, or does not exist, is an answer.
    static func lookUpFamily(
        host: String, ipv6: Bool, publicOnly: Bool, deadline: UInt64, maximumAddresses: Int,
        attemptMs: UInt64, nowMs: () -> UInt64 = MonotonicClock.nowMs, exchange: Exchange, addresses: inout [Address]
    ) -> Bool {
        var name = host
        var visited: [String] = []
        while visited.count < 8 && !visited.contains(name) {
            guard nowMs() < deadline else { return false }
            visited.append(name)
            let id = UInt16.random(in: UInt16.min...UInt16.max)
            let message = query(id: id, ipv6: ipv6, host: name)
            guard !message.isEmpty,
                  let response = exchange(message, false, min(deadline, nowMs() + attemptMs)) else {
                return false
            }
            var alias = ""
            var parsed = parse(response, id: id, ipv6: ipv6, host: name, publicOnly: publicOnly,
                               maximumAddresses: maximumAddresses, addresses: &addresses, alias: &alias)
            if parsed == .truncated && nowMs() < deadline,
               let retried = exchange(message, true, min(deadline, nowMs() + attemptMs)) {
                parsed = parse(retried, id: id, ipv6: ipv6, host: name, publicOnly: publicOnly,
                               maximumAddresses: maximumAddresses, addresses: &addresses, alias: &alias)
            }
            guard parsed == .valid || parsed == .absent else { return false }
            // The lookup of the API host does not follow an incomplete CNAME
            // answer.
            if alias.isEmpty || publicOnly { return true }
            name = alias
        }
        // A loop between replies or an exhausted chain is not NODATA. Let
        // split tunnelling ask the next resolver, then retry later.
        return false
    }

    /// LookupServer: one configured server, both families unless restricted.
    /// When requiring IPv6, save the time of an A query for the next server
    /// if this one had no usable AAAA.
    static func lookupServer(
        host: String, publicOnly: Bool, deadline: UInt64, family: LookupFamily,
        maximumAddresses: Int, requireIpv6: Bool = false, exchange: Exchange, addresses: inout [Address]
    ) {
        // Bound each family separately. A full A answer must not displace
        // every AAAA address (and vice versa on an IPv6-only path).
        var answers: [[Address]] = []
        for ipv6 in [requireIpv6, !requireIpv6] {
            if ipv6 ? family == .ipv4 : family == .ipv6 { continue }
            var answer: [Address] = []
            _ = lookUpFamily(host: host, ipv6: ipv6, publicOnly: publicOnly, deadline: deadline,
                             maximumAddresses: maximumAddresses, attemptMs: 1000, exchange: exchange,
                             addresses: &answer)
            if requireIpv6 && ipv6 && answer.isEmpty { return }
            answers.append(answer)
        }
        let longest = answers.map { $0.count }.max() ?? 0
        for index in 0..<longest {
            for answer in answers where index < answer.count {
                if addresses.count >= maximumAddresses { return }
                if !addresses.contains(answer[index]) { addresses.append(answer[index]) }
            }
        }
    }

    /// LookupServers: with IPv4 only, A records are tried across every server
    /// first; an endpoint lookup then checks AAAA to tell an IPv6-only name
    /// from a failure. On a network without IPv4, take the first resolver
    /// with a usable AAAA. Only fall back to A if none had one.
    static func lookupServers<Server>(
        _ servers: [Server], host: String, publicOnly: Bool, ipv4Only: Bool, deadline: UInt64,
        maximumAddresses: Int = BootstrapDNS.maximumAddresses, preferIpv6: Bool = false,
        exchange: (Server, [UInt8], Bool, UInt64) -> [UInt8]?
    ) -> [Address]? {
        let passes: [LookupFamily]
        if ipv4Only {
            passes = publicOnly ? [.ipv4] : [.ipv4, .ipv6]
        } else {
            passes = preferIpv6 ? [.both, .ipv4] : [.both]
        }
        for family in passes {
            for server in servers {
                if MonotonicClock.nowMs() >= deadline { return nil }
                var addresses: [Address] = []
                lookupServer(
                    host: host, publicOnly: publicOnly, deadline: deadline, family: family,
                    maximumAddresses: maximumAddresses, requireIpv6: preferIpv6 && family == .both,
                    exchange: { message, tcp, attemptDeadline in exchange(server, message, tcp, attemptDeadline) },
                    addresses: &addresses)
                if !addresses.isEmpty { return addresses }
            }
        }
        return nil
    }
}

/// The NAT64 of a physical network without IPv4: its prefixes, found with the
/// network's own resolvers (RFC 7050), and the IPv6 addresses that reach an
/// IPv4 server through it (RFC 6052).
enum Nat64 {
    /// A name with the two IPv4 addresses below only: IPv6 answers come from
    /// a DNS64 and hold them behind the prefix of the NAT64.
    static let discoveryHost = "ipv4only.arpa"
    private static let discoveryAddresses: [[UInt8]] = [[192, 0, 0, 170], [192, 0, 0, 171]]
    private static let prefixLengths = [96, 64, 56, 48, 40, 32]

    /// Asks the servers in turn until one shows a prefix; the addresses of
    /// `ipv4` (4 bytes) behind it, empty without a NAT64.
    static func addresses<Server>(
        of ipv4: [UInt8], servers: [Server], deadline: UInt64,
        exchange: (Server, [UInt8], Bool, UInt64) -> [UInt8]?
    ) -> [BootstrapDNS.Address] {
        for server in servers where MonotonicClock.nowMs() < deadline {
            var answers: [BootstrapDNS.Address] = []
            BootstrapDNS.lookupServer(
                host: discoveryHost, publicOnly: false, deadline: deadline, family: .ipv6,
                maximumAddresses: BootstrapDNS.maximumAddresses,
                exchange: { message, tcp, attemptDeadline in exchange(server, message, tcp, attemptDeadline) },
                addresses: &answers)
            let found = synthesized(ipv4, answers: answers)
            if !found.isEmpty { return found }
        }
        return []
    }

    /// `ipv4` in the place of the discovery address of each answer.
    static func synthesized(_ ipv4: [UInt8], answers: [BootstrapDNS.Address]) -> [BootstrapDNS.Address] {
        var result: [BootstrapDNS.Address] = []
        for answer in answers where answer.ipv6 {
            for length in prefixLengths {
                // The IPv4 bytes follow the prefix and skip byte 8.
                let places = Array((length / 8..<16).filter { $0 != 8 }.prefix(4))
                guard discoveryAddresses.contains(places.map { answer.bytes[$0] }) else { continue }
                var address = answer
                for (place, byte) in zip(places, ipv4) { address.bytes[place] = byte }
                if BootstrapDNS.isEndpointAddress(address) && !result.contains(address) { result.append(address) }
                break
            }
        }
        return result
    }
}

/// Monotonic milliseconds (unaffected by wall clock changes; pauses while
/// the system sleeps, like the Windows tick counter does not, which only
/// lengthens waits).
enum MonotonicClock {
    static func nowMs() -> UInt64 {
        DispatchTime.now().uptimeNanoseconds / 1_000_000
    }
}

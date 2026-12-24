// SPDX-License-Identifier: MPL-2.0
//
// The names the extension resolves outside the tunnel (DirectResolver,
// BootstrapDNS) and the way to an IPv4 server on a network without IPv4
// (Nat64). The answers are built here: nothing is asked to the network.

import Foundation
import XCTest

/// The answers of a resolver, also for the split-tunnel domains.
enum DnsReply {
    static func address(_ text: String) -> BootstrapDNS.Address {
        let host = IpPrefix.make(text)
        return BootstrapDNS.Address(ipv6: host.ipv6, bytes: Array(host.bytes.prefix(host.ipv6 ? 16 : 4)))
    }

    /// Whether `query` asks for IPv6 addresses.
    static func asksIpv6(_ query: [UInt8]) -> Bool {
        query[query.count - 3] == 28
    }

    /// The name `query` asks for.
    static func name(_ query: [UInt8]) -> String {
        var labels: [String] = []
        var offset = 12
        while offset < query.count, query[offset] != 0 {
            let end = offset + 1 + Int(query[offset])
            labels.append(String(decoding: query[(offset + 1)..<end], as: UTF8.self))
            offset = end
        }
        return labels.joined(separator: ".")
    }

    /// The answer to `query` with those of `texts` that are of its family.
    static func make(_ query: [UInt8], _ texts: [String], code: UInt8 = 0) -> [UInt8] {
        let ipv6 = asksIpv6(query)
        let records = texts.map { address($0) }.filter { $0.ipv6 == ipv6 }
        var result = Array(query.prefix(2))
        result += [0x81, 0x80 | code, 0, 1, 0, UInt8(records.count), 0, 0, 0, 0]
        result += query.dropFirst(12)
        for record in records {
            result += [0xc0, 12, 0, ipv6 ? 28 : 1, 0, 1, 0, 0, 0, 60, 0, UInt8(record.bytes.count)]
            result += record.bytes
        }
        return result
    }
}

final class DirectResolverTests: XCTestCase {
    private func address(_ text: String) -> BootstrapDNS.Address { DnsReply.address(text) }

    private func reply(_ query: [UInt8], _ texts: [String]) -> [UInt8] { DnsReply.make(query, texts) }

    private var deadline: UInt64 { MonotonicClock.nowMs() + 10_000 }

    // MARK: Resolvers of the network

    private func resolvers(_ store: [String: [String: Any]], of interface: String) -> [String] {
        DirectResolver.serviceResolvers(interfaceName: interface, keys: { pattern in
            store.keys.filter { $0.range(of: "^" + pattern + "$", options: .regularExpression) != nil }.sorted()
        }, value: { store[$0] })
    }

    func testTheResolversTypedInSettingsComeFirst() {
        let announced: [String: [String: Any]] = [
            "State:/Network/Service/A/IPv4": ["InterfaceName": "en0"],
            "State:/Network/Service/A/IPv6": ["InterfaceName": "en0"],
            "State:/Network/Service/A/DNS": ["ServerAddresses": ["192.168.1.1", "2001:db8::1"]],
            "State:/Network/Service/B/IPv4": ["InterfaceName": "en1"],
            "State:/Network/Service/B/DNS": ["ServerAddresses": ["10.0.0.1"]],
        ]
        XCTAssertEqual(resolvers(announced, of: "en0"), ["192.168.1.1", "2001:db8::1"])
        XCTAssertEqual(resolvers(announced, of: "en1"), ["10.0.0.1"])
        XCTAssertEqual(resolvers(announced, of: "en5"), [])

        var typed = announced
        typed["Setup:/Network/Service/A/DNS"] = ["ServerAddresses": ["198.51.100.53", "192.168.1.1"]]
        XCTAssertEqual(resolvers(typed, of: "en0"), ["198.51.100.53", "192.168.1.1", "2001:db8::1"])
        XCTAssertEqual(resolvers(typed, of: "en1"), ["10.0.0.1"])
        // A manual address: the network announces no resolver.
        typed["State:/Network/Service/A/DNS"] = nil
        XCTAssertEqual(resolvers(typed, of: "en0"), ["198.51.100.53", "192.168.1.1"])
    }

    func testAResolverOfThisMacIsNotAskedOnThePhysicalInterface() {
        for text in ["127.0.0.1", "127.0.0.53", "::1", "0.0.0.0", "::", "224.0.0.251", "ff02::fb", "", "example.org"] {
            XCTAssertNil(DirectResolver.server(text, interfaceIndex: 4), text)
        }
        XCTAssertEqual(DirectResolver.server("192.168.1.1", interfaceIndex: 4)?.ipv6, false)
        for text in ["2001:db8::53", "fd00::53", "fe80::1"] {
            XCTAssertEqual(DirectResolver.server(text, interfaceIndex: 4)?.ipv6, true, text)
        }
    }

    // MARK: Server addresses

    func testAnEndpointIsAnAddressTheEngineTakes() {
        for text in ["198.51.100.7", "10.1.2.3", "192.168.1.9", "2001:db8::7", "fd00::9", "64:ff9b::c633:6407"] {
            XCTAssertTrue(BootstrapDNS.isEndpointAddress(address(text)), text)
        }
        for text in ["0.0.0.0", "127.0.0.1", "127.0.0.2", "169.254.1.1", "224.0.0.1", "255.255.255.255",
                     "::", "::1", "fe80::1", "ff02::1"] {
            XCTAssertFalse(BootstrapDNS.isEndpointAddress(address(text)), text)
        }
        var mapped = [UInt8](repeating: 0, count: 10)
        mapped += [0xff, 0xff, 198, 51, 100, 7]
        XCTAssertFalse(BootstrapDNS.isEndpointAddress(BootstrapDNS.Address(ipv6: true, bytes: mapped)))
    }

    func testALocalAnswerForTheServerGoesOnToTheNextResolver() {
        let answers = ["filtering": ["127.0.0.1", "::1"], "honest": ["198.51.100.7", "2001:db8::7"]]
        var asked: [String] = []
        func look(_ servers: [String]) -> [String]? {
            BootstrapDNS.lookupServers(
                servers, host: "vpn.example.org", publicOnly: false, ipv4Only: false, deadline: deadline
            ) { server, query, _, _ in
                asked.append(server)
                return self.reply(query, answers[server] ?? [])
            }?.map { $0.text }
        }
        XCTAssertEqual(look(["filtering", "honest"]), ["198.51.100.7", "2001:db8::7"])
        XCTAssertEqual(asked, ["filtering", "filtering", "honest", "honest"])
        XCTAssertNil(look(["filtering"]))
    }

    // MARK: NAT64

    func testAnIpv4AddressBehindEveryPrefixLength() {
        // The examples of RFC 6052, 2.4.
        let examples = [
            ("2001:db8:c000:aa::", "2001:db8:c000:221::"),
            ("2001:db8:1c0:0:aa::", "2001:db8:1c0:2:21::"),
            ("2001:db8:122:c000:0:aa00::", "2001:db8:122:c000:2:2100::"),
            ("2001:db8:122:3c0:0:aa::", "2001:db8:122:3c0:0:221::"),
            ("2001:db8:122:344:c0:0:aa00:0", "2001:db8:122:344:c0:2:2100:0"),
            ("2001:db8:122:344::c000:aa", "2001:db8:122:344::c000:221"),
            ("64:ff9b::c000:ab", "64:ff9b::c000:221"),
        ]
        for (answer, expected) in examples {
            XCTAssertEqual(
                Nat64.synthesized([192, 0, 2, 33], answers: [address(answer)]), [address(expected)], answer)
        }
        // Both discovery addresses show the same prefix; others show none.
        XCTAssertEqual(
            Nat64.synthesized([192, 0, 2, 33], answers: [
                address("192.0.0.170"), address("2001:db8::7"),
                address("64:ff9b::c000:aa"), address("64:ff9b::c000:ab"),
            ]),
            [address("64:ff9b::c000:221")])
    }

    func testThePrefixIsAskedToEveryResolver() {
        let answers = [
            "typed": ["192.0.0.170", "192.0.0.171"],
            "network": ["192.0.0.170", "192.0.0.171", "64:ff9b::c000:aa", "64:ff9b::c000:ab"],
        ]
        var asked: [String] = []
        func find(_ servers: [String]) -> [String] {
            Nat64.addresses(of: [198, 51, 100, 7], servers: servers, deadline: deadline) { server, query, _, _ in
                XCTAssertTrue(DnsReply.asksIpv6(query))
                asked.append(server)
                return self.reply(query, answers[server] ?? [])
            }.map { $0.text }
        }
        XCTAssertEqual(find(["typed", "network"]), ["64:ff9b::c633:6407"])
        XCTAssertEqual(asked, ["typed", "network"])
        XCTAssertEqual(find(["typed"]), [])
        XCTAssertEqual(find([]), [])
    }

    func testNoPrefixIsAskedOnANetworkWithIpv4() {
        let resolver = DirectResolver(interfaceIndex: { 0 }, interfaceName: {
            XCTFail("the resolvers were read")
            return nil
        }, ipv6Only: { false })
        XCTAssertEqual(resolver.nat64Addresses(of: "198.51.100.7", connectionDeadline: deadline), [])
    }
}

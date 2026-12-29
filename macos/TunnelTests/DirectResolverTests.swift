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

    /// One CNAME, with no address for its target yet.
    static func alias(_ query: [UInt8], to target: String) -> [UInt8] {
        let name = BootstrapDNS.query(id: 0, ipv6: false, host: target).dropFirst(12).dropLast(4)
        var response = make(query, [])
        response[7] = 1
        response += [0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, UInt8(name.count)]
        response += name
        return response
    }
}

final class DirectResolverTests: XCTestCase {
    private func address(_ text: String) -> BootstrapDNS.Address { DnsReply.address(text) }

    private func reply(_ query: [UInt8], _ texts: [String]) -> [UInt8] { DnsReply.make(query, texts) }

    private var deadline: UInt64 { MonotonicClock.nowMs() + 10_000 }

    // MARK: Resolvers of the network

    private func resolvers(_ store: [String: [String: Any]], of interface: String) -> [String]? {
        DirectResolver.serviceResolvers(interfaceName: interface, records: store)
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
        // An unknown interface is distinct from a service with no DNS.
        XCTAssertNil(resolvers(announced, of: "en5"))

        var typed = announced
        typed["Setup:/Network/Service/A/DNS"] = ["ServerAddresses": ["198.51.100.53", "192.168.1.1"]]
        XCTAssertEqual(resolvers(typed, of: "en0"), ["198.51.100.53", "192.168.1.1", "2001:db8::1"])
        XCTAssertEqual(resolvers(typed, of: "en1"), ["10.0.0.1"])
        // A manual address: the network announces no resolver.
        typed["State:/Network/Service/A/DNS"] = nil
        XCTAssertEqual(resolvers(typed, of: "en0"), ["198.51.100.53", "192.168.1.1"])
    }

    func testOnlyAKnownServiceWithoutResolversGetsTheFallback() {
        let path = DirectResolver.Path(interfaceIndex: 4, interfaceName: "en0", ipv6Only: false)
        var records: [String: [String: Any]] = [:]
        XCTAssertNil(resolvers(records, of: "en0"))
        records["State:/Network/Service/A/IPv4"] = ["InterfaceName": "en0"]
        XCTAssertEqual(resolvers(records, of: "en0"), [])
        records["Setup:/Network/Service/A/DNS"] = ["ServerAddresses": 1]
        XCTAssertNil(resolvers(records, of: "en0"))

        var current: DirectResolver.Path?
        var read: [String]?
        let resolver = DirectResolver(currentPath: { current }, readResolvers: { _ in read })
        XCTAssertNil(resolver.resolveApiAddresses(ipv4Only: false))
        current = path
        XCTAssertTrue(resolver.physicalServers(on: path, ipv4Only: false).isEmpty)
        read = []
        XCTAssertEqual(resolver.physicalServers(on: path, ipv4Only: false).map { $0.interfaceIndex }, [4, 4, 4])
        for invalid in [DirectResolver.Path(interfaceIndex: 0, interfaceName: "en0", ipv6Only: false),
                        DirectResolver.Path(interfaceIndex: 4, interfaceName: "", ipv6Only: false)] {
            current = invalid
            XCTAssertTrue(resolver.physicalServers(on: invalid, ipv4Only: false).isEmpty)
        }
    }

    func testAPathChangeDuringResolutionNeverMixesTheTwoInterfaces() {
        let wifi = DirectResolver.Path(interfaceIndex: 4, interfaceName: "en0", ipv6Only: false)
        let ethernet = DirectResolver.Path(interfaceIndex: 7, interfaceName: "en1", ipv6Only: true)
        var current = wifi
        let resolver = DirectResolver(currentPath: { current }, readResolvers: { path in
            current = ethernet
            return path == wifi ? ["192.0.2.1"] : ["2001:db8::1"]
        })
        XCTAssertTrue(resolver.physicalServers(on: wifi, ipv4Only: false).isEmpty)
        let next = resolver.physicalServers(on: ethernet, ipv4Only: false)
        XCTAssertEqual(next.map { $0.interfaceIndex }, [7])
        XCTAssertEqual(next.map { $0.ipv6 }, [true])
    }

    func testOnAnIpv6OnlyPathEightIpv4ResolversCannotDisplaceTheIpv6Resolver() {
        let many = (1...8).map { "198.51.100.\($0)" }
        var records = many + ["2001:db8::53", "2001:db8::53"]
        var path = DirectResolver.Path(interfaceIndex: 4, interfaceName: "en0", ipv6Only: true)
        let resolver = DirectResolver(currentPath: { path }, readResolvers: { _ in records })
        func families(ipv4Only: Bool) -> [Bool] {
            resolver.physicalServers(on: path, ipv4Only: ipv4Only).map { $0.ipv6 }
        }
        XCTAssertEqual(families(ipv4Only: false), [true] + Array(repeating: false, count: 7))
        XCTAssertEqual(families(ipv4Only: true), Array(repeating: false, count: 8))
        path.ipv6Only = false
        XCTAssertEqual(families(ipv4Only: false), Array(repeating: false, count: 8))
        records = ["198.51.100.1", "::ffff:198.51.100.1", "2001:db8::53", "198.51.100.2"]
        XCTAssertEqual(families(ipv4Only: false), [false, true, false])
        path.ipv6Only = true
        XCTAssertEqual(families(ipv4Only: false), [true, false, false])
        records = ["::ffff:198.51.100.1"]
        XCTAssertEqual(families(ipv4Only: true), [false])
    }

    func testAResolverOfThisMacIsNotAskedOnThePhysicalInterface() {
        XCTAssertNil(DirectResolver.server("::ffff:127.0.0.1", interfaceIndex: 4))
        for text in ["127.0.0.1", "127.0.0.53", "::1", "0.0.0.0", "::", "224.0.0.251", "ff02::fb", "", "example.org"] {
            XCTAssertNil(DirectResolver.server(text, interfaceIndex: 4), text)
        }
        XCTAssertEqual(DirectResolver.server("192.168.1.1", interfaceIndex: 4)?.ipv6, false)
        for text in ["2001:db8::53", "fd00::53", "fe80::1"] {
            XCTAssertEqual(DirectResolver.server(text, interfaceIndex: 4)?.ipv6, true, text)
        }
    }

    // MARK: Server addresses

    func testBothAddressFamiliesKeepASlotAtTheCandidateLimit() throws {
        let v4 = (1...8).map { "198.51.100.\($0)" }
        let v6 = (1...8).map { "2001:db8::\($0)" }
        for api in [false, true] {
            for (preferIpv6, manyV6) in [(true, false), (false, true), (true, true), (false, false)] {
                let addresses = manyV6 ? v6 + [v4[0]] : v4 + [v6[0]]
                var asked: [Bool] = []
                func lookup(ipv4Only: Bool) throws -> [String] {
                    asked.removeAll()
                    let result = BootstrapDNS.lookupServers(
                        ["server"], host: api ? BootstrapDNS.apiHost : "vpn.example.org",
                        publicOnly: api, ipv4Only: ipv4Only, deadline: deadline, preferIpv6: preferIpv6
                    ) { _, query, _, _ in
                        asked.append(DnsReply.asksIpv6(query))
                        return DnsReply.make(query, addresses)
                    }
                    return try XCTUnwrap(result).map { $0.text }
                }
                let both = try lookup(ipv4Only: false)
                XCTAssertEqual(both.count, BootstrapDNS.maximumAddresses)
                XCTAssertEqual(Array(both.prefix(2)), preferIpv6 ? [v6[0], v4[0]] : [v4[0], v6[0]])
                XCTAssertEqual(asked, [preferIpv6, !preferIpv6])
                XCTAssertEqual(try lookup(ipv4Only: true), manyV6 ? [v4[0]] : v4)
                XCTAssertEqual(asked, [false])
            }
        }
    }

    func testOnAnIpv6OnlyPathAnAOnlyAnswerDoesNotHideTheNextResolversAAAA() {
        let manyA = (1...8).map { "198.51.100.\($0)" }
        let both = ["2001:db8::42", "198.51.100.42"]
        for api in [false, true] {
            for silent in [false, true] {
                var asked: [String] = []
                func lookup(_ servers: [String], preferIpv6: Bool = true, ipv4Only: Bool = false) -> [String]? {
                    asked.removeAll()
                    return BootstrapDNS.lookupServers(
                        servers, host: api ? BootstrapDNS.apiHost : "vpn.example.org",
                        publicOnly: api, ipv4Only: ipv4Only, deadline: deadline, preferIpv6: preferIpv6
                    ) { server, query, _, _ in
                        let ipv6 = DnsReply.asksIpv6(query)
                        asked.append(server + (ipv6 ? " AAAA" : " A"))
                        if server == "first" && ipv6 && silent { return nil }
                        return DnsReply.make(query, server == "first" ? manyA : both)
                    }?.map { $0.text }
                }
                let servers = ["first", "second", "third"]
                XCTAssertEqual(lookup(servers), both)
                XCTAssertEqual(asked, ["first AAAA", "second AAAA", "second A"])
                XCTAssertEqual(lookup(["first"]), manyA)
                XCTAssertEqual(asked, ["first AAAA", "first A"])
                XCTAssertEqual(lookup(servers, preferIpv6: false), manyA)
                XCTAssertEqual(asked, ["first A", "first AAAA"])
                XCTAssertEqual(lookup(servers, ipv4Only: true), manyA)
                XCTAssertEqual(asked, ["first A"])
            }
        }
    }

    func testOnlyAnEndpointChecksAAAAForAnIpv4OnlyNameWithoutA() {
        for api in [false, true] {
            var asked: [Bool] = []
            let result = BootstrapDNS.lookupServers(
                ["first", "second"], host: api ? BootstrapDNS.apiHost : "vpn.example.org",
                publicOnly: api, ipv4Only: true, deadline: deadline, preferIpv6: true
            ) { _, query, _, _ in
                asked.append(DnsReply.asksIpv6(query))
                return DnsReply.make(query, ["2001:db8::42"])
            }
            XCTAssertEqual(asked, api ? [false, false] : [false, false, true])
            XCTAssertEqual(result?.map { $0.text }, api ? nil : ["2001:db8::42"])
        }
    }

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
        let resolver = DirectResolver(currentPath: {
            DirectResolver.Path(interfaceIndex: 4, interfaceName: "en0", ipv6Only: false)
        }, readResolvers: { _ in
            XCTFail("the resolvers were read")
            return nil
        })
        XCTAssertEqual(resolver.nat64Addresses(of: "198.51.100.7", connectionDeadline: deadline), [])
    }
}

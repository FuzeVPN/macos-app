// SPDX-License-Identifier: MPL-2.0
//
// The extension's own check of the split tunnel policy and protection flags
// (SplitTunnelPolicy, SessionProtection) and of the addresses a listed
// domain may steer (SplitDomainRoutes).

import Foundation
import XCTest

final class SplitTunnelPolicyTests: XCTestCase {
    private func decode(_ arguments: [String: JSONValue]) -> SessionProtection? {
        SessionProtection.decode(ArgumentMap(arguments))
    }

    func testAbsentFlagsKeepTheProtectionOn() throws {
        XCTAssertEqual(try XCTUnwrap(decode([:])), SessionProtection.failClosed)
        let flags = try XCTUnwrap(decode(["killSwitch": .string("false"), "dnsProtection": .int(0)]))
        XCTAssertTrue(flags.killSwitch)
        XCTAssertTrue(flags.dnsProtection)
        XCTAssertFalse(try XCTUnwrap(decode(["killSwitch": .bool(false)])).killSwitch)
    }

    func testAMalformedPolicyRejectsTheRequest() {
        let tooManyRanges: [JSONValue] = (0...SplitTunnelPolicy.maximumPrefixes).map { .string("203.0.113.\($0)/32") }
        let malformed: [[String: JSONValue]] = [
            ["splitTunnelMode": .string("bypass")],
            ["splitTunnelMode": .bool(true)],
            ["splitTunnelMode": .string("exclude"), "splitTunnelLan": .string("true")],
            ["splitTunnelMode": .string("exclude"), "splitTunnelRoutes": .string("203.0.113.0/24")],
            ["splitTunnelMode": .string("exclude"), "splitTunnelRoutes": .array([.int(1)])],
            ["splitTunnelMode": .string("exclude"), "splitTunnelRoutes": .array([.string("0.0.0.0/0")])],
            ["splitTunnelMode": .string("exclude"), "splitTunnelRoutes": .array([.string("127.0.0.0/8")])],
            ["splitTunnelMode": .string("exclude"), "splitTunnelRoutes": .array([.string("203.0.113.1/24")])],
            ["splitTunnelMode": .string("include"), "splitTunnelDomains": .array([.string("Example.org")])],
            ["splitTunnelMode": .string("include"), "splitTunnelDomains": .array([.string("printer.local")])],
            ["splitTunnelMode": .string("include"), "splitTunnelDomains": .array([.string("10.0.0.1")])],
            ["splitTunnelMode": .string("include"), "splitTunnelRoutes": .array(tooManyRanges)],
        ]
        for (index, arguments) in malformed.enumerated() {
            XCTAssertNil(decode(arguments), "policy \(index)")
        }
    }

    func testAPolicyIsNormalized() throws {
        let policy = try XCTUnwrap(SplitTunnelPolicy.decode(
            mode: "exclude", ranges: ["203.0.113.64/26", "203.0.113.0/24"],
            domains: ["www.example.org", "example.org", "example.com"], allowLan: false))
        XCTAssertEqual(policy.prefixes.map { $0.text }, ["203.0.113.0/24"])
        XCTAssertEqual(policy.domains, ["example.com", "example.org"])

        // Nothing listed, or a mode that is off, is a full tunnel.
        XCTAssertEqual(
            SplitTunnelPolicy.decode(mode: "exclude", ranges: [], domains: [], allowLan: false), SplitTunnelPolicy())
        XCTAssertEqual(
            SplitTunnelPolicy.decode(mode: "off", ranges: ["203.0.113.0/24"], domains: [], allowLan: true),
            SplitTunnelPolicy())
        // The local network is never an exception of an include policy.
        XCTAssertEqual(
            SplitTunnelPolicy.decode(mode: "include", ranges: [], domains: [], allowLan: true), SplitTunnelPolicy())
    }

    func testTheOptionsOfASessionAreReadBackFromTheirArguments() throws {
        XCTAssertEqual(decode(SessionProtection.failClosed.arguments), SessionProtection.failClosed)
        var protection = SessionProtection.failClosed
        protection.dnsProtection = false
        protection.webRtcProtection = false
        protection.ipv4Only = true
        for (mode, lan) in [("exclude", true), ("exclude", false), ("include", false)] {
            protection.split = try XCTUnwrap(SplitTunnelPolicy.decode(
                mode: mode, ranges: ["203.0.113.0/24", "2001:db8::/32"], domains: ["example.org"], allowLan: lan))
            XCTAssertEqual(decode(protection.arguments), protection, mode)
        }
    }

    func testAStartIsNeverWeakerThanTheSavedConfiguration() throws {
        func policy(_ mode: String, _ domains: [String]) throws -> SplitTunnelPolicy {
            try XCTUnwrap(SplitTunnelPolicy.decode(mode: mode, ranges: [], domains: domains, allowLan: false))
        }
        var saved = SessionProtection.failClosed
        saved.split = try policy("exclude", ["example.org"])
        // What the application sends, and a stronger request, stay as asked.
        XCTAssertEqual(saved.atLeast(saved), saved)
        var stronger = saved
        stronger.ipv4Only = true
        XCTAssertEqual(stronger.atLeast(saved), stronger)

        var weaker = saved
        weaker.killSwitch = false
        weaker.dnsProtection = false
        weaker.webRtcProtection = false
        XCTAssertEqual(weaker.atLeast(saved), saved)
        XCTAssertEqual(saved.atLeast(stronger), stronger)

        var wider = saved
        for split in [try policy("exclude", ["example.org", "example.net"]), try policy("include", ["example.org"])] {
            wider.split = split
            XCTAssertEqual(wider.atLeast(saved), SessionProtection.failClosed)
        }
        XCTAssertEqual(saved.atLeast(SessionProtection.failClosed), SessionProtection.failClosed)
    }

    func testAResumedConnectionTakesTheOptionsOfTheSession() throws {
        var session = SessionProtection.failClosed
        session.dnsProtection = false
        session.split = try XCTUnwrap(SplitTunnelPolicy.decode(
            mode: "exclude", ranges: [], domains: ["example.org"], allowLan: false))
        XCTAssertEqual(session.resumed(by: nil), session)
        XCTAssertEqual(session.resumed(by: ArgumentMap(.object([:]))), session)

        // A reconnect carries the IPv4-only choice alone.
        var ipv4Only = session
        ipv4Only.ipv4Only = true
        let request = ArgumentMap(.object(["ipv4Only": .bool(true), "killSwitch": .bool(false)]))
        XCTAssertEqual(session.resumed(by: request), ipv4Only)
        XCTAssertEqual(ipv4Only.resumed(by: ArgumentMap(.object(["ipv4Only": .bool(false)]))), session)
    }

    func testIncludedRangesOfAFamilyTheTunnelDoesNotCarryAreReported() throws {
        func unrouted(_ mode: String, _ fullTunnel: [String]) throws -> [String] {
            try XCTUnwrap(SplitTunnelPolicy.decode(
                mode: mode, ranges: ["203.0.113.0/24", "2001:db8::/32"], domains: [], allowLan: false))
                .unroutedPrefixes(fullTunnel: fullTunnel).map { $0.text }
        }
        XCTAssertEqual(try unrouted("include", ["0.0.0.0/0"]), ["2001:db8::/32"])
        XCTAssertEqual(try unrouted("include", ["0.0.0.0/0", "::/0"]), [])
        XCTAssertEqual(try unrouted("exclude", ["0.0.0.0/0"]), [])
        XCTAssertEqual(SplitTunnelPolicy().unroutedPrefixes(fullTunnel: ["0.0.0.0/0"]), [])
    }

    func testADomainCoversItsSubdomainsOnly() {
        XCTAssertTrue(SplitTunnelPolicy.domainCovers("example.org", "example.org"))
        XCTAssertTrue(SplitTunnelPolicy.domainCovers("example.org", "a.b.example.org"))
        XCTAssertFalse(SplitTunnelPolicy.domainCovers("example.org", "badexample.org"))
        XCTAssertFalse(SplitTunnelPolicy.domainCovers("www.example.org", "example.org"))
    }

    func testAddressesADomainMaySteer() throws {
        func steerable(_ address: String, mode: String, ipv4Only: Bool = false, ranges: [String] = [],
                       allowLan: Bool = false) throws -> Bool {
            let policy = try XCTUnwrap(SplitTunnelPolicy.decode(
                mode: mode, ranges: ranges, domains: ["example.org"], allowLan: allowLan))
            let context = SplitDomainRoutes.Context(
                policy: policy, ipv4Only: ipv4Only, vpnDns: ["10.8.0.1"], endpointHosts: ["198.51.100.7"],
                exchange: { _, _, _ in nil })
            return SplitDomainRoutes.steerable(try XCTUnwrap(IpPrefix.parseHost(address)), context: context)
        }
        for mode in ["include", "exclude"] {
            XCTAssertTrue(try steerable("203.0.113.9", mode: mode), mode)
            XCTAssertTrue(try steerable("2001:db8::1", mode: mode), mode)
            XCTAssertFalse(try steerable("2001:db8::1", mode: mode, ipv4Only: true), mode)
            XCTAssertFalse(try steerable("127.0.0.1", mode: mode), mode)
            XCTAssertFalse(try steerable("0.0.0.0", mode: mode), mode)
        }
        // A name answered with the address of the server or of the local
        // network never sends it into the tunnel, and one answered with the
        // VPN resolver never takes it out.
        XCTAssertFalse(try steerable("198.51.100.7", mode: "include"))
        XCTAssertFalse(try steerable("192.168.1.1", mode: "include"))
        XCTAssertFalse(try steerable("10.8.0.1", mode: "exclude"))
        // Nor does an address the settings steer already: new ones could
        // break connections for nothing.
        for mode in ["include", "exclude"] {
            XCTAssertFalse(try steerable("203.0.113.9", mode: mode, ranges: ["203.0.113.0/24"]), mode)
            XCTAssertTrue(try steerable("203.0.114.9", mode: mode, ranges: ["203.0.113.0/24"]), mode)
        }
        XCTAssertTrue(try steerable("192.168.1.1", mode: "exclude"))
        XCTAssertFalse(try steerable("192.168.1.1", mode: "exclude", allowLan: true))
    }

    private func excluding(_ domain: String = "example.org") throws -> SplitDomainRoutes.Context {
        SplitDomainRoutes.Context(
            policy: try XCTUnwrap(SplitTunnelPolicy.decode(
                mode: "exclude", ranges: [], domains: [domain], allowLan: false)),
            ipv4Only: false, vpnDns: ["10.8.0.1"], endpointHosts: [], exchange: { _, _, _ in nil })
    }

    /// A long session goes on routing new addresses: the gate names those
    /// that leave.
    func testNewAddressesReplaceTheOldestOnes() throws {
        let context = try excluding()
        let learned = (0..<SplitDomainRoutes.maximumTotal).map { IpPrefix.make("203.0.\($0 / 256).\($0 % 256)") }
        let replaced = SplitDomainRoutes.change(
            learned, adding: ["198.51.100.1", "198.51.100.1", "10.8.0.1"], dropping: ["203.0.0.7"], context: context)
        XCTAssertEqual(replaced.added, [IpPrefix.make("198.51.100.1")])
        XCTAssertEqual(replaced.learned.count, SplitDomainRoutes.maximumTotal)
        XCTAssertFalse(replaced.learned.contains(IpPrefix.make("203.0.0.7")))
        XCTAssertFalse(replaced.full)

        // Nothing new: the settings do not change, so no route leaves.
        let same = SplitDomainRoutes.change(
            learned, adding: ["203.0.0.9", "127.0.0.1"], dropping: ["203.0.0.7"], context: context)
        XCTAssertEqual(same, SplitDomainRoutes.Change(learned: learned))

        // Without room, the address is not taken for a routed one.
        let full = SplitDomainRoutes.change(learned, adding: ["198.51.100.1"], dropping: [], context: context)
        XCTAssertTrue(full.full)
        XCTAssertEqual(full.learned, learned)
    }

    func testOnlySteerableAddressesOfAMixedBatchNeedRoom() throws {
        var context = try excluding()
        context.policy = try XCTUnwrap(SplitTunnelPolicy.decode(
            mode: "exclude", ranges: ["198.51.100.0/24"], domains: ["example.org"], allowLan: false))
        let learned = (0..<SplitDomainRoutes.maximumTotal).map { IpPrefix.make("203.0.\($0 / 256).\($0 % 256)") }
        let candidates = learned.prefix(32).map { $0.addressText }
        let covered = (1...31).map { "198.51.100.\($0)" }
        let fresh = IpPrefix.make("203.0.113.1")
        for spare in [0, 1] {
            let current = Array(learned.dropLast(spare))
            let change = SplitDomainRoutes.change(
                current, adding: covered + [fresh.addressText],
                dropping: Array(candidates.dropLast(spare)), context: context)
            XCTAssertEqual(change.added, [fresh])
            XCTAssertEqual(change.learned, Array(current.dropFirst(1 - spare)) + [fresh])
            XCTAssertFalse(change.full)
        }
    }

    /// A reconnection starts with the excluded addresses of the previous
    /// tunnel: finding them again would change the settings once more.
    func testTheNextTunnelOfTheSessionKeepsTheExcludedAddresses() throws {
        func learnedBy(_ routes: SplitDomainRoutes) throws -> Bool {
            var context = try excluding("other.example.org")
            context.exchange = { _, query, _ in DnsReply.make(query, ["198.51.100.9"]) }
            XCTAssertTrue(routes.open(context.policy, resolvers: ["10.8.0.1"]))
            var applied = 0
            routes.resolve(context, deadline: MonotonicClock.nowMs() + 10_000, apply: {
                applied += 1
                return true
            })
            return applied > 0
        }
        let host = IpPrefix.make("198.51.100.9")
        let routes = SplitDomainRoutes()
        XCTAssertTrue(try learnedBy(routes))
        XCTAssertEqual(routes.prefixes, [host])
        routes.clear()
        // Neither the standby nor a tunnel without domains has them.
        XCTAssertEqual(routes.prefixes, [])
        XCTAssertFalse(try learnedBy(routes))
        XCTAssertEqual(routes.prefixes, [host])
        routes.clear()
        // Other settings, or another session, start without them.
        XCTAssertTrue(routes.open(try excluding().policy, resolvers: ["10.8.0.1"]))
        XCTAssertEqual(routes.prefixes, [])
        routes.clear()
        XCTAssertTrue(try learnedBy(routes))
        routes.clear()
        routes.forget()
        XCTAssertTrue(try learnedBy(routes))
        routes.clear()
    }

    // MARK: Listed names

    /// The questions of a tunnel, and what its resolvers answer.
    private final class Resolvers {
        private let lock = NSLock()
        private var questions: [(resolver: String, name: String, ipv6: Bool)] = []
        /// Number of the question (from 1), resolver and message -> reply.
        private let answer: (Int, String, [UInt8]) -> [UInt8]?

        init(_ answer: @escaping (Int, String, [UInt8]) -> [UInt8]?) {
            self.answer = answer
        }

        var asked: [(resolver: String, name: String, ipv6: Bool)] {
            lock.lock()
            defer { lock.unlock() }
            return questions
        }

        func exchange(_ resolver: String, _ query: [UInt8], _ deadline: UInt64) -> [UInt8]? {
            lock.lock()
            defer { lock.unlock() }
            questions.append((resolver, DnsReply.name(query), DnsReply.asksIpv6(query)))
            return answer(questions.count, resolver, query)
        }
    }

    private func including(_ domains: [String], _ resolvers: Resolvers, vpnDns: [String] = ["10.8.0.1"],
                           ipv4Only: Bool = false) throws -> SplitDomainRoutes.Context {
        SplitDomainRoutes.Context(
            policy: try XCTUnwrap(SplitTunnelPolicy.decode(
                mode: "include", ranges: [], domains: domains, allowLan: false)),
            ipv4Only: ipv4Only, vpnDns: vpnDns, endpointHosts: [], exchange: resolvers.exchange)
    }

    /// The addresses learned by one resolution, sorted.
    private func resolve(_ context: SplitDomainRoutes.Context) -> [String] {
        let routes = SplitDomainRoutes()
        XCTAssertTrue(routes.open(context.policy, resolvers: context.vpnDns))
        defer { routes.clear() }
        routes.resolve(context, deadline: MonotonicClock.nowMs() + 10_000, apply: { true })
        return routes.prefixes.map { $0.addressText }.sorted()
    }

    func testALostReplyIsAskedAgain() throws {
        // The IPv6 answer does not stand in for the lost IPv4 one.
        let resolvers = Resolvers { number, _, query in
            number == 1 ? nil : DnsReply.make(query, ["198.51.100.9", "2001:db8::9"])
        }
        XCTAssertEqual(try resolve(including(["example.org"], resolvers)), ["198.51.100.9", "2001:db8::9"])
        XCTAssertEqual(resolvers.asked.count, 3)
    }

    /// The provider announced 1024 different routes before four refused
    /// settings. A new IPv4 address must still fit in the engine's table.
    func testFailedIncludeApplicationsReleaseReservations() throws {
        let names = (1...16).map { "n\($0).example.org" }
        let resolvers = Resolvers { number, _, query in
            let round = (number - 1) / 16 + 1
            let domain = (number - 1) % 16 + 1
            let addresses = (1...16).map { "203.\(round).\(domain).\($0)" }
            return DnsReply.make(query, addresses)
        }
        let context = try including(names, resolvers, ipv4Only: true)
        let routes = SplitDomainRoutes()
        XCTAssertTrue(routes.open(context.policy, resolvers: context.vpnDns))
        defer { routes.clear() }
        var calls = 0
        for round in 1...5 {
            let applied = routes.resolve(context, deadline: MonotonicClock.nowMs() + 10_000) {
                calls += 1
                XCTAssertEqual(routes.prefixes.count, 256)
                return round == 5
            }
            XCTAssertEqual(applied, round == 5)
            XCTAssertEqual(routes.prefixes.count, applied ? 256 : 0)
        }
        XCTAssertEqual(calls, 5)
        XCTAssertTrue(routes.prefixes.contains(IpPrefix.make("203.5.1.1")))
    }

    func testANameWithoutAnAnswerCostsTheOthersNothing() throws {
        let resolvers = Resolvers { _, _, query in
            DnsReply.name(query) == "silent.example.org" ? nil : DnsReply.make(query, ["198.51.100.9"])
        }
        XCTAssertEqual(
            try resolve(including(["silent.example.org", "example.net"], resolvers, ipv4Only: true)),
            ["198.51.100.9"])
        XCTAssertEqual(resolvers.asked.filter { $0.name == "silent.example.org" }.count,
                       SplitDomainRoutes.maximumAttempts)
    }

    func testASilentResolverIsLeftToTheNextOne() throws {
        let names = (1...SplitTunnelPolicy.maximumDomains).map { "n\($0).example.org" }
        let resolvers = Resolvers { _, resolver, query in
            guard resolver == "10.8.0.2" else { return nil }
            let number = Int(DnsReply.name(query).split(separator: ".")[0].dropFirst()) ?? 0
            return DnsReply.make(query, ["198.51.100.\(number)"])
        }
        let context = try including(names, resolvers, vpnDns: ["10.8.0.1", "10.8.0.2"])
        XCTAssertEqual(resolve(context).count, names.count)
        // Only the questions asked before the first one failed.
        XCTAssertLessThanOrEqual(
            resolvers.asked.filter { $0.resolver == "10.8.0.1" }.count, SplitDomainRoutes.maximumWorkers)
    }

    func testAnUnfinishedAliasChainGoesToTheNextResolver() throws {
        for attempts in [1, 2, 8] {
            let resolvers = Resolvers { number, resolver, query in
                if resolver == "10.8.0.2" { return DnsReply.make(query, ["198.51.100.9"]) }
                // A self-reference, a cycle across two replies, then an
                // incomplete chain that reaches the query limit.
                let target = attempts < 8 && number == attempts ? "example.org" : "n\(number).example.net"
                return DnsReply.alias(query, to: target)
            }
            let context = try including(["example.org"], resolvers, vpnDns: ["10.8.0.1", "10.8.0.2"],
                                        ipv4Only: true)
            XCTAssertEqual(resolve(context), ["198.51.100.9"])
            let expected = Array(repeating: "10.8.0.1", count: attempts) + ["10.8.0.2"]
            XCTAssertEqual(resolvers.asked.map { $0.resolver }, expected)
        }
    }

    func testATerminalAliasDoesNotAskAnotherResolver() throws {
        for code: UInt8 in [0, 3] {
            let resolvers = Resolvers { number, _, query in
                number == 1 ? DnsReply.alias(query, to: "other.example.net") : DnsReply.make(query, [], code: code)
            }
            let context = try including(["example.org"], resolvers, vpnDns: ["10.8.0.1", "10.8.0.2"],
                                        ipv4Only: true)
            XCTAssertEqual(resolve(context), [])
            XCTAssertEqual(resolvers.asked.map { $0.resolver }, ["10.8.0.1", "10.8.0.1"])
        }
    }

    func testANameThatDoesNotExistIsAnAnswer() throws {
        let missing = Resolvers { _, _, query in DnsReply.make(query, [], code: 3) }
        XCTAssertEqual(try resolve(including(["example.org"], missing)), [])
        XCTAssertEqual(missing.asked.count, 2)
        // A refusal or a server failure is none.
        let failing = Resolvers { _, _, query in DnsReply.make(query, [], code: 2) }
        XCTAssertEqual(try resolve(including(["example.org"], failing, ipv4Only: true)), [])
        XCTAssertEqual(failing.asked.count, SplitDomainRoutes.maximumAttempts)
    }

    /// Without its route, an included name is reached outside the tunnel by
    /// the applications that do not ask the system's resolver.
    func testAnIncludedNameWithoutAnAnswerIsAskedAgainLater() throws {
        let resolvers = Resolvers { number, _, query in
            number <= 2 * SplitDomainRoutes.maximumAttempts ? nil : DnsReply.make(query, ["198.51.100.9"])
        }
        let context = try including(["example.org"], resolvers, ipv4Only: true)
        let routes = SplitDomainRoutes()
        routes.laterDelaysMs = [10]
        XCTAssertTrue(routes.open(context.policy, resolvers: context.vpnDns))
        defer { routes.clear() }
        routes.resolve(context, deadline: MonotonicClock.nowMs() + 10_000, apply: {
            XCTFail("nothing to apply")
            return false
        })
        let applied = expectation(description: "routes applied")
        routes.follow(context, apply: { [weak routes] in
            XCTAssertEqual(routes?.prefixes, [IpPrefix.make("198.51.100.9")])
            applied.fulfill()
            return true
        })
        wait(for: [applied], timeout: 10)
        XCTAssertEqual(resolvers.asked.count, 2 * SplitDomainRoutes.maximumAttempts + 1)
    }

    func testIncludedNameContinuesAcrossAllEightResolvers() throws {
        let servers = (1...8).map { "10.8.0.\($0)" }
        for (answerAt, cutAfter) in [(8, 0), (8, 2), (11, 0)] {
            let expected = (0..<answerAt).map { servers[$0 % servers.count] }
            var now: UInt64 = 0
            let resolvers = Resolvers { number, server, query in
                if number == cutAfter { now = 6000 }
                if number >= answerAt && server == expected.last {
                    return DnsReply.make(query, ["198.51.100.9"])
                }
                return cutAfter == 0 ? DnsReply.make(query, [], code: 2) : nil
            }
            var context = try including(["example.org"], resolvers, vpnDns: servers, ipv4Only: true)
            context.nowMs = { now }
            var budgets: [UInt64] = []
            context.exchange = { server, query, deadline in
                budgets.append(deadline - now)
                return resolvers.exchange(server, query, deadline)
            }
            let routes = SplitDomainRoutes()
            routes.laterDelaysMs = [1, 1, 60_000]
            XCTAssertTrue(routes.open(context.policy, resolvers: servers))
            defer { routes.clear() }
            routes.resolve(context, deadline: 6000, apply: {
                XCTFail("the first round cannot reach the last resolver")
                return false
            })
            let firstCount = cutAfter == 0 ? SplitDomainRoutes.maximumAttempts : cutAfter
            XCTAssertEqual(resolvers.asked.map { $0.resolver }, Array(servers.prefix(firstCount)))
            let applied = expectation(description: "address after \(answerAt) questions")
            routes.follow(context, apply: {
                applied.fulfill()
                return true
            })
            wait(for: [applied], timeout: 10)
            XCTAssertEqual(routes.prefixes, [IpPrefix.make("198.51.100.9")])
            XCTAssertEqual(resolvers.asked.map { $0.resolver }, expected)
            XCTAssertEqual(budgets.dropFirst(firstCount).first, SplitDomainRoutes.firstAttemptMs)
        }
    }

    func testDeadlineBeforeExchangeDoesNotSkipAResolver() throws {
        let servers = (1...8).map { "10.8.0.\($0)" }
        var now: UInt64 = 0
        var stopAfterDequeue = false
        let resolvers = Resolvers { number, server, query in
            if number == 1 { stopAfterDequeue = true }
            return server == servers[1] ? DnsReply.make(query, ["198.51.100.9"]) : nil
        }
        var context = try including(["example.org"], resolvers, vpnDns: servers, ipv4Only: true)
        context.nowMs = {
            // Enough time to claim a second turn, none left to send its query.
            let observed = now
            if stopAfterDequeue {
                now = 6000
                stopAfterDequeue = false
            }
            return observed
        }
        let routes = SplitDomainRoutes()
        routes.laterDelaysMs = [1, 60_000]
        XCTAssertTrue(routes.open(context.policy, resolvers: servers))
        defer { routes.clear() }
        routes.resolve(context, deadline: 6000, apply: { false })
        XCTAssertEqual(resolvers.asked.map { $0.resolver }, [servers[0]])
        let applied = expectation(description: "second resolver")
        routes.follow(context, apply: {
            applied.fulfill()
            return true
        })
        wait(for: [applied], timeout: 10)
        XCTAssertEqual(resolvers.asked.map { $0.resolver }, Array(servers.prefix(2)))
        XCTAssertEqual(routes.prefixes, [IpPrefix.make("198.51.100.9")])
    }

    func testRefusedRouteKeepsIndependentResolverPositionsForAAndAAAA() throws {
        let servers = (1...8).map { "10.8.0.\($0)" }
        var counts: [Bool: Int] = [:]
        let resolvers = Resolvers { _, _, query in
            let ipv6 = DnsReply.asksIpv6(query)
            counts[ipv6, default: 0] += 1
            guard counts[ipv6, default: 0] >= (ipv6 ? 9 : 5) else { return nil }
            return DnsReply.make(query, ["198.51.100.9", "2001:db8::9"])
        }
        let context = try including(["example.org"], resolvers, vpnDns: servers)
        let routes = SplitDomainRoutes()
        routes.laterDelaysMs = [1, 1, 60_000]
        XCTAssertTrue(routes.open(context.policy, resolvers: servers))
        defer { routes.clear() }
        routes.resolve(context, deadline: MonotonicClock.nowMs() + 10_000, apply: { false })
        XCTAssertEqual(resolvers.asked.count, 8)
        let applied = expectation(description: "routes applied after one refusal")
        var applications = 0
        routes.follow(context, apply: { [weak routes] in
            applications += 1
            if applications == 1 {
                XCTAssertEqual(routes?.prefixes, [IpPrefix.make("198.51.100.9")])
                return false
            }
            applied.fulfill()
            return true
        })
        wait(for: [applied], timeout: 10)
        XCTAssertEqual(applications, 2)
        XCTAssertEqual(routes.prefixes.map { $0.addressText }.sorted(), ["198.51.100.9", "2001:db8::9"])
        let a = resolvers.asked.filter { !$0.ipv6 }.map { $0.resolver }
        let aaaa = resolvers.asked.filter { $0.ipv6 }.map { $0.resolver }
        XCTAssertEqual(a, Array(servers.prefix(5)) + [servers[4]])
        let first = try XCTUnwrap(aaaa.first)
        let offset = try XCTUnwrap(servers.firstIndex(of: first))
        XCTAssertEqual(aaaa, (0..<9).map { servers[(offset + $0) % servers.count] })
    }

    func testEachConcurrentNameAndFamilyReachesTheOnlyAnsweringResolver() throws {
        let servers = (1...8).map { "10.8.0.\($0)" }
        let names = (1...SplitTunnelPolicy.maximumDomains).map { "n\($0).example.org" }
        let resolvers = Resolvers { _, server, query in
            guard server == servers.last, let index = names.firstIndex(of: DnsReply.name(query)) else { return nil }
            return DnsReply.make(query, ["198.51.100.\(index + 1)", "2001:db8::\(index + 1)"])
        }
        let context = try including(names, resolvers, vpnDns: servers)
        let routes = SplitDomainRoutes()
        routes.laterDelaysMs = [1, 60_000]
        XCTAssertTrue(routes.open(context.policy, resolvers: servers))
        defer { routes.clear() }
        routes.resolve(context, deadline: MonotonicClock.nowMs() + 10_000, apply: { true })
        let applied = expectation(description: "all remaining addresses applied in the second round")
        routes.follow(context, apply: {
            applied.fulfill()
            return true
        })
        wait(for: [applied], timeout: 10)
        XCTAssertEqual(routes.prefixes.count, names.count * 2)
        let questions = resolvers.asked
        for name in names {
            for ipv6 in [false, true] {
                let asked = questions.filter { $0.name == name && $0.ipv6 == ipv6 }.map { $0.resolver }
                let first = try XCTUnwrap(asked.first)
                // A question not yet started can skip a resolver that failed
                // for others. Once started it must visit every following one.
                XCTAssertEqual(asked, Array(servers.drop { $0 != first }), name)
            }
        }
    }

    /// The settings that hold all the traffic are replaced whatever the
    /// lookup gave, except for a cancelled connection.
    func testTheFinalSettingsFollowEveryLookup() throws {
        for (answers, inForce) in [(true, true), (false, true), (true, false), (false, false)] {
            let resolvers = Resolvers { _, _, query in answers ? DnsReply.make(query, ["198.51.100.9"]) : nil }
            var context = try including(["example.org"], resolvers, ipv4Only: true)
            let routes = SplitDomainRoutes()
            XCTAssertTrue(routes.open(context.policy, resolvers: context.vpnDns))
            defer { routes.clear() }
            var applied = 0
            let apply = { () -> Bool in
                applied += 1
                return inForce
            }
            func resolve(_ deadline: UInt64) -> Bool {
                routes.resolve(context, deadline: deadline, settle: true, apply: apply)
            }
            XCTAssertEqual(resolve(MonotonicClock.nowMs() + 10_000), inForce)
            XCTAssertEqual(applied, 1)
            // No time left for the lookup.
            XCTAssertEqual(resolve(0), inForce)
            XCTAssertEqual(applied, 2)
            context.cancelled = { true }
            XCTAssertFalse(resolve(MonotonicClock.nowMs() + 10_000))
            XCTAssertEqual(applied, 2)
        }
    }

    func testEveryAcceptedDomainCanBeAsked() throws {
        for name in ["_dmarc.example.org", "a_b.example.org", "a-b.example.org", "xn--80ak6aa92e.com"] {
            let resolvers = Resolvers { _, _, query in DnsReply.make(query, ["198.51.100.9"]) }
            XCTAssertEqual(try resolve(including([name], resolvers, ipv4Only: true)), ["198.51.100.9"], name)
            XCTAssertEqual(resolvers.asked.map { $0.name }, [name])
        }
        // The hosts of the API and of the servers keep the strict form.
        XCTAssertNil(BootstrapDNS.canonicalHost("a_b.example.org"))
    }

    /// With the engine the extension links.
    func testTheEngineOpensAndClosesTheGateOfTheDomains() throws {
        for mode in ["include", "exclude"] {
            let policy = try XCTUnwrap(SplitTunnelPolicy.decode(
                mode: mode, ranges: [], domains: ["example.org"], allowLan: false))
            let routes = SplitDomainRoutes()
            XCTAssertNil(routes.gate, mode)
            XCTAssertTrue(routes.open(policy, resolvers: ["10.8.0.1"]), mode)
            XCTAssertNotNil(routes.gate, mode)
            routes.clear()
            XCTAssertNil(routes.gate, mode)
            // Without its gate, the tunnel must not start.
            XCTAssertFalse(routes.open(policy, resolvers: []), mode)
            XCTAssertNil(routes.gate, mode)
            // The late end of a tunnel leaves the gate of the next one.
            XCTAssertTrue(routes.open(policy, resolvers: ["10.8.0.1"]), mode)
            let ended = try XCTUnwrap(routes.gate, mode)
            routes.clear()
            XCTAssertTrue(routes.open(policy, resolvers: ["10.8.0.1"]), mode)
            let next = try XCTUnwrap(routes.gate, mode)
            XCTAssertNotEqual(next, ended, mode)
            routes.clear(ifGate: ended)
            XCTAssertEqual(routes.gate, next, mode)
            routes.clear(ifGate: next)
            XCTAssertNil(routes.gate, mode)
        }
        let ranges = try XCTUnwrap(SplitTunnelPolicy.decode(
            mode: "include", ranges: ["203.0.113.0/24"], domains: [], allowLan: false))
        XCTAssertFalse(SplitDomainRoutes.needsGate(ranges))
        XCTAssertTrue(SplitDomainRoutes().open(ranges, resolvers: []))
    }

    /// The trace of the application keeps this step (DiagnosticTraceVocabulary).
    func testAMissingGateIsNamedInTheFailure() {
        for amneziaWg in [false, true] {
            let error = WireGuardFailure.splitDomainsFailure.error(amneziaWg: amneziaWg)
            XCTAssertEqual(error.code, "tunnel_failure")
            XCTAssertEqual(error.details?["stage"]?.stringValue, "split_domains")
        }
    }
}

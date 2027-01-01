// SPDX-License-Identifier: MPL-2.0
//
// Which addresses enter the tunnel, stay outside or are blocked, in each
// phase and for each protection (RoutePlanner, IpPrefix).
//
// The TunnelTests bundle has no host application: it compiles every source
// of macos/PacketTunnel except main.swift, so a test calls the extension's
// internal code directly, without an import. Nothing here needs the system
// extension, a VPN configuration or the network.

import Foundation
import NetworkExtension
import XCTest

final class RoutePlannerTests: XCTestCase {
    private let addressing = TunnelAddressing(
        ipv4: IpPrefix.make("10.8.0.2/32"), ipv6: nil, dns: ["10.8.0.1"], mtu: RoutePlanner.wireGuardMtu)

    private func options(
        killSwitch: Bool = true,
        ipv4Only: Bool = false,
        mode: String = "off",
        ranges: [String] = [],
        domains: [String] = [],
        allowLan: Bool = false
    ) throws -> SessionProtection {
        var result = SessionProtection()
        result.killSwitch = killSwitch
        result.ipv4Only = ipv4Only
        result.split = try XCTUnwrap(SplitTunnelPolicy.decode(
            mode: mode, ranges: ranges, domains: domains, allowLan: allowLan))
        return result
    }

    /// The system routes `address` into the interface.
    private func enters(_ address: String, _ family: FamilyRoutePlan?) -> Bool {
        let host = IpPrefix.make(address)
        guard let family = family, family.included.contains(where: { $0.contains(host) }) else { return false }
        return !family.excluded.contains { $0.contains(host) }
    }

    private func texts(_ prefixes: [IpPrefix]?) -> [String]? {
        prefixes?.map { $0.text }
    }

    // MARK: Prefixes

    func testPrefixParsingIsStrict() {
        XCTAssertEqual(IpPrefix.parse("10.0.0.0/8")?.text, "10.0.0.0/8")
        XCTAssertEqual(IpPrefix.parse("192.168.1.1")?.text, "192.168.1.1/32")
        XCTAssertEqual(IpPrefix.parse("::/0")?.text, "::/0")
        XCTAssertEqual(IpPrefix.parse("2001:DB8:0:0:1:0:0:1")?.text, "2001:db8::1:0:0:1/128")
        for text in ["", " 10.0.0.0/8", "10.0.0.1/8", "010.0.0.0/8", "10.0.0/8", "10.0.0.0/33", "10.0.0.0/08",
                     "fe80::1%en0", "::ffff:1.2.3.4", "1::2::3", "example.org"] {
            XCTAssertNil(IpPrefix.parse(text), text)
        }
    }

    func testNormalizationKeepsAdjacentRangesInBothFamilies() {
        let prefixes = [
            "2001:db8:0:1::1", "192.0.2.255", "2001:db8:0:2::/64",
            "2001:db8::/64", "192.0.2.0/24", "2001:db8::/63",
            "192.0.2.0/25", "2001:db8::/63", "192.0.3.0/24",
        ].map { IpPrefix.make($0) }
        let normalized = IpPrefix.normalize(prefixes)
        XCTAssertEqual(texts(normalized), [
            "192.0.2.0/24", "192.0.3.0/24", "2001:db8::/63", "2001:db8:0:2::/64",
        ])
        XCTAssertEqual(IpPrefix.normalize(normalized), normalized)
    }

    func testSubtractionKeepsTheRestOfTheRange() {
        let rest = IpPrefix.subtract([IpPrefix.make("10.0.0.0/8")], [IpPrefix.make("10.64.0.0/10")])
        XCTAssertEqual(texts(rest), ["10.128.0.0/9", "10.0.0.0/10"])
        XCTAssertEqual(IpPrefix.subtract([IpPrefix.make("10.1.0.0/16")], [IpPrefix.make("10.0.0.0/8")]), [])
    }

    // MARK: Standby

    func testStandbyUnderTheKillSwitchClaimsAllTraffic() throws {
        let plan = RoutePlanner.standbyPlan(try options(), learned: [])
        XCTAssertEqual(plan.ipv4?.included, [IpPrefix.ipv4Default])
        XCTAssertEqual(plan.ipv4?.excluded, [])
        XCTAssertEqual(plan.ipv6?.included, [IpPrefix.ipv6Default])
        XCTAssertEqual(plan.ipv6?.excluded, [])
        XCTAssertEqual(plan.dnsServers, [RoutePlanner.standbyDnsServer])
        XCTAssertEqual(plan.matchDomains, [""])
    }

    func testAnIncludePolicyOpensNothingInStandby() throws {
        let protection = try options(mode: "include", ranges: ["203.0.113.0/24"], domains: ["example.org"])
        let plan = RoutePlanner.standbyPlan(protection, learned: [IpPrefix.make("198.51.100.1")])
        XCTAssertEqual(plan.ipv4?.included, [IpPrefix.ipv4Default])
        XCTAssertEqual(plan.ipv4?.excluded, [])
        XCTAssertEqual(plan.ipv6?.included, [IpPrefix.ipv6Default])
        XCTAssertEqual(plan.ipv6?.excluded, [])
    }

    func testStandbyLeavesOnlyTheExceptionsOutside() throws {
        let protection = try options(mode: "exclude", ranges: ["203.0.113.0/24", "198.18.0.0/15"], allowLan: true)
        let plan = RoutePlanner.standbyPlan(protection, learned: [])
        XCTAssertFalse(enters("203.0.113.9", plan.ipv4))
        XCTAssertFalse(enters("192.168.1.20", plan.ipv4))
        XCTAssertFalse(enters("fe80::1", plan.ipv6))
        XCTAssertTrue(enters("198.51.100.1", plan.ipv4))
        XCTAssertTrue(enters("2001:db8::1", plan.ipv6))
        // Every name is asked to the drained interface.
        XCTAssertTrue(enters(RoutePlanner.standbyDnsServer, plan.ipv4))

        let ipv4Only = RoutePlanner.standbyPlan(
            try options(ipv4Only: true, mode: "exclude", allowLan: true), learned: [])
        XCTAssertFalse(enters("192.168.1.20", ipv4Only.ipv4))
        XCTAssertTrue(enters("fe80::1", ipv4Only.ipv6))
    }

    func testStandbyWithoutTheKillSwitchCapturesNothingItNeedNot() throws {
        let open = RoutePlanner.standbyPlan(try options(killSwitch: false), learned: [])
        XCTAssertNil(open.ipv4)
        XCTAssertNil(open.ipv6)
        XCTAssertNil(open.dnsServers)

        let ipv4Only = RoutePlanner.standbyPlan(try options(killSwitch: false, ipv4Only: true), learned: [])
        XCTAssertNil(ipv4Only.ipv4)
        XCTAssertEqual(ipv4Only.ipv6?.included, [IpPrefix.ipv6Default])
        XCTAssertEqual(ipv4Only.ipv6?.excluded, [])
        XCTAssertNil(ipv4Only.dnsServers)
    }

    // MARK: Tunnel

    func testAFullTunnelCarriesOrDropsBothFamilies() throws {
        for killSwitch in [true, false] {
            let plan = RoutePlanner.tunnelPlan(
                try options(killSwitch: killSwitch), addressing: addressing, learned: [])
            XCTAssertEqual(plan.ipv4?.address, "10.8.0.2")
            XCTAssertEqual(plan.ipv4?.included, [IpPrefix.ipv4Default])
            XCTAssertEqual(plan.ipv4?.excluded, [])
            // A tunnel without IPv6 claims it, so that nothing leaks.
            XCTAssertEqual(plan.ipv6?.address, RoutePlanner.standbyIpv6Address)
            XCTAssertEqual(plan.ipv6?.included, [IpPrefix.ipv6Default])
            XCTAssertEqual(plan.ipv6?.excluded, [])
            XCTAssertEqual(plan.dnsServers, ["10.8.0.1"])
        }
    }

    func testAnExcludePolicyNeverTakesTheVpnResolverOut() throws {
        let protection = try options(mode: "exclude", ranges: ["203.0.113.0/24"], allowLan: true)
        let plan = RoutePlanner.tunnelPlan(
            protection, addressing: addressing, learned: [IpPrefix.make("198.51.100.1")])
        XCTAssertTrue(enters("10.8.0.1", plan.ipv4))
        XCTAssertFalse(enters("10.8.0.3", plan.ipv4))
        XCTAssertFalse(enters("203.0.113.9", plan.ipv4))
        XCTAssertFalse(enters("198.51.100.1", plan.ipv4))
        XCTAssertTrue(enters("198.51.100.2", plan.ipv4))
        XCTAssertEqual(plan.matchDomains, [""])
    }

    func testAnIncludePolicyRoutesItsRangesItsPoolAndTheResolver() throws {
        let protection = try options(mode: "include", ranges: ["203.0.113.0/24"], domains: ["example.org"])
        let plan = RoutePlanner.tunnelPlan(protection, addressing: addressing, learned: [])
        XCTAssertEqual(texts(plan.ipv4?.included), ["203.0.113.0/24", RoutePlanner.splitPool.text, "10.8.0.1/32"])
        XCTAssertEqual(plan.ipv4?.excluded, [])
        XCTAssertNil(plan.ipv6)
        XCTAssertEqual(plan.matchDomains, ["example.org", ""])

        // IPv4 only: IPv6 is dropped whatever the policy lists.
        let ipv4Only = RoutePlanner.tunnelPlan(
            try options(ipv4Only: true, mode: "include", ranges: ["203.0.113.0/24"]),
            addressing: addressing, learned: [])
        XCTAssertEqual(ipv4Only.ipv6?.included, [IpPrefix.ipv6Default])
        XCTAssertEqual(ipv4Only.ipv6?.excluded, [])
        // The tunnel is not the primary interface, and no name is listed: every
        // name still goes to the VPN resolver, through its own route.
        XCTAssertEqual(ipv4Only.matchDomains, [""])
        XCTAssertTrue(enters("10.8.0.1", ipv4Only.ipv4))
    }

    /// Before the listed names have their routes, an application with its own
    /// resolver would reach them outside the tunnel.
    func testAnIncludePolicyHoldsAllTrafficUntilItsNamesAreLookedUp() throws {
        func plan(killSwitch: Bool = true, mode: String = "include", ranges: [String] = [],
                  domains: [String] = ["example.org"], connecting: Bool = true) throws -> RoutePlan {
            let protection = try options(killSwitch: killSwitch, mode: mode, ranges: ranges, domains: domains)
            XCTAssertEqual(RoutePlanner.holdsUntilLookup(protection),
                           killSwitch && mode == "include" && !domains.isEmpty)
            return RoutePlanner.tunnelPlan(
                protection, addressing: addressing, learned: [], connecting: connecting)
        }
        let holding = try plan()
        XCTAssertEqual(holding.ipv4?.included, [IpPrefix.ipv4Default])
        XCTAssertEqual(holding.ipv4?.excluded, [])
        XCTAssertEqual(holding.ipv6?.included, [IpPrefix.ipv6Default])
        XCTAssertEqual(holding.ipv6?.excluded, [])
        XCTAssertEqual(holding.matchDomains, ["example.org", ""])
        XCTAssertFalse(enters("198.51.100.1", try plan(connecting: false).ipv4))
        // Nothing waits for a lookup in the other sessions.
        for connecting in [true, false] {
            XCTAssertFalse(enters("198.51.100.1", try plan(killSwitch: false, connecting: connecting).ipv4))
            XCTAssertFalse(enters("198.51.100.1", try plan(
                ranges: ["203.0.113.0/24"], domains: [], connecting: connecting).ipv4))
            XCTAssertEqual(try plan(mode: "exclude", connecting: connecting), try plan(mode: "exclude"))
        }
    }

    func testThePlainWireGuardMtuFitsTheInterface() {
        let expected: [(Int32, Int)] = [
            (1500, 1420), (9000, 1420), (1480, 1400), (1400, 1320), (1280, 1280), (-1, 1420),
        ]
        for (interface, mtu) in expected {
            XCTAssertEqual(RoutePlanner.plainWireGuardMtu(interfaceMtu: interface), mtu, "\(interface)")
        }
    }

    // MARK: Conversion

    func testStoredDNSAndWebRTCFlagsDoNotInstallSeparateRoutes() throws {
        for killSwitch in [false, true] {
            for mode in ["off", "exclude", "include"] {
                let base = try options(killSwitch: killSwitch, mode: mode,
                                       ranges: mode == "off" ? [] : ["203.0.113.0/24"])
                let tunnel = RoutePlanner.tunnelPlan(base, addressing: addressing, learned: [])
                let standby = RoutePlanner.standbyPlan(base, learned: [])
                for dns in [false, true] {
                    for webRTC in [false, true] {
                        var changed = base
                        changed.dnsProtection = dns
                        changed.webRtcProtection = webRTC
                        // The stored preferences belong to the plan's metadata.
                        // Compare the actual routes and resolver settings.
                        let running = RoutePlanner.tunnelPlan(changed, addressing: addressing, learned: [])
                        let waiting = RoutePlanner.standbyPlan(changed, learned: [])
                        for (plan, expected) in [(running, tunnel), (waiting, standby)] {
                            XCTAssertEqual(plan.ipv4, expected.ipv4)
                            XCTAssertEqual(plan.ipv6, expected.ipv6)
                            XCTAssertEqual(plan.dnsServers, expected.dnsServers)
                            XCTAssertEqual(plan.matchDomains, expected.matchDomains)
                            XCTAssertEqual(plan.enforced, expected.enforced)
                        }
                    }
                }
            }
        }
    }

    func testTheSystemSettingsCarryThePlan() throws {
        let protection = try options(mode: "exclude", ranges: ["203.0.113.0/24", "2001:db8::/32"])
        let settings = RoutePlanner.networkSettings(
            RoutePlanner.tunnelPlan(protection, addressing: addressing, learned: []))
        XCTAssertEqual(settings.tunnelRemoteAddress, RoutePlanner.tunnelRemoteAddress)
        XCTAssertEqual(settings.ipv4Settings?.addresses, ["10.8.0.2"])
        XCTAssertEqual(settings.ipv4Settings?.subnetMasks, ["255.255.255.255"])
        // enforceRoutes: the halves come with the default route.
        XCTAssertEqual(settings.ipv4Settings?.includedRoutes?.map { $0.destinationAddress },
                       ["0.0.0.0", "0.0.0.0", "128.0.0.0"])
        XCTAssertEqual(settings.ipv4Settings?.includedRoutes?.map { $0.destinationSubnetMask },
                       ["0.0.0.0", "128.0.0.0", "128.0.0.0"])
        XCTAssertEqual(settings.ipv6Settings?.includedRoutes?.map { $0.destinationAddress }, ["::", "::", "8000::"])
        XCTAssertEqual(
            settings.ipv6Settings?.includedRoutes?.map { $0.destinationNetworkPrefixLength.intValue }, [0, 1, 1])
        XCTAssertEqual(settings.ipv4Settings?.excludedRoutes?.map { $0.destinationAddress }, ["203.0.113.0"])
        XCTAssertEqual(settings.ipv4Settings?.excludedRoutes?.map { $0.destinationSubnetMask }, ["255.255.255.0"])
        XCTAssertEqual(settings.ipv6Settings?.excludedRoutes?.map { $0.destinationAddress }, ["2001:db8::"])
        XCTAssertEqual(
            settings.ipv6Settings?.excludedRoutes?.map { $0.destinationNetworkPrefixLength.intValue }, [32])
        XCTAssertEqual(settings.dnsSettings?.servers, ["10.8.0.1"])
        XCTAssertEqual(settings.dnsSettings?.matchDomains, [""])
        XCTAssertEqual(settings.mtu?.intValue, RoutePlanner.wireGuardMtu)

        let domains = RoutePlanner.networkSettings(RoutePlanner.tunnelPlan(
            try options(mode: "include", domains: ["example.org"]), addressing: addressing, learned: []))
        XCTAssertEqual(domains.dnsSettings?.matchDomains, ["example.org", ""])
        XCTAssertEqual(domains.dnsSettings?.matchDomainsNoSearch, true)
        // Without IPv6 in the plan, the system keeps its own.
        XCTAssertNil(domains.ipv6Settings)

        // includeAllNetworks does not follow the routes.
        let full = RoutePlanner.networkSettings(RoutePlanner.standbyPlan(try options(), learned: []))
        XCTAssertEqual(full.ipv4Settings?.includedRoutes?.map { $0.destinationSubnetMask }, ["0.0.0.0"])

        let rangesOnly = RoutePlanner.networkSettings(RoutePlanner.tunnelPlan(
            try options(mode: "include", ranges: ["203.0.113.0/24"]), addressing: addressing, learned: []))
        XCTAssertEqual(rangesOnly.dnsSettings?.servers, ["10.8.0.1"])
        XCTAssertEqual(rangesOnly.dnsSettings?.matchDomains, [""])
    }

    // MARK: Plan in force

    func testOnlyTheFirstSettingsReplyCounts() {
        let error = NSError(domain: "Synthetic refusal", code: 9)
        let success = PlanInForce.waitForSettings(timeout: 1) { reply in
            reply(nil)
            reply(error)
        }
        XCTAssertNil(success)

        let refusal = PlanInForce.waitForSettings(timeout: 1) { reply in
            reply(error)
            reply(nil)
        }
        XCTAssertEqual((refusal as NSError?)?.code, 9)
    }

    func testStandbyRequiresItsOwnTimelyAcknowledgement() throws {
        let protection = try options(mode: "include", ranges: ["203.0.113.0/24"])
        let tunnel = RoutePlanner.tunnelPlan(protection, addressing: addressing, learned: [])
        let standby = RoutePlanner.standbyPlan(protection, learned: [])
        var current = PlanInForce()
        func observed(_ phase: TunnelPhase = .standby) -> TunnelAppliedProtection? {
            current.confirmed(protection, phase: phase, running: phase == .tunnel,
                              includeAllNetworks: false, enforceRoutes: true)
        }
        let tunnelNumber = try XCTUnwrap(current.begin(tunnel))
        XCTAssertTrue(current.accepted(tunnel, number: tunnelNumber))
        let active = try XCTUnwrap(observed(.tunnel))
        XCTAssertEqual(active.splitMode, "include")
        XCTAssertTrue(active.hasRouteExceptions)
        XCTAssertFalse(active.blocksTraffic(phase: .tunnel))
        XCTAssertNil(observed(), "The engine stopped before the standby was installed")

        let refused = try XCTUnwrap(current.begin(standby))
        XCTAssertNil(observed())
        let refusal = PlanInForce.waitForSettings(timeout: 1) { reply in
            reply(NSError(domain: "Synthetic refusal", code: 9))
        }
        XCTAssertEqual((refusal as NSError?)?.code, 9)
        XCTAssertNil(observed())
        var late: ((Error?) -> Void)?
        let expired = try XCTUnwrap(current.begin(standby))
        XCTAssertNotEqual(expired, refused)
        let timeout = PlanInForce.waitForSettings(timeout: 0) { late = $0 }
        XCTAssertEqual((timeout as NSError?)?.code, Int(ETIMEDOUT))
        late?(nil)
        XCTAssertNil(observed())
        let retry = try XCTUnwrap(current.begin(standby))
        XCTAssertFalse(current.accepted(standby, number: expired))
        XCTAssertNil(observed())
        XCTAssertNil(PlanInForce.waitForSettings(timeout: 1) { $0(nil) })
        XCTAssertTrue(current.accepted(standby, number: retry))
        let applied = try XCTUnwrap(observed())
        XCTAssertTrue(applied.killSwitchVerified)
        XCTAssertTrue(applied.blocksTraffic(phase: .standby))
        XCTAssertNil(observed(.tunnel))
        XCTAssertNil(current.confirmed(protection, phase: .standby, running: false,
                                       includeAllNetworks: true, enforceRoutes: false))
        var changed = protection
        changed.ipv4Only.toggle()
        XCTAssertNil(current.confirmed(changed, phase: .standby, running: false,
                                       includeAllNetworks: false, enforceRoutes: true))
        current.forget()
        XCTAssertNil(observed())
    }

    func testStatusReportsDirectPublicRangesInStandbyWithoutTheirAddresses() throws {
        let protection = try options(mode: "exclude", ranges: ["203.0.113.0/24"])
        let plan = RoutePlanner.standbyPlan(protection, learned: [])
        XCTAssertFalse(enters("203.0.113.10", plan.ipv4))
        var current = PlanInForce()
        let number = try XCTUnwrap(current.begin(plan))
        XCTAssertTrue(current.accepted(plan, number: number))
        let applied = try XCTUnwrap(current.confirmed(
            protection, phase: .standby, running: false, includeAllNetworks: false, enforceRoutes: true))
        XCTAssertEqual(applied.splitMode, "exclude")
        XCTAssertTrue(applied.hasRouteExceptions)
        XCTAssertTrue(applied.killSwitchVerified)
        XCTAssertFalse(applied.blocksTraffic(phase: .standby))
        let status = TunnelSessionStatus(
            owner: .wireguard, phase: .standby, killSwitch: true, ipv4Only: false, engineRunning: false,
            peerHealthy: nil, connectInFlight: false, relayPort: nil, splitTunnelRangesUnrouted: nil,
            sessionGeneration: current.generation.uuidString, appliedProtection: applied)
        let data = try JSONEncoder().encode(status)
        XCTAssertFalse(String(decoding: data, as: UTF8.self).contains("203.0.113"))
        XCTAssertEqual(try JSONDecoder().decode(TunnelSessionStatus.self, from: data), status)
    }

    func testInterimDomainLookupDoesNotConfirmTheFinalInclusion() throws {
        let protection = try options(mode: "include", domains: ["example.org"])
        var current = PlanInForce()
        for connecting in [true, false] {
            let plan = RoutePlanner.tunnelPlan(protection, addressing: addressing,
                                               learned: [], connecting: connecting)
            let number = try XCTUnwrap(current.begin(plan))
            XCTAssertTrue(current.accepted(plan, number: number))
            let applied = current.confirmed(protection, phase: .tunnel, running: true,
                                            includeAllNetworks: false, enforceRoutes: true)
            XCTAssertEqual(applied?.splitMode, connecting ? nil : "include")
        }
    }

    func testAnExcludedIpv6RangeIsNotDirectInIpv4OnlyMode() throws {
        let protection = try options(ipv4Only: true, mode: "exclude", ranges: ["2001:db8::/32"])
        var current = PlanInForce()
        for plan in [RoutePlanner.standbyPlan(protection, learned: []),
                     RoutePlanner.tunnelPlan(protection, addressing: addressing, learned: [])] {
            let number = try XCTUnwrap(current.begin(plan))
            XCTAssertTrue(current.accepted(plan, number: number))
            let applied = try XCTUnwrap(current.confirmed(
                protection, phase: plan.phase, running: plan.phase == .tunnel,
                includeAllNetworks: false, enforceRoutes: true))
            XCTAssertEqual(applied.splitMode, "exclude")
            XCTAssertFalse(applied.hasRouteExceptions)
            XCTAssertEqual(applied.blocksTraffic(phase: plan.phase), plan.phase == .standby)
        }
    }

    func testAPlanInForceIsNotAppliedAgain() throws {
        let protection = try options()
        let standby = RoutePlanner.standbyPlan(protection, learned: [])
        let tunnel = RoutePlanner.tunnelPlan(protection, addressing: addressing, learned: [])
        var inForce = PlanInForce()

        let first = try XCTUnwrap(inForce.begin(tunnel))
        XCTAssertNil(inForce.plan)
        XCTAssertTrue(inForce.accepted(tunnel, number: first))
        XCTAssertNil(inForce.begin(tunnel))
        XCTAssertEqual(inForce.plan, tunnel)

        // Every part of the plan counts.
        var otherResolverUse = tunnel
        otherResolverUse.matchDomains = ["example.org", ""]
        XCTAssertNotNil(inForce.begin(otherResolverUse))

        // Refused or unanswered: nothing is known to be in force.
        XCTAssertNil(inForce.plan)
        let second = try XCTUnwrap(inForce.begin(tunnel))

        // The answer to settings that others followed is ignored.
        let third = try XCTUnwrap(inForce.begin(standby))
        XCTAssertFalse(inForce.accepted(tunnel, number: second))
        XCTAssertNil(inForce.plan)
        XCTAssertTrue(inForce.accepted(standby, number: third))
        XCTAssertNotNil(inForce.begin(tunnel))
    }

    func testTheSettingsGoWithTheirSession() throws {
        let plan = RoutePlanner.standbyPlan(try options(), learned: [])
        var inForce = PlanInForce()
        let number = try XCTUnwrap(inForce.begin(plan))
        inForce.forget()
        XCTAssertFalse(inForce.accepted(plan, number: number))
        XCTAssertNotNil(inForce.begin(plan))
    }
}

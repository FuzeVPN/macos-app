// SPDX-License-Identifier: MPL-2.0
//
// Network settings of each session phase (wireguard-channel spec 14.8,
// network-protection spec 5.5 with the DESIGN.md constants). The plan is
// computed as plain values first (testable), then converted to
// NEPacketTunnelNetworkSettings.
//
// Rules kept from Windows:
//  * exclusions are computed by explicit subtraction, never by relying on
//    route precedence; a VPN resolver is never excluded;
//  * the LAN list is the fixed LocalNetworkPrefixes table, honoured only in
//    exclusion mode;
//  * with IPv4 only, IPv6 is claimed and dropped (no exclusion applies).
//
// Included domains (SplitDomainRoutes): the applications reach the addresses
// of a listed domain and its subdomains through substitutes of `splitPool`,
// routed into the tunnel by the first settings. The listed names themselves
// get their real addresses routed too, once the tunnel can ask for them:
// with the kill switch, all the traffic enters the tunnel until then.

import Foundation
import NetworkExtension

/// Settings of one address family.
struct FamilyRoutePlan: Equatable {
    var address: String
    var prefixLength: Int
    var included: [IpPrefix]
    var excluded: [IpPrefix]
}

/// Complete settings of the utun interface.
struct RoutePlan: Equatable {
    /// What produced these settings. The live options alone may already
    /// belong to a replacement which the system has not yet accepted.
    let protection: SessionProtection
    let phase: TunnelPhase
    var ipv4: FamilyRoutePlan?
    var ipv6: FamilyRoutePlan?
    /// nil = no DNS settings (system resolvers untouched).
    var dnsServers: [String]?
    /// Names asked to these resolvers; "" stands for every name, also while
    /// the tunnel is not the primary interface (include mode).
    var matchDomains: [String] = [""]
    var mtu: Int
    /// The session runs with enforceRoutes (TunnelRoutingMode).
    var enforced = false

    /// Tunnel addresses as "address/length" (diagnostics).
    var addressFamilies: [String] {
        var result: [String] = []
        if ipv4 != nil { result.append("ipv4") }
        if ipv6 != nil { result.append("ipv6") }
        return result
    }
}

/// The plan the system applies, as far as its answers tell.
struct PlanInForce {
    /// nil while settings are applied, and after a refusal or no answer.
    private(set) var plan: RoutePlan?
    private(set) var generation = UUID()

    /// The turn of `next` came: the generation of this application, nil when
    /// `next` is in force already.
    mutating func begin(_ next: RoutePlan) -> UUID? {
        guard plan != next else { return nil }
        forget()
        return generation
    }

    /// The system accepted `applied`. False when other settings followed: an
    /// answer that comes after the timeout says nothing about them.
    mutating func accepted(_ applied: RoutePlan, number answered: UUID) -> Bool {
        guard answered == generation else { return false }
        plan = applied
        return true
    }

    /// The settings went with their session.
    mutating func forget() {
        generation = UUID()
        plan = nil
    }

    /// The waiting queue alone may commit an acknowledgement. Late system
    /// callbacks only fill a discarded slot, even without a subsequent retry.
    static func waitForSettings(timeout: TimeInterval, apply: (@escaping (Error?) -> Void) -> Void) -> Error? {
        let answer = WireGuardWaitSlot<Error?>()
        apply { answer.fill($0) }
        guard let result = answer.wait(timeout: timeout) else {
            return NSError(domain: TunnelIPC.errorDomain, code: Int(ETIMEDOUT))
        }
        return result ?? nil
    }

    /// A loss changes the phase before standby is applied. Likewise a new
    /// request changes the options before its settings have been accepted.
    /// Neither transition can reuse an acknowledgement of different routes.
    func confirmed(_ protection: SessionProtection, phase: TunnelPhase, running: Bool,
                   includeAllNetworks: Bool, enforceRoutes: Bool) -> TunnelAppliedProtection? {
        guard let plan = plan, phase != .connecting, plan.phase == phase, plan.protection == protection,
              running == (phase == .tunnel), plan.enforced == enforceRoutes,
              TunnelRoutingMode(killSwitch: protection.killSwitch, splitActive: protection.split.isActive)
                .matches(includeAllNetworks: includeAllNetworks, enforceRoutes: enforceRoutes) else { return nil }
        let exceptions = (phase == .tunnel && protection.split.mode == .include) ||
            plan.ipv4?.excluded.isEmpty == false || plan.ipv6?.excluded.isEmpty == false
        return TunnelAppliedProtection(
            splitMode: protection.split.mode.rawValue,
            hasRouteExceptions: exceptions,
            killSwitchVerified: protection.killSwitch)
    }
}

/// Addresses of a running tunnel, after validation and IPv4-only filtering.
struct TunnelAddressing: Equatable {
    /// IPv4 interface address and its prefix length (host bits may be set).
    var ipv4: IpPrefix
    /// IPv6 interface address when the tunnel carries IPv6.
    var ipv6: IpPrefix?
    /// Effective VPN resolvers (authorized, sanitized, IPv4-only filtered).
    var dns: [String]
    var mtu: Int
}

enum RoutePlanner {
    /// Standby placeholders (wireguard-channel spec 14.8, Q9).
    static let standbyIpv4Address = "198.18.255.254"
    static let standbyIpv6Address = "fd00:f0e2::1"
    static let standbyDnsServer = "198.18.255.253"
    static let standbyMtu = 1280
    static let wireGuardMtu = 1420
    static let amneziaWgMtu = 1280
    /// Outer IPv6, UDP and WireGuard headers of one packet.
    static let wireGuardOverhead = 80
    /// Remote address shown by the system; the real endpoint is never exposed.
    static let tunnelRemoteAddress = "127.0.0.1"
    /// Substitutes of the addresses of the included domains. Reserved by
    /// RFC 1112 and used by no network, so a substitute reaches nothing
    /// outside the tunnel. Not 198.18.0.0/15 nor 100.64.0.0/10: browsers
    /// count them as loopback or local addresses, and ask the user before a
    /// web site may reach them.
    static let splitPool = IpPrefix.make("240.96.0.0/17")

    /// The names of an include policy are answered with substitutes.
    static func substitutes(_ split: SplitTunnelPolicy) -> Bool {
        split.mode == .include && !split.domains.isEmpty
    }

    /// The first settings of a tunnel keep all the traffic in it until the
    /// addresses of the listed names are routed: before that, an application
    /// that does not ask the system's resolver would reach these names outside
    /// the tunnel. The final settings must follow, whatever the lookup gave.
    static func holdsUntilLookup(_ protection: SessionProtection) -> Bool {
        protection.killSwitch && substitutes(protection.split)
    }

    private static func isEnforced(_ protection: SessionProtection) -> Bool {
        TunnelRoutingMode(killSwitch: protection.killSwitch, splitActive: protection.split.isActive).enforceRoutes
    }

    private static func family(_ prefixes: [IpPrefix], ipv6: Bool) -> [IpPrefix] {
        prefixes.filter { $0.ipv6 == ipv6 }
    }

    /// Ranges that stay outside the tunnel for this family, before the
    /// subtraction of the resolvers that must stay inside.
    private static func exclusions(_ protection: SessionProtection, learned: [IpPrefix], ipv6: Bool) -> [IpPrefix] {
        guard protection.split.mode == .exclude else { return [] }
        var ranges = family(protection.split.prefixes, ipv6: ipv6)
        if protection.split.allowLan {
            ranges += family(IpPrefix.localNetworkPrefixes, ipv6: ipv6)
        }
        ranges += family(learned, ipv6: ipv6)
        return IpPrefix.normalize(ranges)
    }

    // MARK: Standby

    /// Standby ("prepared") settings. With the kill switch, everything is
    /// routed into the utun and dropped there, DNS included, except the
    /// exclusions Windows permits in this phase (exclusion ranges and LAN).
    /// Those exclusions hold because a session with a split policy runs with
    /// enforceRoutes, never includeAllNetworks (TunnelRoutingMode).
    static func standbyPlan(_ protection: SessionProtection, learned: [IpPrefix]) -> RoutePlan {
        let enforced = isEnforced(protection)
        if protection.killSwitch {
            let dnsHost = [IpPrefix.make(standbyDnsServer)]
            let ipv4 = FamilyRoutePlan(
                address: standbyIpv4Address,
                prefixLength: 32,
                included: [IpPrefix.ipv4Default],
                excluded: IpPrefix.subtract(exclusions(protection, learned: learned, ipv6: false), dnsHost)
            )
            let ipv6 = FamilyRoutePlan(
                address: standbyIpv6Address,
                prefixLength: 128,
                included: [IpPrefix.ipv6Default],
                excluded: protection.ipv4Only ? [] : exclusions(protection, learned: learned, ipv6: true)
            )
            return RoutePlan(protection: protection, phase: .standby,
                             ipv4: ipv4, ipv6: ipv6, dnsServers: [standbyDnsServer], mtu: standbyMtu,
                             enforced: enforced)
        }
        if protection.ipv4Only {
            let ipv6 = FamilyRoutePlan(
                address: standbyIpv6Address,
                prefixLength: 128,
                included: [IpPrefix.ipv6Default],
                excluded: []
            )
            return RoutePlan(protection: protection, phase: .standby,
                             ipv4: nil, ipv6: ipv6, dnsServers: nil, mtu: standbyMtu, enforced: enforced)
        }
        // Transient state of a connect without protection: nothing captured.
        return RoutePlan(protection: protection, phase: .standby,
                         ipv4: nil, ipv6: nil, dnsServers: nil, mtu: standbyMtu, enforced: enforced)
    }

    // MARK: Tunnel

    /// MTU of plain WireGuard over a physical interface of `interfaceMtu` (0
    /// or less: unknown). On one smaller than usual, 1420 would cut every
    /// large packet in two, and some networks drop the pieces. Never larger
    /// than 1420, whatever the interface: the rest of the way seldom takes
    /// more. Never smaller than what IPv6 requires.
    static func plainWireGuardMtu(interfaceMtu: Int32) -> Int {
        guard interfaceMtu > 0 else { return wireGuardMtu }
        return max(1280, min(wireGuardMtu, Int(interfaceMtu) - wireGuardOverhead))
    }

    /// Settings of a tunnel. `connecting`: those before the listed names were
    /// looked up (`holdsUntilLookup`).
    static func tunnelPlan(_ protection: SessionProtection, addressing: TunnelAddressing, learned: [IpPrefix],
                           connecting: Bool = false) -> RoutePlan {
        let vpnDns = IpPrefix.hostPrefixes(addressing.dns)
        let split = protection.split
        let carriesIpv6 = addressing.ipv6 != nil && !protection.ipv4Only
        let holding = connecting && holdsUntilLookup(protection)
        let includesOnly = split.mode == .include && !holding

        // IPv4
        var ipv4Included: [IpPrefix]
        var ipv4Excluded: [IpPrefix] = []
        if includesOnly {
            // macOS is expected to keep the provider's own sockets out of the
            // tunnel (the engine drops its datagrams that come back), so the
            // endpoint stays inside the included ranges: other applications'
            // traffic to the server address is tunnelled instead of leaking.
            let pool = substitutes(split) ? [splitPool] : []
            ipv4Included = IpPrefix.normalize(
                family(split.prefixes, ipv6: false) + family(learned, ipv6: false) + pool)
            for dns in family(vpnDns, ipv6: false) where !ipv4Included.contains(dns) {
                ipv4Included.append(dns)
            }
        } else {
            ipv4Included = [IpPrefix.ipv4Default]
            ipv4Excluded = IpPrefix.subtract(exclusions(protection, learned: learned, ipv6: false), vpnDns)
        }
        let ipv4 = FamilyRoutePlan(
            address: addressing.ipv4.addressText,
            prefixLength: addressing.ipv4.length,
            included: ipv4Included,
            excluded: ipv4Excluded
        )

        // IPv6: always claimed so that nothing leaks when the tunnel lacks it.
        var ipv6: FamilyRoutePlan?
        if protection.ipv4Only {
            ipv6 = FamilyRoutePlan(address: standbyIpv6Address, prefixLength: 128,
                                   included: [IpPrefix.ipv6Default], excluded: [])
        } else {
            let address = carriesIpv6 ? addressing.ipv6!.addressText : standbyIpv6Address
            let length = carriesIpv6 ? addressing.ipv6!.length : 128
            if includesOnly {
                var included = IpPrefix.normalize(family(split.prefixes, ipv6: true) + family(learned, ipv6: true))
                for dns in family(vpnDns, ipv6: true) where !included.contains(dns) {
                    included.append(dns)
                }
                if !included.isEmpty || carriesIpv6 {
                    ipv6 = FamilyRoutePlan(address: address, prefixLength: length, included: included, excluded: [])
                }
            } else {
                ipv6 = FamilyRoutePlan(
                    address: address,
                    prefixLength: length,
                    included: [IpPrefix.ipv6Default],
                    excluded: IpPrefix.subtract(exclusions(protection, learned: learned, ipv6: true), vpnDns)
                )
            }
        }
        var plan = RoutePlan(protection: protection, phase: holding ? .connecting : .tunnel,
                             ipv4: ipv4, ipv6: ipv6, dnsServers: addressing.dns, mtu: addressing.mtu,
                             enforced: isEnforced(protection))
        // The system asks the resolvers with the most specific match only:
        // with "" alone, the physical ones match as well, and one of them
        // would give the real addresses when a VPN resolver is late.
        if substitutes(split) { plan.matchDomains = split.domains + [""] }
        return plan
    }

    // MARK: Conversion

    /// Under enforceRoutes, both halves of each family go with a default
    /// route. Apple's documents disagree on whether the option protects a
    /// default route from the more specific ones a network announces; it does
    /// protect the others. The default route stays: it makes the tunnel the
    /// primary interface. Every excluded range is more specific than a half.
    static func includedRoutes(_ prefixes: [IpPrefix], enforced: Bool) -> [IpPrefix] {
        guard enforced else { return prefixes }
        return prefixes.flatMap { prefix -> [IpPrefix] in
            guard prefix.length == 0 else { return [prefix] }
            return [prefix] + (prefix.ipv6 ? ["::/1", "8000::/1"] : ["0.0.0.0/1", "128.0.0.0/1"])
                .map { IpPrefix.make($0) }
        }
    }

    private static func ipv4Route(_ prefix: IpPrefix) -> NEIPv4Route {
        if prefix.length == 0 { return NEIPv4Route.default() }
        return NEIPv4Route(destinationAddress: prefix.addressText, subnetMask: prefix.ipv4Netmask)
    }

    private static func ipv6Route(_ prefix: IpPrefix) -> NEIPv6Route {
        if prefix.length == 0 { return NEIPv6Route.default() }
        return NEIPv6Route(destinationAddress: prefix.addressText,
                           networkPrefixLength: NSNumber(value: prefix.length))
    }

    private static func ipv4Mask(_ length: Int) -> String {
        var prefix = IpPrefix()
        prefix.length = length
        return prefix.ipv4Netmask
    }

    static func networkSettings(_ plan: RoutePlan) -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: tunnelRemoteAddress)
        if let family = plan.ipv4 {
            let ipv4 = NEIPv4Settings(addresses: [family.address], subnetMasks: [ipv4Mask(family.prefixLength)])
            ipv4.includedRoutes = includedRoutes(family.included, enforced: plan.enforced).map { ipv4Route($0) }
            ipv4.excludedRoutes = family.excluded.map { ipv4Route($0) }
            settings.ipv4Settings = ipv4
        }
        if let family = plan.ipv6 {
            let ipv6 = NEIPv6Settings(addresses: [family.address],
                                      networkPrefixLengths: [NSNumber(value: family.prefixLength)])
            ipv6.includedRoutes = includedRoutes(family.included, enforced: plan.enforced).map { ipv6Route($0) }
            ipv6.excludedRoutes = family.excluded.map { ipv6Route($0) }
            settings.ipv6Settings = ipv6
        }
        if let servers = plan.dnsServers, !servers.isEmpty {
            let dns = NEDNSSettings(servers: servers)
            dns.matchDomains = plan.matchDomains
            // Listed domains are not search domains.
            if plan.matchDomains != [""] { dns.matchDomainsNoSearch = true }
            settings.dnsSettings = dns
        }
        settings.mtu = NSNumber(value: plan.mtu)
        return settings
    }
}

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
// routed into the tunnel by the first settings.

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
    var ipv4: FamilyRoutePlan?
    var ipv6: FamilyRoutePlan?
    /// nil = no DNS settings (system resolvers untouched).
    var dnsServers: [String]?
    /// Names asked to these resolvers; "" stands for every name.
    var matchDomains: [String] = [""]
    var mtu: Int

    /// Tunnel addresses as "address/length" (diagnostics).
    var addressFamilies: [String] {
        var result: [String] = []
        if ipv4 != nil { result.append("ipv4") }
        if ipv6 != nil { result.append("ipv6") }
        return result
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
            return RoutePlan(ipv4: ipv4, ipv6: ipv6, dnsServers: [standbyDnsServer], mtu: standbyMtu)
        }
        if protection.ipv4Only {
            let ipv6 = FamilyRoutePlan(
                address: standbyIpv6Address,
                prefixLength: 128,
                included: [IpPrefix.ipv6Default],
                excluded: []
            )
            return RoutePlan(ipv4: nil, ipv6: ipv6, dnsServers: nil, mtu: standbyMtu)
        }
        // Transient state of a connect without protection: nothing captured.
        return RoutePlan(ipv4: nil, ipv6: nil, dnsServers: nil, mtu: standbyMtu)
    }

    // MARK: Tunnel

    /// Final settings of a verified tunnel.
    static func tunnelPlan(_ protection: SessionProtection, addressing: TunnelAddressing, learned: [IpPrefix]) -> RoutePlan {
        let vpnDns = IpPrefix.hostPrefixes(addressing.dns)
        let split = protection.split
        let carriesIpv6 = addressing.ipv6 != nil && !protection.ipv4Only

        // IPv4
        var ipv4Included: [IpPrefix]
        var ipv4Excluded: [IpPrefix] = []
        if split.mode == .include {
            // The provider's own sockets bypass the tunnel, so the endpoint
            // stays inside the included ranges: other applications' traffic to
            // the server address is tunnelled instead of leaking.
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
            if split.mode == .include {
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
        var plan = RoutePlan(ipv4: ipv4, ipv6: ipv6, dnsServers: addressing.dns, mtu: addressing.mtu)
        // The system asks the resolvers with the most specific match only:
        // with "" alone, the physical ones match as well, and one of them
        // would give the real addresses when a VPN resolver is late.
        if substitutes(split) { plan.matchDomains = split.domains + [""] }
        return plan
    }

    // MARK: Conversion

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
            ipv4.includedRoutes = family.included.map { ipv4Route($0) }
            ipv4.excludedRoutes = family.excluded.map { ipv4Route($0) }
            settings.ipv4Settings = ipv4
        }
        if let family = plan.ipv6 {
            let ipv6 = NEIPv6Settings(addresses: [family.address],
                                      networkPrefixLengths: [NSNumber(value: family.prefixLength)])
            ipv6.includedRoutes = family.included.map { ipv6Route($0) }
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

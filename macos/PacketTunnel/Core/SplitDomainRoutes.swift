// SPDX-License-Identifier: MPL-2.0
//
// Split-tunnel domain entries (DESIGN.md 2.9). Windows steers a domain by
// snooping the DNS answers that cross its resolver; macOS has no such hook
// for a packet tunnel, so the provider resolves each listed domain itself
// (A and AAAA through the physical network) when a tunnel connects and every
// 300 s while it runs, and turns the addresses into routes. Learned
// addresses accumulate until the tunnel stops, so a connection that was
// steered once keeps its route.
//
// Limitations (documented): only the listed names themselves are resolved,
// not every subdomain an application may use; a name whose addresses change
// faster than the refresh period can briefly use the other path; addresses
// shared with other names (CDNs) are steered for those names too.

import Foundation

final class SplitDomainRoutes {
    static let maximumPerDomain = 32
    static let maximumTotal = 1024
    static let refreshInterval: TimeInterval = 300

    /// What a resolution needs to know about the tunnel it serves.
    struct Context {
        var policy: SplitTunnelPolicy
        var ipv4Only: Bool
        /// VPN resolvers: never excluded from the tunnel.
        var vpnDns: [String]
        /// Numeric endpoint hosts: never included (they carry the tunnel).
        var endpointHosts: [String]
    }

    private let resolver: DirectResolver
    private let queue = DispatchQueue(label: "com.fuzevpn.mac.tunnel.domains", qos: .utility)
    private let lock = NSLock()
    private var learned: [IpPrefix] = []
    private var timer: DispatchSourceTimer?
    private var generation: UInt64 = 0

    init(resolver: DirectResolver) {
        self.resolver = resolver
    }

    /// Learned host prefixes of the current tunnel.
    var prefixes: [IpPrefix] {
        lock.lock()
        defer { lock.unlock() }
        return learned
    }

    /// Forgets every learned address and stops the refresh.
    func clear() {
        lock.lock()
        generation &+= 1
        learned = []
        let current = timer
        timer = nil
        lock.unlock()
        current?.cancel()
    }

    /// Addresses a domain may steer for this tunnel.
    static func steerable(_ address: IpPrefix, context: Context) -> Bool {
        guard address.isAllowedSplitTunnelPrefix, !address.isNonUnicastOrLocal else { return false }
        if context.ipv4Only && address.ipv6 { return false }
        let host = address.host
        if context.policy.mode == .include {
            if IpPrefix.hostPrefixes(context.endpointHosts).contains(where: { $0.contains(host) }) { return false }
            if IpPrefix.localNetworkPrefixes.contains(where: { $0.contains(host) }) { return false }
        } else if IpPrefix.hostPrefixes(context.vpnDns).contains(where: { $0.contains(host) }) {
            return false
        }
        return true
    }

    /// Resolves the domains of `context` once, before `deadline` (monotonic
    /// ms), and merges the result. Returns true when the set grew.
    @discardableResult
    func resolve(_ context: Context, deadline: UInt64) -> Bool {
        guard context.policy.isActive, !context.policy.domains.isEmpty else { return false }
        lock.lock()
        let expected = generation
        lock.unlock()
        var found: [IpPrefix] = []
        for domain in context.policy.domains {
            if MonotonicClock.nowMs() >= deadline { break }
            let addresses = resolver.resolveDomain(domain, ipv4Only: context.ipv4Only, deadline: deadline,
                                                   maximumAddresses: SplitDomainRoutes.maximumPerDomain)
            for text in addresses {
                guard let host = IpPrefix.parseHost(text), SplitDomainRoutes.steerable(host, context: context),
                      !found.contains(host) else { continue }
                found.append(host)
            }
        }
        lock.lock()
        defer { lock.unlock() }
        // A clear() during the lookup belongs to another tunnel: drop the result.
        guard generation == expected else { return false }
        var grew = false
        for host in found where learned.count < SplitDomainRoutes.maximumTotal && !learned.contains(host) {
            learned.append(host)
            grew = true
        }
        return grew
    }

    /// Re-resolves every 300 s; `onChange` runs when new addresses were learned.
    func startRefresh(_ context: Context, onChange: @escaping () -> Void) {
        guard context.policy.isActive, !context.policy.domains.isEmpty else { return }
        lock.lock()
        let previous = timer
        let expected = generation
        let created = DispatchSource.makeTimerSource(queue: queue)
        timer = created
        lock.unlock()
        previous?.cancel()
        created.schedule(deadline: .now() + SplitDomainRoutes.refreshInterval,
                         repeating: SplitDomainRoutes.refreshInterval)
        created.setEventHandler { [weak self] in
            guard let self = self else { return }
            let deadline = MonotonicClock.nowMs() + DirectResolver.lookupBudgetMs
            let grew = self.resolve(context, deadline: deadline)
            self.lock.lock()
            let current = self.generation == expected
            self.lock.unlock()
            if grew && current { onChange() }
        }
        created.resume()
    }
}

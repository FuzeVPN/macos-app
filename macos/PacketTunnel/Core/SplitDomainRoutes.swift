// SPDX-License-Identifier: MPL-2.0
//
// Split-tunnel domain entries (DESIGN.md 2.9). Windows steers a domain by
// snooping the DNS answers that cross its resolver; macOS has no such hook
// for a packet tunnel, so the provider resolves each listed domain itself
// (A and AAAA) once the tunnel is up and every 300 s while it runs, and
// turns the addresses into routes. The names are asked to the profile's VPN
// resolvers through the tunnel itself, as the applications' own lookups
// are: the provider's sockets cannot enter its own tunnel, so the question
// goes through the engine (WireGuard, Stealth) or the OpenVPN packet
// bridge. Only OpenVPN in include mode, when its DNS may leave the tunnel,
// also asks the physical resolvers, and their answers only add inclusions.
// Learned addresses accumulate until the tunnel stops, so a connection that
// was steered once keeps its route.
//
// Limitations (documented): only the listed names themselves are resolved,
// not every subdomain an application may use; a name whose addresses change
// faster than the refresh period can briefly use the other path; addresses
// shared with other names (CDNs) are steered for those names too; through
// the tunnel, a truncated answer is not retried over TCP and no EDNS0 is
// sent. In include mode, a domain uses the physical network from the first
// tunnel settings until the first lookup ends.

import Foundation

final class SplitDomainRoutes {
    static let maximumPerDomain = 32
    static let maximumTotal = 1024
    static let refreshInterval: TimeInterval = 300
    /// Domains looked up at the same time, at most.
    static let maximumWorkers = 8
    /// Longest wait of one exchange through the tunnel.
    static let tunnelAttemptMs: UInt64 = 2000

    /// What a resolution needs to know about the tunnel it serves.
    struct Context {
        var policy: SplitTunnelPolicy
        var ipv4Only: Bool
        /// VPN resolvers: asked through the tunnel, never excluded from it.
        var vpnDns: [String]
        /// Numeric endpoint hosts: never included (they carry the tunnel).
        var endpointHosts: [String]
        /// One UDP exchange through the tunnel: resolver, query, deadline
        /// (monotonic ms) -> reply, nil without one. May block until the
        /// deadline.
        var exchange: (_ resolver: String, _ query: [UInt8], _ deadline: UInt64) -> [UInt8]?
        /// Whether the physical resolvers may add inclusions (OpenVPN in
        /// include mode when its DNS may leave the tunnel). Read once per
        /// round.
        var physicalInclusions: () -> Bool = { false }
        /// A cancelled connection: checked between domains and before each
        /// exchange.
        var cancelled: () -> Bool = { false }
        /// Domains looked up at the same time (1: one after the other).
        var workers = 1
    }

    private let resolver: DirectResolver
    private let queue = DispatchQueue(label: "com.fuzevpn.mac.tunnel.domains", qos: .utility)
    private let lock = NSLock()
    private var learned: [IpPrefix] = []
    private var timer: DispatchSourceTimer?
    private var generation: UInt64 = 0
    /// First domain of the next round, so that a round cut short by its
    /// budget does not always leave the same domains out.
    private var rotation = 0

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
        rotation = 0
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
    /// ms), and merges the result. Returns true when the set grew. Nothing
    /// is merged once `context.cancelled()` holds.
    @discardableResult
    func resolve(_ context: Context, deadline: UInt64) -> Bool {
        let domains = context.policy.domains
        guard context.policy.isActive, !domains.isEmpty else { return false }
        lock.lock()
        let expected = generation
        let start = rotation % domains.count
        lock.unlock()
        let servers = context.vpnDns.filter { text in
            guard let host = IpPrefix.parseHost(text) else { return false }
            return !(context.ipv4Only && host.ipv6)
        }
        let physical = context.policy.mode == .include && context.physicalInclusions()
        let round = Round(count: domains.count)
        let work: () -> Void = {
            while MonotonicClock.nowMs() < deadline, !context.cancelled(), let index = round.claim() {
                let hosts = self.lookUp(domains[(start + index) % domains.count], context: context,
                                        servers: servers, physical: physical, deadline: deadline)
                // A lookup cut by the deadline or a cancellation is not done.
                round.finish(index, found: hosts,
                             done: MonotonicClock.nowMs() < deadline && !context.cancelled())
            }
        }
        let workers = max(1, min(context.workers, SplitDomainRoutes.maximumWorkers, domains.count))
        let group = DispatchGroup()
        for _ in 1..<workers {
            DispatchQueue.global(qos: .utility).async(group: group, execute: work)
        }
        work()
        // Every worker ends by the deadline: each exchange is bounded by it.
        group.wait()
        let cancelled = context.cancelled()
        let (unfinished, found) = round.result()
        lock.lock()
        defer { lock.unlock() }
        // A clear() during the lookup belongs to another tunnel: drop the result.
        guard generation == expected, !cancelled else { return false }
        rotation = (start + max(unfinished, 1)) % domains.count
        var grew = false
        for host in found where learned.count < SplitDomainRoutes.maximumTotal && !learned.contains(host) {
            learned.append(host)
            grew = true
        }
        return grew
    }

    /// One domain: through the tunnel, then the physical resolvers when
    /// they may add inclusions. Returns the steerable hosts.
    private func lookUp(_ domain: String, context: Context, servers: [String], physical: Bool,
                        deadline: UInt64) -> [IpPrefix] {
        var texts: [String] = []
        if !servers.isEmpty, let canonical = BootstrapDNS.canonicalHost(domain) {
            let addresses = BootstrapDNS.lookupServers(
                servers, host: canonical, publicOnly: false, ipv4Only: context.ipv4Only, deadline: deadline,
                maximumAddresses: SplitDomainRoutes.maximumPerDomain, attemptMs: SplitDomainRoutes.tunnelAttemptMs
            ) { server, message, tcp, attemptDeadline -> [UInt8]? in
                // UDP only: a truncated answer is not retried over TCP.
                if tcp || context.cancelled() { return nil }
                return context.exchange(server, message, attemptDeadline)
            }
            texts = (addresses ?? []).map { $0.text }
        }
        // Physical answers only ever add inclusions, whatever the caller
        // passes: as exclusions, which are enforced behind the kill switch,
        // a local resolver could take any address out of the tunnel.
        if physical, context.policy.mode == .include, !context.cancelled(), MonotonicClock.nowMs() < deadline {
            texts += resolver.resolveDomain(domain, ipv4Only: context.ipv4Only, deadline: deadline,
                                            maximumAddresses: SplitDomainRoutes.maximumPerDomain)
        }
        var found: [IpPrefix] = []
        for text in texts {
            guard let host = IpPrefix.parseHost(text), SplitDomainRoutes.steerable(host, context: context),
                  !found.contains(host) else { continue }
            found.append(host)
        }
        return found
    }

    /// One round shared by its workers: the next domain, which domains were
    /// done in time, and what they gave.
    private final class Round {
        private let lock = NSLock()
        private var claimed = 0
        private var done: [Bool]
        private var found: [IpPrefix] = []

        init(count: Int) {
            done = [Bool](repeating: false, count: count)
        }

        func claim() -> Int? {
            lock.lock()
            defer { lock.unlock() }
            guard claimed < done.count else { return nil }
            claimed += 1
            return claimed - 1
        }

        func finish(_ index: Int, found hosts: [IpPrefix], done finished: Bool) {
            lock.lock()
            defer { lock.unlock() }
            done[index] = finished
            for host in hosts where !found.contains(host) {
                found.append(host)
            }
        }

        /// The first domain not done (the count when all were) and the hosts.
        func result() -> (Int, [IpPrefix]) {
            lock.lock()
            defer { lock.unlock() }
            return (done.firstIndex(of: false) ?? done.count, found)
        }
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

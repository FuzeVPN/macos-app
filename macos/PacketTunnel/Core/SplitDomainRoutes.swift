// SPDX-License-Identifier: MPL-2.0
//
// Split-tunnel domain entries (DESIGN.md 2.9). A listed domain covers its
// subdomains, whose addresses are only known when an application asks for
// them. The system asks the VPN resolvers through the tunnel, so the answers
// cross the engine (WireGuard, Stealth) or the OpenVPN packet bridge, where
// the engine's gate reads them (macos/engine/splitdns.go):
//  * include mode: the answers give substitutes of RoutePlanner.splitPool,
//    routed into the tunnel by its first settings, and the gate translates
//    the packets. The routes never change, so neither a late route nor a
//    refused one can leave a name outside the tunnel. No answer tells that a
//    covered name is an alias: the system would ask for its target by itself,
//    possibly to a resolver outside the tunnel;
//  * exclude mode: only a route takes an address out of the tunnel. The gate
//    keeps the answer, one second at most, while `follow` applies the
//    settings with its addresses. macOS can reset connections each time, so
//    the gate groups and spaces these batches; a name whose addresses get no
//    route stays in the VPN.
//
// The listed names themselves are also resolved here, once, when the tunnel
// is up: their addresses get a route for the applications that do not ask
// the system's resolver (their own encrypted DNS). The names are asked to
// the profile's VPN resolvers through the tunnel: the provider's sockets
// cannot enter it, so the question goes through the engine or the OpenVPN
// packet bridge. Learned addresses accumulate until the tunnel stops, so a
// connection that was steered once keeps its route.
//
// Limitations (documented): for an application with its own encrypted DNS,
// only the listed names are covered, at the addresses they had when the
// tunnel started; a routed address shared with other names (CDNs) is steered
// for them too (any excluded address, and in include mode those of the listed
// names themselves); included names have no IPv6 address; through the tunnel,
// a truncated answer to the provider is not retried over TCP and no EDNS0 is
// sent.

import Foundation
import os

final class SplitDomainRoutes {
    static let maximumPerDomain = 32
    static let maximumTotal = 1024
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
        /// A cancelled connection: checked between domains and before each
        /// exchange.
        var cancelled: () -> Bool = { false }
        /// Domains looked up at the same time (1: one after the other).
        var workers = 1
    }

    /// Serial: the loop of a closed gate ends before the next one starts.
    private let queue = DispatchQueue(label: "com.fuzevpn.mac.tunnel.domains", qos: .userInitiated)
    private let lock = NSLock()
    private var learned: [IpPrefix] = []
    /// The engine's gate, -1 when the tunnel has no domains.
    private var gateHandle: Int32 = -1

    /// Learned host prefixes of the current tunnel.
    var prefixes: [IpPrefix] {
        lock.lock()
        defer { lock.unlock() }
        return learned
    }

    /// Handle of the engine's gate (`fuze_split_open`), nil without domains.
    var gate: Int32? {
        lock.lock()
        defer { lock.unlock() }
        return gateHandle >= 0 ? gateHandle : nil
    }

    /// A tunnel with this policy must not run without a gate.
    static func needsGate(_ split: SplitTunnelPolicy) -> Bool {
        split.isActive && !split.domains.isEmpty
    }

    /// Opens the gate of the domains of `split`, before the first settings
    /// of their tunnel; `clear` closes it. False when the engine refuses it:
    /// the tunnel must not start. True without domains.
    func open(_ split: SplitTunnelPolicy, resolvers: [String]) -> Bool {
        guard SplitDomainRoutes.needsGate(split) else { return true }
        var json = JSONWriter()
        json.begin()
        json.string("mode", split.mode.rawValue)
        json.strings("domains", split.domains)
        json.strings("resolvers", resolvers)
        if split.mode == .include {
            json.string("pool", RoutePlanner.splitPool.text)
            // The listed ranges have their routes, and the local network is
            // never tunnelled: their addresses need no substitute.
            json.strings("direct", (split.prefixes + IpPrefix.localNetworkPrefixes).map { $0.text })
        }
        let handle = FuzeEngine.splitOpen(json.finish())
        guard handle >= 0 else {
            TunnelLog.provider.error("provider split_gate_failed \(FuzeCode.name(handle), privacy: .public)")
            return false
        }
        lock.lock()
        gateHandle = handle
        lock.unlock()
        return true
    }

    /// Closes the gate and forgets every learned address.
    func clear() {
        clear(ifGate: gate)
    }

    /// `clear`, unless another tunnel opened its gate since `expected` was
    /// read: a stop that ends late must not close it.
    func clear(ifGate expected: Int32?) {
        lock.lock()
        let handle = gateHandle
        guard handle == expected ?? -1 else {
            lock.unlock()
            return
        }
        gateHandle = -1
        learned = []
        lock.unlock()
        if handle >= 0 { FuzeEngine.splitClose(handle) }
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

    /// Adds the steerable ones of `texts` to the learned addresses of the
    /// tunnel of `handle`, as long as there is room. Returns the new ones,
    /// nil when that tunnel is over.
    private func learn(_ texts: [String], context: Context, handle: Int32) -> [IpPrefix]? {
        let hosts = texts.compactMap { IpPrefix.parseHost($0) }
            .filter { SplitDomainRoutes.steerable($0, context: context) }
        var added: [IpPrefix] = []
        lock.lock()
        guard gateHandle == handle else {
            lock.unlock()
            return nil
        }
        for host in hosts where learned.count < SplitDomainRoutes.maximumTotal && !learned.contains(host) {
            learned.append(host)
            added.append(host)
        }
        lock.unlock()
        return added
    }

    // MARK: Listed names

    /// Resolves the domains of `context` once, before `deadline` (monotonic
    /// ms), and merges the result. When the set grew, `apply` applies the
    /// settings of the tunnel with `prefixes` and waits; false when they are
    /// not in force. Nothing is merged once `context.cancelled()` holds.
    func resolve(_ context: Context, deadline: UInt64, apply: () -> Bool) {
        let domains = context.policy.domains
        guard SplitDomainRoutes.needsGate(context.policy), let handle = gate else { return }
        let servers = context.vpnDns.filter { text in
            guard let host = IpPrefix.parseHost(text) else { return false }
            return !(context.ipv4Only && host.ipv6)
        }
        let round = Round(count: domains.count)
        let work: () -> Void = {
            while MonotonicClock.nowMs() < deadline, !context.cancelled(), let index = round.claim() {
                round.add(SplitDomainRoutes.lookUp(domains[index], context: context, servers: servers,
                                                   deadline: deadline))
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
        if !context.cancelled() { _ = route(round.addresses, context: context, handle: handle, apply: apply) }
    }

    /// The addresses of one domain, asked through the tunnel.
    private static func lookUp(_ domain: String, context: Context, servers: [String], deadline: UInt64) -> [String] {
        guard !servers.isEmpty, let canonical = BootstrapDNS.canonicalHost(domain) else { return [] }
        let addresses = BootstrapDNS.lookupServers(
            servers, host: canonical, publicOnly: false, ipv4Only: context.ipv4Only, deadline: deadline,
            maximumAddresses: maximumPerDomain, attemptMs: tunnelAttemptMs
        ) { server, message, tcp, attemptDeadline -> [UInt8]? in
            // UDP only: a truncated answer is not retried over TCP.
            if tcp || context.cancelled() { return nil }
            return context.exchange(server, message, attemptDeadline)
        }
        return (addresses ?? []).map { $0.text }
    }

    /// One round shared by its workers: the next domain, and what they gave.
    private final class Round {
        private let lock = NSLock()
        private let count: Int
        private var claimed = 0
        private var found: [String] = []

        init(count: Int) {
            self.count = count
        }

        func claim() -> Int? {
            lock.lock()
            defer { lock.unlock() }
            guard claimed < count else { return nil }
            claimed += 1
            return claimed - 1
        }

        func add(_ addresses: [String]) {
            lock.lock()
            defer { lock.unlock() }
            found += addresses
        }

        var addresses: [String] {
            lock.lock()
            defer { lock.unlock() }
            return found
        }
    }

    // MARK: Excluded subdomains

    /// Exclude mode: routes the addresses the gate finds in the answers, from
    /// now until `clear`. `apply` applies the settings of the tunnel with
    /// `prefixes` and waits; false when they are not in force. `deliver`
    /// receives the answers of a tunnel whose packets the engine does not
    /// carry (OpenVPN), also while `apply` runs on another queue.
    func follow(_ context: Context, apply: @escaping () -> Bool, deliver: ((Data) -> Void)? = nil) {
        guard context.policy.mode == .exclude, let handle = gate else { return }
        queue.async { [weak self] in
            var buffer = [UInt8](repeating: 0, count: deliver == nil ? 0 : FuzeEngine.maximumPacketBytes)
            func drain() {
                guard let deliver = deliver else { return }
                while let packet = FuzeEngine.splitTake(handle, buffer: &buffer) { deliver(packet) }
            }
            while let addresses = FuzeEngine.splitNext(handle) {
                if !addresses.isEmpty {
                    let batch = DispatchGroup()
                    DispatchQueue.global(qos: .userInitiated).async(group: batch) { [weak self] in
                        let result = self?.route(addresses, context: context, handle: handle, apply: apply) ?? .failed
                        FuzeEngine.splitDone(handle, result: result)
                    }
                    // The settings can take longer than an answer may wait.
                    while batch.wait(timeout: .now() + .milliseconds(50)) == .timedOut { drain() }
                }
                drain()
            }
        }
    }

    // MARK: Routes

    /// Learns addresses and applies the settings that route them.
    private func route(_ addresses: [String], context: Context, handle: Int32,
                       apply: () -> Bool) -> FuzeEngine.SplitResult {
        guard let added = learn(addresses, context: context, handle: handle) else { return .failed }
        if added.isEmpty { return .unchanged }
        func announce() {
            for host in added { FuzeEngine.splitRoute(handle, address: host.addressText) }
        }
        if context.policy.mode == .include {
            // Before the settings: the gate leaves the packets of a real
            // address alone when the provider routes it.
            announce()
            return apply() ? .routed : .failed
        }
        if apply() {
            // After them: the gate no longer asks for these addresses.
            announce()
            return .routed
        }
        // Not in force: the next answer brings them again.
        lock.lock()
        if gateHandle == handle { learned.removeAll { added.contains($0) } }
        lock.unlock()
        return .failed
    }
}

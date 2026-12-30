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
//    settings with its addresses. macOS can reset connections each time, also
//    those of other applications, so the gate groups and spaces these
//    batches, an address outside the tunnel already asks for none, and the
//    next tunnel of the session starts with the routes of the previous one.
//    Beyond 1024 routes, the gate tells which ones leave. A name whose
//    addresses get no route stays in the VPN.
//
// The listed names themselves are also resolved here, when the tunnel is up:
// their addresses get a route for the applications that do not ask the
// system's resolver (their own encrypted DNS). The names are asked to the
// profile's VPN resolvers through the tunnel: the provider's sockets cannot
// enter it, so the question goes through the engine or the OpenVPN packet
// bridge. A question without an answer goes to the next resolver, and in
// include mode it is asked again while the tunnel runs.
//
// Limitations (documented): for an application with its own encrypted DNS,
// only the listed names are covered, at the addresses they had when they were
// resolved; a routed address shared with other names (CDNs) is steered
// for them too (any excluded address, and in include mode those of the listed
// names themselves); included names have no IPv6 address; through the tunnel,
// a truncated answer to the provider is not retried over TCP and no EDNS0 is
// sent.

import Foundation
import os

final class SplitDomainRoutes {
    /// Addresses of one listed name and family.
    static let maximumPerAnswer = 32
    /// The limit of the gate too (splitMaxRouted).
    static let maximumTotal = 1024
    /// Routes the next tunnel of the session starts with, at most.
    static let maximumKept = 512
    /// Questions asked at the same time, at most.
    static let maximumWorkers = 8
    /// Longest wait of the first exchange of a question, then of the others:
    /// a lost packet must leave time for them.
    static let firstAttemptMs: UInt64 = 1000
    static let nextAttemptMs: UInt64 = 2000
    static let maximumAttempts = 4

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
        /// deadline; called by `maximumWorkers` threads at the same time.
        var exchange: (_ resolver: String, _ query: [UInt8], _ deadline: UInt64) -> [UInt8]?
        /// A cancelled connection: checked before each question and exchange.
        var cancelled: () -> Bool = { false }
        /// Same monotonic time base for the round and its DNS exchanges.
        var nowMs: () -> UInt64 = MonotonicClock.nowMs
    }

    /// What the learned addresses depend on.
    private struct Scope: Equatable {
        var policy: SplitTunnelPolicy
        var resolvers: [String]
    }

    /// Serial: the loop of a closed gate ends before the next one starts.
    private let queue = DispatchQueue(label: "com.fuzevpn.app.tunnel.domains", qos: .userInitiated)
    private let lock = NSLock()
    /// The oldest first. Kept without a gate for the next tunnel of `scope`.
    private var learned: [IpPrefix] = []
    private var scope: Scope?
    /// The engine's gate, -1 when the tunnel has no domains.
    private var gateHandle: Int32 = -1
    /// The listed names of the current tunnel without a usable answer.
    private var unanswered: [Question] = []
    /// Milliseconds before they are asked again, then after each time; the
    /// last delay repeats.
    var laterDelaysMs = [5_000, 15_000, 60_000, 300_000]

    /// Learned host prefixes of the current tunnel.
    var prefixes: [IpPrefix] {
        lock.lock()
        defer { lock.unlock() }
        return gateHandle >= 0 ? learned : []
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
        let next = Scope(policy: split, resolvers: resolvers)
        lock.lock()
        // An include tunnel routes nothing more until its names are resolved.
        let kept = split.mode == .exclude && scope == next ? Array(learned.suffix(SplitDomainRoutes.maximumKept)) : []
        learned = kept
        scope = next
        unanswered = []
        gateHandle = handle
        lock.unlock()
        // The first settings of the tunnel carry them.
        for host in kept { FuzeEngine.splitRoute(handle, address: host.addressText) }
        return true
    }

    /// Forgets the addresses of the previous tunnels: the session ends.
    func forget() {
        lock.lock()
        defer { lock.unlock() }
        guard gateHandle < 0 else { return }
        learned = []
        scope = nil
    }

    /// Closes the gate: the tunnel has no learned address any more.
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
        lock.unlock()
        if handle >= 0 { FuzeEngine.splitClose(handle) }
    }

    /// Whether an address of a domain needs a route of its own: it may be
    /// steered, and the settings of the tunnel do not steer it already.
    static func steerable(_ address: IpPrefix, context: Context) -> Bool {
        guard address.isAllowedSplitTunnelPrefix, !address.isNonUnicastOrLocal else { return false }
        if context.ipv4Only && address.ipv6 { return false }
        let host = address.host
        func isIn(_ prefixes: [IpPrefix]) -> Bool { prefixes.contains { $0.contains(host) } }
        if isIn(context.policy.prefixes) { return false }
        if context.policy.mode == .include {
            return !isIn(IpPrefix.hostPrefixes(context.endpointHosts)) && !isIn(IpPrefix.localNetworkPrefixes)
        }
        if context.policy.allowLan && isIn(IpPrefix.localNetworkPrefixes) { return false }
        return !isIn(IpPrefix.hostPrefixes(context.vpnDns))
    }

    /// The learned addresses after a batch.
    struct Change: Equatable {
        var learned: [IpPrefix]
        var added: [IpPrefix] = []
        /// Some address got no room.
        var full = false
    }

    /// The gate offers replacement candidates in order, oldest first. Only
    /// the new steerable addresses need room. Calling splitRoute for exactly
    /// those added lets the gate retire the same prefix of the candidates.
    static func change(_ learned: [IpPrefix], adding texts: [String], dropping dropped: [String],
                       context: Context) -> Change {
        let current = Set(learned)
        var seen = current
        var added: [IpPrefix] = []
        for text in texts {
            guard let host = IpPrefix.parseHost(text), steerable(host, context: context),
                  seen.insert(host).inserted else { continue }
            added.append(host)
        }
        let excess = learned.count + added.count - maximumTotal
        var leaving = Set<IpPrefix>()
        for text in dropped {
            guard leaving.count < excess else { break }
            guard let host = IpPrefix.parseHost(text), current.contains(host),
                  leaving.insert(host).inserted else { break }
        }
        let kept = learned.filter { !leaving.contains($0) }
        let accepted = Array(added.prefix(max(0, maximumTotal - kept.count)))
        return Change(learned: kept + accepted, added: accepted, full: accepted.count < added.count)
    }

    // MARK: Listed names

    /// Asks the domains of `context` before `deadline` (monotonic ms), and
    /// merges the result. When the set grew, `apply` applies the settings of
    /// the tunnel with `prefixes` and waits; false when they are not in force.
    /// `settle`: the settings in force are not the final ones, and `apply`
    /// runs whatever was learned. Nothing is merged nor applied once
    /// `context.cancelled()` holds. Returns whether the settings that `apply`
    /// had to apply are in force.
    @discardableResult
    func resolve(_ context: Context, deadline: UInt64, settle: Bool = false, apply: () -> Bool) -> Bool {
        guard SplitDomainRoutes.needsGate(context.policy), let handle = gate else { return !settle }
        let families = context.ipv4Only ? [false] : [false, true]
        let questions: [Question] = families.flatMap { ipv6 in
            context.policy.domains.map { Question(name: $0, ipv6: ipv6) }
        }
        switch ask(questions, context: context, handle: handle, deadline: deadline, apply: apply) {
        case .routed: return true
        case .unchanged: return !settle || apply()
        case .failed: return false
        }
    }

    /// One listed name and address family.
    private struct Question {
        var name: String
        var ipv6: Bool
        var attempts = 0
        /// Index of the resolver to ask, nil: the one that answers the others.
        var server: Int?
    }

    /// Asks `questions`, routes the addresses, and keeps the questions that
    /// got no usable answer. Failed once cancelled.
    @discardableResult
    private func ask(_ questions: [Question], context: Context, handle: Int32, deadline: UInt64,
                     apply: () -> Bool) -> FuzeEngine.SplitResult {
        let servers = context.vpnDns.filter { text in
            guard let host = IpPrefix.parseHost(text) else { return false }
            return !(context.ipv4Only && host.ipv6)
        }
        let round = Round(questions, servers: servers.count)
        let work: @Sendable () -> Void = {
            while context.nowMs() < deadline, !context.cancelled(), let turn = round.next() {
                var addresses: [BootstrapDNS.Address] = []
                var attempted = false
                let answered = BootstrapDNS.lookUpFamily(
                    host: turn.question.name, ipv6: turn.question.ipv6, publicOnly: false, deadline: deadline,
                    maximumAddresses: SplitDomainRoutes.maximumPerAnswer,
                    attemptMs: turn.question.attempts == 1 ? SplitDomainRoutes.firstAttemptMs
                        : SplitDomainRoutes.nextAttemptMs,
                    nowMs: context.nowMs,
                    exchange: { message, tcp, attemptDeadline -> [UInt8]? in
                        // UDP only: a truncated answer is not retried over TCP.
                        if tcp || context.cancelled() || context.nowMs() >= attemptDeadline { return nil }
                        attempted = true
                        return context.exchange(servers[turn.server], message, attemptDeadline)
                    }, addresses: &addresses)
                if answered {
                    round.answered(turn, addresses: addresses.map { $0.text })
                } else {
                    round.silent(turn, attempted: attempted)
                }
            }
        }
        let group = DispatchGroup()
        for _ in 1..<max(1, min(SplitDomainRoutes.maximumWorkers, questions.count)) {
            DispatchQueue.global(qos: .utility).async(group: group, execute: work)
        }
        work()
        // Every worker ends by the deadline: each exchange is bounded by it.
        group.wait()
        if context.cancelled() { return .failed }
        let result = route(round.addresses, dropping: [], context: context, handle: handle, apply: apply)
        let remaining = round.remaining(retryAnswered: result == .failed)
        if !remaining.isEmpty {
            TunnelLog.provider.error("provider split_names_unanswered \(remaining.count, privacy: .public)")
        }
        lock.lock()
        if gateHandle == handle { unanswered = remaining }
        lock.unlock()
        return result
    }

    /// The questions of one round, shared by its workers. One that gets no
    /// usable answer goes to the next resolver, after the others.
    private final class Round {
        struct Turn {
            var question: Question
            var server: Int
            /// The answers received before it.
            var answers: Int
        }

        private let lock = NSLock()
        private let servers: Int
        private var waiting: [Question]
        private var unanswered: [Question] = []
        private var completed: [Question] = []
        private var found: [String] = []
        /// The resolver of the questions not asked yet.
        private var server = 0

        init(_ questions: [Question], servers: Int) {
            waiting = questions
            self.servers = servers
        }

        func next() -> Turn? {
            lock.lock()
            defer { lock.unlock() }
            guard servers > 0, !waiting.isEmpty else { return nil }
            var question = waiting.removeFirst()
            let selected = (question.server ?? server) % servers
            question.server = selected
            question.attempts += 1
            return Turn(question: question, server: selected, answers: completed.count)
        }

        func answered(_ turn: Turn, addresses: [String]) {
            lock.lock()
            defer { lock.unlock() }
            completed.append(turn.question)
            found += addresses
        }

        func silent(_ turn: Turn, attempted: Bool) {
            lock.lock()
            defer { lock.unlock() }
            // The deadline can fall between taking a turn and sending it.
            guard attempted else {
                unanswered.append(turn.question)
                return
            }
            let next = (turn.server + 1) % servers
            // Nothing was answered meanwhile: not only this reply was lost.
            if turn.server == server && turn.answers == completed.count { server = next }
            var question = turn.question
            question.server = next
            if question.attempts < SplitDomainRoutes.maximumAttempts {
                waiting.append(question)
            } else {
                unanswered.append(question)
            }
        }

        var addresses: [String] {
            lock.lock()
            defer { lock.unlock() }
            return found
        }

        /// A new round has a fresh attempt budget. Each question keeps the
        /// next server to try, or the one that answered if its route failed.
        func remaining(retryAnswered: Bool) -> [Question] {
            lock.lock()
            defer { lock.unlock() }
            var pending = waiting + unanswered
            if retryAnswered { pending += completed }
            for index in pending.indices { pending[index].attempts = 0 }
            return pending
        }
    }

    /// Include mode: a listed name without an answer has no route, and the
    /// applications that do not ask the system's resolver reach it outside the
    /// tunnel. It is asked again until it is answered or `clear`. (In exclude
    /// mode, a name without a route stays in the VPN.)
    private func askLater(_ context: Context, handle: Int32, after delays: ArraySlice<Int>,
                          apply: @escaping () -> Bool) {
        lock.lock()
        let questions = gateHandle == handle ? unanswered : []
        lock.unlock()
        guard let delay = delays.first, !questions.isEmpty else { return }
        queue.asyncAfter(deadline: .now() + .milliseconds(delay)) { [weak self] in
            guard let self = self, self.gate == handle else { return }
            var asking = context
            asking.cancelled = { [weak self] in context.cancelled() || self?.gate != handle }
            self.ask(questions, context: asking, handle: handle,
                     deadline: context.nowMs() + DirectResolver.lookupBudgetMs, apply: apply)
            self.askLater(context, handle: handle, after: delays.count > 1 ? delays.dropFirst() : delays, apply: apply)
        }
    }

    // MARK: While the tunnel runs

    /// Exclude mode: routes the addresses the gate finds in the answers, from
    /// now until `clear`. Include mode: asks the unanswered names again.
    /// `apply` applies the settings of the tunnel with
    /// `prefixes` and waits; false when they are not in force. `deliver`
    /// receives the answers of a tunnel whose packets the engine does not
    /// carry (OpenVPN), also while `apply` runs on another queue.
    func follow(_ context: Context, apply: @escaping () -> Bool, deliver: ((Data) -> Void)? = nil) {
        guard let handle = gate else { return }
        guard context.policy.mode == .exclude else {
            askLater(context, handle: handle, after: laterDelaysMs[...], apply: apply)
            return
        }
        queue.async { [weak self] in
            var buffer = [UInt8](repeating: 0, count: deliver == nil ? 0 : FuzeEngine.maximumPacketBytes)
            func drain() {
                guard let deliver = deliver else { return }
                while let packet = FuzeEngine.splitTake(handle, buffer: &buffer) { deliver(packet) }
            }
            while let batch = FuzeEngine.splitNext(handle) {
                if !batch.added.isEmpty {
                    let applying = DispatchGroup()
                    DispatchQueue.global(qos: .userInitiated).async(group: applying) { [weak self] in
                        let result = self?.route(batch.added, dropping: batch.dropped, context: context,
                                                 handle: handle, apply: apply) ?? .failed
                        FuzeEngine.splitDone(handle, result: result)
                    }
                    // The settings can take longer than an answer may wait.
                    while applying.wait(timeout: .now() + .milliseconds(50)) == .timedOut { drain() }
                }
                drain()
            }
        }
    }

    // MARK: Routes

    /// Learns addresses in the place of `dropped`, and applies the settings
    /// that route them. Failed when the tunnel of `handle` is over.
    private func route(_ addresses: [String], dropping dropped: [String], context: Context, handle: Int32,
                       apply: () -> Bool) -> FuzeEngine.SplitResult {
        lock.lock()
        guard gateHandle == handle else {
            lock.unlock()
            return .failed
        }
        let previous = learned
        let change = SplitDomainRoutes.change(previous, adding: addresses, dropping: dropped, context: context)
        learned = change.learned
        lock.unlock()
        if change.added.isEmpty { return change.full ? .failed : .unchanged }
        func announce() -> Bool {
            change.added.allSatisfy { FuzeEngine.splitRoute(handle, address: $0.addressText) }
        }
        // Before the settings in include mode: the gate leaves the packets of
        // a real address alone when the provider routes it. After them in
        // exclude mode: the gate no longer asks for these addresses.
        let include = context.policy.mode == .include
        let applied = (!include || announce()) && apply()
        if include {
            // Return every reservation after a failure, even a partial
            // announcement. A retry may discover different addresses.
            FuzeEngine.splitDone(handle, result: applied ? .routed : .failed)
        } else if applied {
            _ = announce()
        }
        if applied { return .routed }
        // Not in force: the next answer or question brings them again.
        lock.lock()
        if gateHandle == handle { learned = previous }
        lock.unlock()
        return .failed
    }
}

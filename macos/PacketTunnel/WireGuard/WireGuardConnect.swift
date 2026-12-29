// SPDX-License-Identifier: MPL-2.0
//
// Connect state machines of the WireGuard family, ported from the Windows
// ConnectTunnel, PrepareWireGuardEndpoints, TryWireGuardEndpoints,
// WaitForWireGuardTraffic, StartStealthTransport and ConnectAmneziaWg with
// the same constants (go-engine spec 10, wireguard-channel spec 14.9).
//
// Every failure after the commit point (the previous engines are stopped)
// stops what was started and returns the session to standby with the new
// protection options, so a failed or cancelled connect never opens a leak.

import Darwin
import Foundation
import os

/// One uptime clock for both processes. Time spent in the provider queue
/// consumes the attempt budget. A restore without a caller starts a new one.
struct WireGuardDeadlines {
    let attempts: UInt64
    let finalSettings: UInt64
    let cleanup: UInt64

    init(replyBy: UInt64?, now: UInt64 = MonotonicClock.nowMs()) {
        let reply = min(replyBy ?? UInt64.max, now + TunnelIPC.wireGuardReplyMs)
        func beforeReply(_ reserve: UInt64) -> UInt64 { reply - min(reply, reserve) }
        cleanup = beforeReply(5_000)
        finalSettings = beforeReply(TunnelIPC.wireGuardSettingsMs + 5_000)
        attempts = beforeReply(TunnelIPC.wireGuardReplyMs - TunnelIPC.wireGuardAttemptsMs)
    }

    struct Candidate {
        let budget: UInt64
        let deadline: UInt64

        /// Both the handshake and traffic waits share this absolute limit.
        func wait(windowMs: UInt64, solicit: () -> Void, read: () -> Bool, running: () -> Bool,
                  nowMs: () -> UInt64 = MonotonicClock.nowMs, pause: (UInt64) -> Void) -> Bool {
            let until = min(nowMs() + windowMs, deadline)
            var nextProbe: UInt64 = 0
            while running() {
                let current = nowMs()
                if current >= until { return false }
                if current >= nextProbe {
                    solicit()
                    nextProbe = current + WireGuardController.solicitPeriodMs
                }
                let ready = read()
                let afterRead = nowMs()
                if afterRead >= until { return false }
                if ready { return running() }
                if !running() { return false }
                pause(min(WireGuardController.pollMs, until - afterRead))
            }
            return false
        }
    }

    /// Redistribute time saved by an earlier candidate over all those left.
    func candidate(now: UInt64, remaining: Int) -> Candidate? {
        guard remaining > 0, now < attempts else { return nil }
        let budget = (attempts - now) / UInt64(remaining)
        return budget > 0 ? Candidate(budget: budget, deadline: now + budget) : nil
    }

    static func settingsWait(until deadline: UInt64, now: UInt64 = MonotonicClock.nowMs()) -> TimeInterval {
        let remaining = deadline - min(deadline, now)
        return TimeInterval(min(TunnelIPC.wireGuardSettingsMs, remaining)) / 1000
    }
}

/// Identity of the engine that passed the initial connection checks. A
/// stopped engine can still answer status with the counters of its last read.
struct WireGuardStartup {
    let handle: Int32
    let generation: UInt64

    func accepts(_ sample: EngineStatus, currentHandle: Int32, currentGeneration: UInt64,
                 now: UInt64, deadline: UInt64, cancelled: Bool) -> Bool {
        !cancelled && now < deadline && handle >= 0 && currentHandle == handle && currentGeneration == generation &&
            sample.stoppedCode == FuzeCode.ok && sample.handshake != 0
    }

    /// Validate first, then arbitrate with concurrent cancellation while
    /// the controller still owns this engine. Only the winner can publish.
    func commit(_ sample: EngineStatus, currentHandle: Int32, currentGeneration: UInt64,
                now: UInt64, deadline: UInt64, cancelled: Bool, finish: () -> Bool) -> WireGuardFailure {
        guard accepts(sample, currentHandle: currentHandle, currentGeneration: currentGeneration,
                      now: now, deadline: deadline, cancelled: cancelled) else {
            return cancelled ? .connectionCancelled : .serviceFailure
        }
        return finish() ? .none : .connectionCancelled
    }

    /// Go binds the proof to this handle and link, rearming the probe if
    /// the utun goes down during startup. The first status sample can
    /// already include its successful round trip.
    static func amneziaProof(_ sample: EngineStatus) -> Bool {
        sample.probePassed && sample.rxBytes > 0 && sample.txBytes > 0
    }
}

/// A wake can renew the handshake while data is awaited. Compare the
/// number of decrypted IP packets within one handshake. Raw RX also
/// includes handshake responses and empty keepalives.
struct WireGuardInitialTraffic {
    var baseline: WireGuardPeerStats

    mutating func hasResponse(_ sample: WireGuardPeerStats) -> Bool {
        if !sample.sameHandshake(as: baseline) || sample.receivedIPPackets < baseline.receivedIPPackets {
            baseline = sample
            return false
        }
        return sample.handshake != 0 && sample.receivedIPPackets > baseline.receivedIPPackets
    }
}

/// The first valid packet belongs to a particular handshake, even if a link
/// cycle during DNS resolution leaves the handle and generation unchanged.
struct WireGuardConnectedCandidate {
    let startup: WireGuardStartup
    let proof: WireGuardPeerStats

    func finalSample(deadline: UInt64, read: () -> EngineStatus?, solicit: () -> Void,
                     running: () -> Bool, nowMs: () -> UInt64 = MonotonicClock.nowMs,
                     pause: (UInt64) -> Void) -> EngineStatus? {
        guard running(), nowMs() < deadline, let first = read(), first.stoppedCode == FuzeCode.ok else { return nil }
        let current = WireGuardPeerStats(first)
        if current.handshake != 0, current.sameHandshake(as: proof),
           current.receivedIPPackets >= proof.receivedIPPackets { return first }

        // The socket might still be reopening, or a fresh handshake might
        // already be visible. Require new traffic under one valid handshake.
        let now = nowMs()
        guard now < deadline else { return nil }
        let slot = WireGuardDeadlines.Candidate(budget: deadline - now, deadline: deadline)
        var traffic = WireGuardInitialTraffic(baseline: current)
        var last: EngineStatus?
        var stopped = false
        let answered = slot.wait(windowMs: WireGuardController.initialTrafficWindowMs, solicit: solicit, read: {
            guard let sample = read(), sample.stoppedCode == FuzeCode.ok else {
                stopped = true
                return false
            }
            last = sample
            return traffic.hasResponse(WireGuardPeerStats(sample))
        }, running: { !stopped && running() }, nowMs: nowMs, pause: pause)
        return answered ? last : nil
    }
}

extension WireGuardController {
    static let amneziaWgBudgetMs: UInt64 = 60_000
    static let handshakeWindowMs: UInt64 = 8_000
    static let initialTrafficWindowMs: UInt64 = 15_000
    static let pollMs: UInt64 = 100
    static let solicitPeriodMs: UInt64 = 1_000
    static let stealthReadyMs: UInt64 = 5_000
    static let stealthPollMs: UInt64 = 25
    static let plainKeepaliveSeconds: Int64 = 25

    private enum AttemptOutcome {
        case connected
        case retry
        case failed
    }

    /// Latest engine sample of a connect wait.
    private final class PeerObservation {
        var stats = WireGuardPeerStats()
        var reads: UInt64 = 0
        var stopped = false
    }

    /// Result slot of the Stealth relay start, which runs off the work queue.
    private final class StealthStart {
        let semaphore = DispatchSemaphore(value: 0)
        let lock = NSLock()
        var code: Int32 = FuzeCode.network
        var port: UInt16 = 0
        var done = false
        var abandoned = false
    }

    private var cancellation: ConnectCancellation { services.cancellation }

    private static func unixSeconds() -> UInt64 {
        UInt64(max(0, Date().timeIntervalSince1970))
    }

    // MARK: Requests

    func connect(_ request: TunnelRequest, stealth: Bool) -> TunnelReply {
        let invalid = TunnelReply.failure(request.id, WireGuardFailure.invalidConfiguration.error())
        guard let arguments = ArgumentMap(request.args) else { return invalid }
        let attempt = stealth ? StealthAttempt.decode(arguments) : nil
        guard !stealth || attempt != nil, var configuration = WireGuardConfiguration.decode(arguments) else {
            return invalid
        }
        configuration.stealth = stealth
        guard var secret = SecretKey.wireGuard(request.secret), let binding = secret.binding else {
            return .failure(request.id, WireGuardFailure.keyUnavailable.error())
        }
        defer { secret.wipe() }
        if let attempt = attempt, attempt.account != binding.account || attempt.clientPublicKey != binding.publicKey {
            return .failure(request.id, WireGuardFailure.keyUnavailable.error())
        }
        let failure = runTunnel(configuration, secret: secret, stealth: attempt, replyBy: request.wireGuardDeadlineMs)
        if failure != .none { return .failure(request.id, failure.error()) }
        // Included ranges of a family the tunnel does not carry are reported:
        // their routes enter the tunnel, which drops their traffic
        // (RoutePlanner.tunnelPlan).
        return .success(request.id, configuration.protection.split.connectReply(fullTunnel: configuration.fullTunnel))
    }

    func connectAmneziaWg(_ request: TunnelRequest) -> TunnelReply {
        guard let arguments = ArgumentMap(request.args),
              let configuration = AmneziaWgConfiguration.decode(arguments) else {
            return .failure(request.id, WireGuardFailure.invalidConfiguration.error())
        }
        guard var secret = SecretKey.amneziaWg(request.secret, account: configuration.account),
              let binding = secret.binding else {
            return .failure(request.id, WireGuardFailure.keyUnavailable.error())
        }
        defer { secret.wipe() }
        let failure = runAmneziaWg(configuration, ipv4Only: configuration.protection.ipv4Only, secret: secret,
                                   replyBy: request.wireGuardDeadlineMs)
        if failure != .none { return .failure(request.id, failure.error(amneziaWg: true)) }
        lock.lock()
        amneziaWgCache = AmneziaWgCache(configuration: configuration, binding: binding)
        lock.unlock()
        return .success(request.id)
    }

    /// Reconnect from the in-memory caches (WT reconnect): AmneziaWG first,
    /// then WireGuard; `false` when no binding matches. The protection is
    /// the session's (SessionProtection.resumed), not the cached one.
    func reconnect(_ request: TunnelRequest) -> TunnelReply {
        let protection = services.options.current.resumed(by: ArgumentMap(request.args))
        let secretMap = request.secret?.objectValue
        let user = IdentityBinding(secretMap?["binding"])?.user ?? ""

        // 1. AmneziaWG: in-memory cache, or the application's saved profile
        //    when the session belongs to AmneziaWG.
        lock.lock()
        var cache = amneziaWgCache
        lock.unlock()
        let profile = secretMap?["amneziaWgProfile"]?.objectValue
        if cache == nil, services.sessionOwner() == .amneziawg, let profile = profile,
           let profileArguments = ArgumentMap(profile["args"]),
           let configuration = AmneziaWgConfiguration.decode(profileArguments),
           ServerAuthorization.authorize(configuration.authorizationRequest,
                                         policy: ServerAuthorization.productionPolicy()).rejection == .none,
           let key = profile["privateKey"]?.stringValue,
           let publicKey = KeyMaterial.publicKey(forPrivateKey: key), KeyMaterial.isAmneziaWgKey(key) {
            cache = AmneziaWgCache(configuration: configuration,
                                   binding: IdentityBinding(user: user, account: configuration.account,
                                                            publicKey: publicKey))
        }
        if var cached = cache {
            // The identity must still exist and match the cached profile.
            let account = cached.configuration.account
            let profileAccount = profile.flatMap { ArgumentMap($0["args"])?.string("accountId") }
            guard var key = profile.flatMap({ SecretKey.amneziaWg($0["privateKey"], account: account) }),
                  let derived = key.binding,
                  profileAccount == account,
                  derived.account == cached.binding.account, derived.publicKey == cached.binding.publicKey,
                  cached.binding.user.isEmpty || user.isEmpty || cached.binding.user == user else {
                lock.lock()
                amneziaWgCache = nil
                lock.unlock()
                return .success(request.id, .bool(false))
            }
            defer { key.wipe() }
            cached.configuration.protection = protection
            // AmneziaWG has no split tunnel.
            cached.configuration.protection.split = SplitTunnelPolicy()
            let failure = runAmneziaWg(cached.configuration, ipv4Only: protection.ipv4Only, secret: key,
                                       replyBy: request.wireGuardDeadlineMs)
            if failure != .none { return .failure(request.id, failure.error(amneziaWg: true)) }
            lock.lock()
            amneziaWgCache = cached
            reconnectCount += 1
            lock.unlock()
            return .success(request.id, .bool(true))
        }

        // 2. WireGuard: in-memory cache with the same binding.
        lock.lock()
        let wireGuardCache = reconnectCache
        lock.unlock()
        guard var cached = wireGuardCache, var secret = SecretKey.wireGuard(request.secret),
              let binding = secret.binding, cached.binding.matches(binding) else {
            lock.lock()
            reconnectCache = nil
            lock.unlock()
            return .success(request.id, .bool(false))
        }
        defer { secret.wipe() }
        cached.configuration.protection = protection
        let failure = runTunnel(cached.configuration, secret: secret, stealth: nil,
                                replyBy: request.wireGuardDeadlineMs)
        if failure != .none { return .failure(request.id, failure.error()) }
        lock.lock()
        reconnectCount += 1
        lock.unlock()
        return .success(request.id, .bool(true))
    }

    // MARK: Plain WireGuard and Stealth

    /// ConnectTunnel, then the failure cleanup when the attempt committed.
    private func runTunnel(_ configuration: WireGuardConfiguration, secret: SecretKey,
                           stealth: StealthAttempt?, replyBy: UInt64?) -> WireGuardFailure {
        let deadlines = WireGuardDeadlines(replyBy: replyBy)
        guard MonotonicClock.nowMs() < deadlines.attempts else { return .serviceFailure }
        var committed = false
        var failure = connectTunnel(configuration, secret: secret, stealth: stealth,
                                    deadlines: deadlines, committed: &committed)
        if failure != .none && committed {
            failure = cleanUpFailedConnect(failure, deadline: deadlines.cleanup)
        }
        return failure
    }

    private func cleanUpFailedConnect(_ failure: WireGuardFailure, deadline: UInt64) -> WireGuardFailure {
        stopEngines()
        services.domainRoutes.clear()
        host.updatePeerHealth(nil)
        lock.lock()
        diagnosticPhase = "unknown"
        lock.unlock()
        // The protection prepared for the attempt is kept (G-8: without the
        // kill switch the application then stops the session).
        host.updateSession(owner: services.sessionOwner(), phase: .standby, engineRunning: false)
        if let error = enterStandbyAndWait(deadline: deadline) {
            return .networkProtectionFailure(osError: WireGuardController.osError(of: error))
        }
        return failure
    }

    private func connectTunnel(_ configuration: WireGuardConfiguration, secret: SecretKey,
                               stealth: StealthAttempt?, deadlines: WireGuardDeadlines,
                               committed: inout Bool) -> WireGuardFailure {
        let connectionDeadline = deadlines.attempts
        guard configuration.isValid,
              let endpoint = WireGuardEndpoint.parse(configuration.endpoint),
              let ipv4Address = IpPrefix.parseInterfaceAddress(configuration.address) else {
            return .invalidConfiguration
        }
        let protection = configuration.protection
        let effectiveDns = configuration.effectiveDns
        if protection.ipv4Only {
            if effectiveDns.isEmpty { return .ipv4Unavailable }
            if let stealth = stealth, stealth.transport.address.contains(":") { return .stealthTransportFailure }
        }
        if stealth != nil && !isStealthAvailable { return .runtimeUnavailable }
        let owner: TunnelOwner = stealth != nil ? .stealth : .wireguard

        // Commit: take the session from every other engine, then arm the
        // standby protection of the new options.
        if cancellation.isRequested { return .connectionCancelled }
        let previous = services.isOpenVpnRunning() ? TunnelOwner.openvpn : services.sessionOwner()
        if let error = EngineHandoff.prepare(
            from: previous, to: owner, publish: host.updateSession,
            stop: {
                if previous == .openvpn && !services.stopOpenVpn() { return false }
                stopEngines()
                services.domainRoutes.clear()
                return true
            }, configure: {
                committed = true
                lock.lock()
                amneziaWgCache = nil
                if stealth != nil { reconnectCache = nil }
                diagnosticPhase = "tunnel_start"
                cleanupState = "not_requested"
                lock.unlock()
                services.options.current = protection
            }, armStandby: { enterStandbyAndWait(deadline: connectionDeadline) }
        ) {
            if error.code == "tunnel_active" { return .tunnelActive }
            return .networkProtectionFailure(osError: WireGuardController.osError(of: error))
        }
        if cancellation.isRequested { return .connectionCancelled }

        // Endpoint candidates (PrepareWireGuardEndpoints) or the Stealth relay.
        var candidates: [String] = []
        var endpointHosts: [String] = []
        if let stealth = stealth {
            var transport = stealth.transport
            endpointHosts = [transport.address]
            if let address = nat64Addresses(of: transport.address, ipv4Only: protection.ipv4Only,
                                            deadline: connectionDeadline).first {
                transport.address = address
                endpointHosts.append(address)
            }
            switch startStealthRelay(transport, endpoint: configuration.endpoint, deadline: connectionDeadline) {
            case .failure(let failure):
                return failure
            case .success(let started):
                lock.lock()
                stealthHandle = started.handle
                activeKind = owner
                lock.unlock()
                // A path change during the start found no relay to update.
                repinRelay(logged: false)
                candidates = ["127.0.0.1:\(started.port)"]
            }
        } else if endpoint.numeric {
            if protection.ipv4Only && endpoint.ipv6 { return .ipv4Unavailable }
            candidates = nat64Addresses(of: endpoint.host, ipv4Only: protection.ipv4Only, deadline: connectionDeadline)
                .map { "[\($0)]:" + endpoint.port }
            candidates.append(configuration.endpoint)
        } else {
            // The bounded (6 s) lookup is not started for a cancelled connect.
            if cancellation.isRequested { return .connectionCancelled }
            let addresses = services.resolver.resolveEndpoint(host: endpoint.host, ipv4Only: protection.ipv4Only,
                                                              connectionDeadline: connectionDeadline)
            if cancellation.isRequested { return .connectionCancelled }
            guard let resolved = addresses, !resolved.isEmpty, resolved.count <= BootstrapDNS.maximumAddresses else {
                return .endpointResolutionFailure
            }
            for address in resolved {
                guard let ipv6 = WireGuardEndpoint.numericHostFamily(address) else { return .endpointResolutionFailure }
                if protection.ipv4Only && ipv6 { continue }
                let candidate = (ipv6 ? "[\(address)]" : address) + ":" + endpoint.port
                if !candidates.contains(candidate) { candidates.append(candidate) }
            }
            if candidates.isEmpty { return .ipv4Unavailable }
        }

        // Split-tunnel domains: the engine's gate watches the answers of the
        // VPN resolvers from the first packet on, for every candidate.
        if !services.domainRoutes.open(protection.split, resolvers: effectiveDns) {
            return .splitDomainsFailure
        }
        // The listed names are asked to the VPN resolvers through the tunnel
        // once it is up: the provider's own sockets cannot enter it, so each
        // question goes through the engine of the current handle.
        if stealth == nil { endpointHosts = candidates.compactMap { WireGuardEndpoint.parse($0)?.host } }
        let domainContext = SplitDomainRoutes.Context(
            policy: protection.split, ipv4Only: protection.ipv4Only, vpnDns: effectiveDns,
            endpointHosts: endpointHosts,
            exchange: { [weak self] resolver, query, deadline -> [UInt8]? in
                guard let self = self else { return nil }
                self.lock.lock()
                let handle = self.tunnelHandle
                self.lock.unlock()
                guard handle >= 0 else { return nil }
                return FuzeEngine.dnsExchange(handle, resolver: resolver, query: query, deadline: deadline)
            })

        // Tunnel settings, once for every candidate. Applying them stops the
        // standby drain before the engine takes the utun.
        let ipv6Address = configuration.carriesIpv6 ? IpPrefix.parseInterfaceAddress(configuration.addresses[1]) : nil
        // The packets of Stealth only cross the loopback interface.
        let addressing = TunnelAddressing(
            ipv4: ipv4Address, ipv6: ipv6Address, dns: effectiveDns,
            mtu: stealth != nil ? RoutePlanner.wireGuardMtu
                : RoutePlanner.plainWireGuardMtu(interfaceMtu: fz_interface_mtu(host.physicalInterfaceIndex())))
        let plan = RoutePlanner.tunnelPlan(protection, addressing: addressing,
                                           learned: services.domainRoutes.prefixes, connecting: true)
        host.updateSession(owner: owner, phase: .connecting, engineRunning: false)
        lock.lock()
        diagnosticPhase = "addresses_apply"
        lock.unlock()
        if cancellation.isRequested { return .connectionCancelled }
        if let code = applySettingsAndWait(plan, deadline: connectionDeadline) {
            return .networkProtectionFailure(osError: code)
        }
        guard let descriptor = host.utunFileDescriptor() else { return .serviceFailure }

        // The two waits of a candidate share its own part of the budget.
        let keepalive = stealth.map { Int64($0.transport.persistentKeepalive) } ?? WireGuardController.plainKeepaliveSeconds
        var failure: WireGuardFailure = .none
        lock.lock()
        diagnosticPhase = "handshake"
        lock.unlock()
        var connected: WireGuardConnectedCandidate?
        for (index, candidate) in candidates.enumerated() {
            let started = MonotonicClock.nowMs()
            guard let slot = deadlines.candidate(now: started, remaining: candidates.count - index) else { break }
            let outcome = attemptCandidate(
                candidate, index: index, count: candidates.count, slot: slot, descriptor: descriptor,
                configuration: configuration, effectiveDns: effectiveDns, keepalive: keepalive,
                secret: secret, owner: owner, failure: &failure, connected: &connected)
            if outcome == .connected {
                break
            }
            if outcome == .failed { break }
        }
        guard let candidate = connected else { return failure == .none ? .handshakeFailure : failure }
        let startup = candidate.startup

        // The listed names, before the session is announced, for the
        // applications that do not ask the system's resolver. Best effort,
        // inside the connection budget less the cleanup reserve; a
        // cancellation during the lookup ends the attempt. Settings that hold
        // all the traffic are replaced even without time for a lookup.
        if !protection.split.domains.isEmpty {
            if cancellation.isRequested { return .connectionCancelled }
            let holding = RoutePlanner.holdsUntilLookup(protection)
            let lookupDeadline = min(MonotonicClock.nowMs() + DirectResolver.lookupBudgetMs, connectionDeadline)
            let token = cancellation
            var connecting = domainContext
            connecting.cancelled = { token.isRequested }
            var refusal = 0
            let settled = services.domainRoutes.resolve(connecting, deadline: lookupDeadline, settle: holding, apply: {
                let domainPlan = RoutePlanner.tunnelPlan(protection, addressing: addressing,
                                                         learned: services.domainRoutes.prefixes)
                guard let code = applySettingsAndWait(domainPlan, deadline: deadlines.finalSettings) else { return true }
                TunnelLog.wireguard.error("wireguard domain_routes_apply_failed")
                services.trace.record(area: "wireguard", event: "domain_routes_failed")
                refusal = code
                return false
            })
            if cancellation.isRequested { return .connectionCancelled }
            if holding && !settled { return .networkProtectionFailure(osError: refusal) }
        }

        // The resolver and the last settings application may have outlived
        // the engine. A fresh sample of this same handle is required.
        if cancellation.isRequested { return .connectionCancelled }
        guard let sample = candidate.finalSample(deadline: deadlines.finalSettings, read: {
            try? FuzeEngine.status(startup.handle).get()
        }, solicit: { FuzeEngine.solicit(startup.handle) }, running: {
            !cancellation.isRequested && isGeneration(startup.generation)
        }, pause: { _ = cancellation.waitUnlessCancelled(milliseconds: $0) }) else {
            return cancellation.isRequested ? .connectionCancelled : .serviceFailure
        }
        lock.lock()
        let now = MonotonicClock.nowMs()
        let result = startup.commit(sample, currentHandle: tunnelHandle, currentGeneration: generation,
                                    now: now, deadline: deadlines.finalSettings, cancelled: cancellation.isRequested,
                                    finish: { cancellation.finishSuccessfulConnect() })
        guard result == .none else {
            lock.unlock()
            return result
        }
        let expected = generation
        activePeer.activate(publicKey: configuration.serverPublicKey, stats: WireGuardPeerStats(sample), nowMs: now)
        peerHealthy = true
        lastStatus = sample
        connectedAt = now
        lastStatusAt = now
        diagnosticPhase = "completed"
        cleanupState = "not_requested"
        tunnelAddressing = addressing
        if stealth == nil {
            reconnectCache = ReconnectCache(configuration: configuration, binding: secret.binding!)
        }
        lock.unlock()
        host.updateUnroutedRanges(!protection.split.unroutedPrefixes(fullTunnel: configuration.fullTunnel).isEmpty)
        host.updateSession(owner: owner, phase: .tunnel, engineRunning: true)
        host.updatePeerHealth(true)
        startRuntime()
        services.domainRoutes.follow(domainContext, apply: { [weak self] in
            self?.reapplyTunnelSettings(generation: expected) ?? false
        })
        return .none
    }

    /// The addresses of an IPv4 server behind the NAT64 of a network without
    /// IPv4. None with IPv4 only, which allows no IPv6 to the server either.
    private func nat64Addresses(of host: String, ipv4Only: Bool, deadline: UInt64) -> [String] {
        // The bounded (3 s) lookup is not started for a cancelled connect.
        if ipv4Only || cancellation.isRequested { return [] }
        return services.resolver.nat64Addresses(of: host, connectionDeadline: deadline)
    }

    /// One candidate (the TryWireGuardEndpoints attempt of ConnectTunnel).
    private func attemptCandidate(
        _ candidate: String, index: Int, count: Int, slot: WireGuardDeadlines.Candidate,
        descriptor: Int32, configuration: WireGuardConfiguration, effectiveDns: [String],
        keepalive: Int64, secret: SecretKey, owner: TunnelOwner,
        failure: inout WireGuardFailure, connected: inout WireGuardConnectedCandidate?
    ) -> AttemptOutcome {
        let started = MonotonicClock.nowMs()
        var stage = "starting"
        var serviceStartMs: UInt64 = 0
        var handshakeWaitMs: UInt64 = 0
        var stopMs: UInt64 = 0
        let observation = PeerObservation()
        func finish(_ outcome: AttemptOutcome) -> AttemptOutcome {
            let fields: [(String, String)] = [
                ("candidates", String(count)),
                ("candidate_index", String(index)),
                ("stage", stage),
                ("handshake", observation.stats.handshake != 0 ? "1" : "0"),
                ("success", outcome == .connected ? "1" : "0"),
                ("elapsed_ms", String(min(MonotonicClock.nowMs() &- started, 0xffff_ffff))),
                ("budget_ms", String(min(slot.budget, 0xffff_ffff))),
                ("service_start_ms", String(min(serviceStartMs, 0xffff_ffff))),
                ("handshake_wait_ms", String(min(handshakeWaitMs, 0xffff_ffff))),
                ("stop_ms", String(min(stopMs, 0xffff_ffff))),
                ("stats_reads", String(min(observation.reads, 0xffff_ffff))),
            ]
            services.trace.record(area: "wireguard", event: "connection_attempt_snapshot", fields: fields)
            return outcome
        }
        func stop(_ handle: Int32) {
            let began = MonotonicClock.nowMs()
            lock.lock()
            if tunnelHandle == handle { tunnelHandle = -1 }
            lock.unlock()
            FuzeEngine.stopTunnel(handle)
            stopMs = MonotonicClock.nowMs() &- began
        }

        // No next candidate once the owner cancelled the connect.
        if cancellation.isRequested {
            failure = .connectionCancelled
            return finish(.failed)
        }
        // Never without the gate of the split-tunnel domains; the engine
        // refuses one that was closed meanwhile.
        let gate = services.domainRoutes.gate
        if gate == nil && SplitDomainRoutes.needsGate(configuration.protection.split) {
            failure = .splitDomainsFailure
            return finish(.failed)
        }
        var profile = EngineProfile.wireGuard(
            privateKey: secret.privateKey, addresses: configuration.engineAddresses, dns: effectiveDns,
            serverPublicKey: configuration.serverPublicKey, endpoint: candidate,
            allowedIps: configuration.engineAllowedIps, keepalive: keepalive,
            split: gate)
        let startBegan = MonotonicClock.nowMs()
        let boundInterface = host.physicalInterfaceIndex()
        let handle = FuzeEngine.startWireGuard(fileDescriptor: descriptor, profile: &profile,
                                               boundInterface: boundInterface)
        serviceStartMs = MonotonicClock.nowMs() &- startBegan
        if handle < 0 {
            TunnelLog.wireguard.error("wireguard start_failed \(FuzeCode.name(handle), privacy: .public)")
            failure = cancellation.isRequested ? .connectionCancelled :
                handle == FuzeCode.invalidConfig || handle == FuzeCode.engineConfig ? .invalidConfiguration : .serviceFailure
            return finish(.failed)
        }
        lock.lock()
        tunnelHandle = handle
        activeKind = owner
        let startup = WireGuardStartup(handle: handle, generation: generation)
        lock.unlock()
        renewPath(ifChangedFrom: boundInterface)

        // The utun was found before the start: the adapter is open.
        stage = "peer_ready"
        let waitStarted = MonotonicClock.nowMs()
        let authenticated = waitForTraffic(handle, slot: slot, observation: observation)
        handshakeWaitMs = MonotonicClock.nowMs() &- waitStarted
        if !authenticated || cancellation.isRequested {
            // A cancelled candidate is cleaned up like a failed one; the
            // prepared protection is kept and no further candidate is tried.
            let cancelled = cancellation.isRequested
            stop(handle)
            failure = cancelled ? .connectionCancelled : .handshakeFailure
            return finish(cancelled ? .failed : .retry)
        }
        connected = WireGuardConnectedCandidate(startup: startup, proof: observation.stats)
        stage = "connected"
        return finish(.connected)
    }

    // MARK: Waits (wireguard_endpoint.h)

    /// A valid reading includes a zero handshake during a link transition.
    /// The traffic wait must see that transition to invalidate its baseline.
    private func observe(_ handle: Int32, _ observation: PeerObservation) -> Bool {
        switch FuzeEngine.status(handle) {
        case .success(let sample):
            if sample.stoppedCode != FuzeCode.ok {
                observation.stopped = true
                return false
            }
            observation.stats = WireGuardPeerStats(sample)
            observation.reads += 1
            return true
        case .failure(let error):
            if error.code == FuzeCode.unknownHandle { observation.stopped = true }
            return false
        }
    }

    /// WaitForWireGuardTraffic: a handshake, then received traffic under
    /// that same handshake.
    private func waitForTraffic(_ handle: Int32, slot: WireGuardDeadlines.Candidate,
                                observation: PeerObservation) -> Bool {
        let solicit = { FuzeEngine.solicit(handle) }
        let running = { () -> Bool in
            !self.cancellation.isRequested && !observation.stopped
        }
        let pause = { (ms: UInt64) in _ = self.cancellation.waitUnlessCancelled(milliseconds: ms) }
        guard slot.wait(windowMs: WireGuardController.handshakeWindowMs, solicit: solicit, read: {
            self.observe(handle, observation) && observation.stats.handshake != 0
        }, running: running, pause: pause) else { return false }
        var traffic = WireGuardInitialTraffic(baseline: observation.stats)
        return slot.wait(windowMs: WireGuardController.initialTrafficWindowMs, solicit: solicit, read: {
            self.observe(handle, observation) && traffic.hasResponse(observation.stats)
        }, running: running, pause: pause)
    }

    // MARK: Stealth relay

    /// StartStealthTransport: the relay start is synchronous in the engine,
    /// so it runs on another queue and is abandoned after 5 s.
    private func startStealthRelay(_ transport: StealthProfile, endpoint: String,
                                   deadline: UInt64) -> Result<(handle: Int32, port: UInt16), WireGuardFailure> {
        if cancellation.isRequested { return .failure(.connectionCancelled) }
        guard transport.encode(endpoint: endpoint) != nil else { return .failure(.invalidConfiguration) }
        let slot = StealthStart()
        let boundInterface = host.physicalInterfaceIndex()
        DispatchQueue.global(qos: .userInitiated).async {
            var profile = transport.encode(endpoint: endpoint) ?? []
            let result = FuzeEngine.startStealth(profile: &profile, boundInterface: boundInterface)
            slot.lock.lock()
            slot.code = result.code
            slot.port = result.port
            slot.done = true
            let abandoned = slot.abandoned
            slot.lock.unlock()
            if abandoned && result.code >= 0 {
                FuzeEngine.stopStealth(result.code)
            }
            slot.semaphore.signal()
        }
        let readyDeadline = min(MonotonicClock.nowMs() + WireGuardController.stealthReadyMs, deadline)
        while true {
            if slot.semaphore.wait(timeout: .now() + .milliseconds(Int(WireGuardController.stealthPollMs))) == .success {
                break
            }
            let cancelled = cancellation.isRequested
            if cancelled || MonotonicClock.nowMs() >= readyDeadline {
                slot.lock.lock()
                let done = slot.done
                if !done { slot.abandoned = true }
                slot.lock.unlock()
                if !done {
                    return .failure(cancelled ? .connectionCancelled : .stealthTransportFailure)
                }
                break
            }
        }
        slot.lock.lock()
        let code = slot.code
        let port = slot.port
        slot.lock.unlock()
        if code >= 0 && port != 0 {
            if cancellation.isRequested {
                FuzeEngine.stopStealth(code)
                return .failure(.connectionCancelled)
            }
            return .success((handle: code, port: port))
        }
        if code >= 0 { FuzeEngine.stopStealth(code) }
        if cancellation.isRequested { return .failure(.connectionCancelled) }
        TunnelLog.wireguard.error("stealth start_failed \(FuzeCode.name(code), privacy: .public)")
        return .failure(code == FuzeCode.invalidConfig ? .invalidConfiguration : .stealthTransportFailure)
    }

    // MARK: AmneziaWG

    /// AmneziaWgStartupWindow: 8 s, then 15 s from the first fresh handshake.
    private struct StartupWindow {
        var deadline: UInt64 = 0
        var authenticated = false

        mutating func expired(_ tick: UInt64, freshHandshake: Bool) -> Bool {
            if deadline == 0 { deadline = tick + WireGuardController.handshakeWindowMs }
            if tick >= deadline { return true }
            if !authenticated && freshHandshake {
                authenticated = true
                deadline = tick + WireGuardController.initialTrafficWindowMs
            }
            return false
        }
    }

    private func runAmneziaWg(_ configuration: AmneziaWgConfiguration, ipv4Only: Bool,
                              secret: SecretKey, replyBy: UInt64?) -> WireGuardFailure {
        let now = MonotonicClock.nowMs()
        let deadlines = WireGuardDeadlines(replyBy: replyBy, now: now)
        let deadline = min(now + WireGuardController.amneziaWgBudgetMs, deadlines.attempts)
        guard now < deadline else { return .serviceFailure }
        var committed = false
        var failure = connectAmneziaWgEngine(configuration, ipv4Only: ipv4Only, secret: secret,
                                             deadline: deadline, committed: &committed)
        if failure != .none && committed {
            failure = cleanUpFailedConnect(failure, deadline: deadlines.cleanup)
        }
        return failure
    }

    /// ConnectAmneziaWg.
    private func connectAmneziaWgEngine(_ configuration: AmneziaWgConfiguration, ipv4Only: Bool,
                                        secret: SecretKey, deadline: UInt64, committed: inout Bool) -> WireGuardFailure {
        if services.isOpenVpnRunning() { return .tunnelActive }
        guard let ipv4Address = IpPrefix.parseInterfaceAddress(configuration.address) else {
            return .awgConfiguration
        }
        var protection = configuration.protection
        protection.ipv4Only = ipv4Only

        if cancellation.isRequested { return .connectionCancelled }
        if let error = EngineHandoff.prepare(
            from: services.sessionOwner(), to: .amneziawg, publish: host.updateSession,
            stop: {
                // A previous Stealth relay can take time to stop. AmneziaWG
                // also never keeps domains learned by the earlier tunnel.
                stopForHandoff()
                return true
            }, configure: {
                committed = true
                lock.lock()
                reconnectCache = nil
                diagnosticPhase = "tunnel_start"
                cleanupState = "not_requested"
                lock.unlock()
                services.options.current = protection
            }, armStandby: { enterStandbyAndWait(deadline: deadline) }
        ) {
            return .networkProtectionFailure(osError: WireGuardController.osError(of: error))
        }
        if cancellation.isRequested { return .connectionCancelled }
        // The API gives an IPv4 endpoint only.
        let endpointHost = String(configuration.endpoint.dropLast(AmneziaWgConfiguration.endpointPort.count))
        let endpoint = nat64Addresses(of: endpointHost, ipv4Only: ipv4Only, deadline: deadline).first
            .map { "[\($0)]" + AmneziaWgConfiguration.endpointPort } ?? configuration.endpoint
        if cancellation.isRequested { return .connectionCancelled }

        let ipv6Address = configuration.isDualStack && !ipv4Only
            ? IpPrefix.parseInterfaceAddress(configuration.addressIpv6) : nil
        let addressing = TunnelAddressing(ipv4: ipv4Address, ipv6: ipv6Address, dns: configuration.dns,
                                          mtu: RoutePlanner.amneziaWgMtu)
        let plan = RoutePlanner.tunnelPlan(protection, addressing: addressing, learned: [])
        host.updateSession(owner: .amneziawg, phase: .connecting, engineRunning: false)
        lock.lock()
        diagnosticPhase = "addresses_apply"
        lock.unlock()
        if applySettingsAndWait(plan, deadline: deadline) != nil { return .awgAdapterConfig }
        if cancellation.isRequested { return .connectionCancelled }
        guard let descriptor = host.utunFileDescriptor() else { return .awgAdapterCreate }

        var profile = EngineProfile.amneziaWg(privateKey: secret.privateKey, configuration: configuration,
                                              endpoint: endpoint, ipv4Only: ipv4Only)
        let startedAt = WireGuardController.unixSeconds()
        let boundInterface = host.physicalInterfaceIndex()
        let handle = FuzeEngine.startAmneziaWg(fileDescriptor: descriptor, profile: &profile,
                                               boundInterface: boundInterface)
        if handle < 0 {
            TunnelLog.wireguard.error("amneziawg start_failed \(FuzeCode.name(handle), privacy: .public)")
            if cancellation.isRequested { return .connectionCancelled }
            switch handle {
            case FuzeCode.invalidConfig, FuzeCode.engineConfig: return .awgConfiguration
            case FuzeCode.tun: return .awgAdapterCreate
            default: return .serviceFailure
            }
        }
        lock.lock()
        tunnelHandle = handle
        activeKind = .amneziawg
        let startup = WireGuardStartup(handle: handle, generation: generation)
        diagnosticPhase = "handshake"
        lock.unlock()
        renewPath(ifChangedFrom: boundInterface)

        var last: EngineStatus?
        var window = StartupWindow()
        while MonotonicClock.nowMs() < deadline && !cancellation.isRequested {
            let reading = FuzeEngine.status(handle)
            if case .failure(let error) = reading, error.code == FuzeCode.engineStats {
                // No complete statistics for the peer yet.
                _ = cancellation.waitUnlessCancelled(milliseconds: WireGuardController.pollMs)
                continue
            }
            guard case .success(let sample) = reading, sample.stoppedCode == FuzeCode.ok else {
                last = nil
                break
            }
            last = sample
            let stats = WireGuardPeerStats(sample)
            let nowUnix = WireGuardController.unixSeconds()
            let fresh = stats.handshake >= startedAt && stats.handshake <= nowUnix + 1
            if window.expired(MonotonicClock.nowMs(), freshHandshake: fresh) { break }
            if fresh && WireGuardStartup.amneziaProof(sample) {
                lock.lock()
                let now = MonotonicClock.nowMs()
                let result = startup.commit(sample, currentHandle: tunnelHandle, currentGeneration: generation,
                                            now: now, deadline: deadline, cancelled: cancellation.isRequested,
                                            finish: { cancellation.finishSuccessfulConnect() })
                guard result == .none else {
                    lock.unlock()
                    return result
                }
                activePeer.activate(publicKey: configuration.serverPublicKey, stats: stats, nowMs: now)
                peerHealthy = true
                lastStatus = sample
                lastStatusAt = now
                connectedAt = now
                diagnosticPhase = "completed"
                tunnelAddressing = addressing
                lock.unlock()
                host.updateSession(owner: .amneziawg, phase: .tunnel, engineRunning: true)
                host.updatePeerHealth(true)
                startRuntime()
                return .none
            }
            _ = cancellation.waitUnlessCancelled(milliseconds: WireGuardController.pollMs)
        }
        // AmneziaWgFailure.
        if cancellation.isRequested { return .connectionCancelled }
        guard let lastSample = last else { return .serviceFailure }
        let nowUnix = WireGuardController.unixSeconds()
        if lastSample.handshake == 0 || lastSample.handshake < startedAt || lastSample.handshake > nowUnix + 1 {
            return .handshakeFailure
        }
        return lastSample.probePassed ? .awgCounters : .awgProbe
    }
}

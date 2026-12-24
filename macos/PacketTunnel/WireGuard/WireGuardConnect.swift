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

extension WireGuardController {
    static let connectionBudgetMs: UInt64 = 70_000
    static let amneziaWgBudgetMs: UInt64 = 60_000
    static let cleanupReserveMs: UInt64 = 5_000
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
        let failure = runTunnel(configuration, secret: secret, stealth: attempt)
        if failure != .none { return .failure(request.id, failure.error()) }
        // Included ranges of a family the tunnel does not carry are reported:
        // their routes enter the tunnel, which drops their traffic
        // (RoutePlanner.tunnelPlan).
        let halves = configuration.allowedIps.flatMap { route -> [String] in
            route == "0.0.0.0/0" ? ["0.0.0.0/1", "128.0.0.0/1"] : route == "::/0" ? ["::/1", "8000::/1"] : [route]
        }
        return .success(request.id, configuration.protection.split.connectReply(fullTunnel: halves))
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
        let failure = runAmneziaWg(configuration, ipv4Only: configuration.protection.ipv4Only, secret: secret)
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
            let failure = runAmneziaWg(cached.configuration, ipv4Only: protection.ipv4Only, secret: key)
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
        let failure = runTunnel(cached.configuration, secret: secret, stealth: nil)
        if failure != .none { return .failure(request.id, failure.error()) }
        lock.lock()
        reconnectCount += 1
        lock.unlock()
        return .success(request.id, .bool(true))
    }

    // MARK: Plain WireGuard and Stealth

    /// ConnectTunnel, then the failure cleanup when the attempt committed.
    private func runTunnel(_ configuration: WireGuardConfiguration, secret: SecretKey,
                           stealth: StealthAttempt?) -> WireGuardFailure {
        var committed = false
        var failure = connectTunnel(configuration, secret: secret, stealth: stealth, committed: &committed)
        if failure != .none && committed {
            failure = cleanUpFailedConnect(failure)
        }
        return failure
    }

    private func cleanUpFailedConnect(_ failure: WireGuardFailure) -> WireGuardFailure {
        stopEngines()
        services.domainRoutes.clear()
        host.updatePeerHealth(nil)
        lock.lock()
        diagnosticPhase = "unknown"
        lock.unlock()
        // The protection prepared for the attempt is kept (G-8: without the
        // kill switch the application then stops the session).
        host.updateSession(owner: services.sessionOwner(), phase: .standby, engineRunning: false)
        if let error = enterStandbyAndWait() {
            return .networkProtectionFailure(osError: WireGuardController.osError(of: error))
        }
        return failure
    }

    private func connectTunnel(_ configuration: WireGuardConfiguration, secret: SecretKey,
                               stealth: StealthAttempt?, committed: inout Bool) -> WireGuardFailure {
        let connectionDeadline = MonotonicClock.nowMs() + WireGuardController.connectionBudgetMs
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
        committed = true
        if services.isOpenVpnRunning() { services.stopOpenVpn() }
        stopEngines()
        services.domainRoutes.clear()
        lock.lock()
        amneziaWgCache = nil
        if stealth != nil { reconnectCache = nil }
        diagnosticPhase = "tunnel_start"
        cleanupState = "not_requested"
        lock.unlock()
        services.options.current = protection
        host.updateSession(owner: owner, phase: .standby, engineRunning: false)
        if let error = enterStandbyAndWait() {
            return .networkProtectionFailure(osError: WireGuardController.osError(of: error))
        }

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
        if let code = applySettingsAndWait(plan) {
            return .networkProtectionFailure(osError: code)
        }
        guard let descriptor = host.utunFileDescriptor() else { return .serviceFailure }

        // Candidates share one deadline and end early by the cleanup reserve.
        let attemptsDeadline = connectionDeadline - WireGuardController.cleanupReserveMs
        let keepalive = stealth.map { Int64($0.transport.persistentKeepalive) } ?? WireGuardController.plainKeepaliveSeconds
        var failure: WireGuardFailure = .none
        var connectedStats = WireGuardPeerStats()
        lock.lock()
        diagnosticPhase = "handshake"
        lock.unlock()
        var connected = false
        for (index, candidate) in candidates.enumerated() {
            let started = MonotonicClock.nowMs()
            if started >= attemptsDeadline { break }
            let budget = (attemptsDeadline - started) / UInt64(candidates.count - index)
            if budget == 0 { break }
            let outcome = attemptCandidate(
                candidate, index: index, count: candidates.count, budget: budget,
                attemptsDeadline: attemptsDeadline, descriptor: descriptor,
                configuration: configuration, effectiveDns: effectiveDns, keepalive: keepalive,
                secret: secret, owner: owner, failure: &failure, stats: &connectedStats)
            if outcome == .connected {
                connected = true
                break
            }
            if outcome == .failed { break }
        }
        if !connected { return failure == .none ? .handshakeFailure : failure }

        // The listed names, before the session is announced, for the
        // applications that do not ask the system's resolver. Best effort,
        // inside the connection budget less the cleanup reserve; a
        // cancellation during the lookup ends the attempt. Settings that hold
        // all the traffic are replaced even without time for a lookup.
        if !protection.split.domains.isEmpty {
            if cancellation.isRequested { return .connectionCancelled }
            let holding = RoutePlanner.holdsUntilLookup(protection)
            let lookupDeadline = min(MonotonicClock.nowMs() + DirectResolver.lookupBudgetMs, attemptsDeadline)
            let token = cancellation
            var connecting = domainContext
            connecting.cancelled = { token.isRequested }
            var refusal = 0
            let settled = services.domainRoutes.resolve(connecting, deadline: lookupDeadline, settle: holding, apply: {
                let domainPlan = RoutePlanner.tunnelPlan(protection, addressing: addressing,
                                                         learned: services.domainRoutes.prefixes)
                guard let code = applySettingsAndWait(domainPlan) else { return true }
                TunnelLog.wireguard.error("wireguard domain_routes_apply_failed")
                services.trace.record(area: "wireguard", event: "domain_routes_failed")
                refusal = code
                return false
            })
            if cancellation.isRequested { return .connectionCancelled }
            if holding && !settled { return .networkProtectionFailure(osError: refusal) }
        }

        // Connected: activate peer health and the runtime.
        let now = MonotonicClock.nowMs()
        lock.lock()
        let expected = generation
        activePeer.activate(publicKey: configuration.serverPublicKey, stats: connectedStats, nowMs: now)
        peerHealthy = true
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
        _ candidate: String, index: Int, count: Int, budget: UInt64, attemptsDeadline: UInt64,
        descriptor: Int32, configuration: WireGuardConfiguration, effectiveDns: [String],
        keepalive: Int64, secret: SecretKey, owner: TunnelOwner,
        failure: inout WireGuardFailure, stats connectedStats: inout WireGuardPeerStats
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
                ("budget_ms", String(min(budget, 0xffff_ffff))),
                ("service_start_ms", String(min(serviceStartMs, 0xffff_ffff))),
                ("handshake_wait_ms", String(min(handshakeWaitMs, 0xffff_ffff))),
                ("stop_ms", String(min(stopMs, 0xffff_ffff))),
                ("tx_bytes", String(min(observation.stats.tx, 0xffff_ffff))),
                ("rx_bytes", String(min(observation.stats.rx, 0xffff_ffff))),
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
        lock.unlock()
        renewPath(ifChangedFrom: boundInterface)

        // The utun was found before the start: the adapter is open.
        stage = "peer_ready"
        let waitStarted = MonotonicClock.nowMs()
        let authenticated = waitForTraffic(handle, attemptsDeadline: attemptsDeadline, observation: observation)
        handshakeWaitMs = MonotonicClock.nowMs() &- waitStarted
        if !authenticated || cancellation.isRequested {
            // A cancelled candidate is cleaned up like a failed one; the
            // prepared protection is kept and no further candidate is tried.
            let cancelled = cancellation.isRequested
            stop(handle)
            failure = cancelled ? .connectionCancelled : .handshakeFailure
            return finish(cancelled ? .failed : .retry)
        }
        connectedStats = observation.stats
        stage = "connected"
        return finish(.connected)
    }

    // MARK: Waits (wireguard_endpoint.h)

    /// WaitForWireGuardHandshake with the connect token as the sleep.
    private func waitForHandshake(windowMs: UInt64, attemptDeadline: UInt64, solicit: () -> Void,
                                  read: () -> Bool, running: () -> Bool) -> Bool {
        let deadline = min(MonotonicClock.nowMs() + windowMs, attemptDeadline)
        var nextProbe: UInt64 = 0
        repeat {
            let current = MonotonicClock.nowMs()
            if current >= deadline { return false }
            if current >= nextProbe {
                solicit()
                nextProbe = current + WireGuardController.solicitPeriodMs
            }
            if read() { return true }
            if !running() { return false }
            let afterRead = MonotonicClock.nowMs()
            if afterRead >= deadline { return false }
            _ = cancellation.waitUnlessCancelled(milliseconds: min(WireGuardController.pollMs, deadline - afterRead))
        } while MonotonicClock.nowMs() < deadline
        return false
    }

    /// One engine reading (ObserveWireGuardPeer).
    private func observe(_ handle: Int32, _ observation: PeerObservation) -> Bool {
        switch FuzeEngine.status(handle) {
        case .success(let sample):
            if sample.stoppedCode != FuzeCode.ok { observation.stopped = true }
            observation.stats = WireGuardPeerStats(sample)
            observation.reads += 1
            return sample.handshake != 0
        case .failure(let error):
            if error.code == FuzeCode.unknownHandle { observation.stopped = true }
            return false
        }
    }

    /// WaitForWireGuardTraffic: a handshake, then received traffic under
    /// that same handshake.
    private func waitForTraffic(_ handle: Int32, attemptsDeadline: UInt64,
                                observation: PeerObservation) -> Bool {
        let solicit = { FuzeEngine.solicit(handle) }
        let running = { () -> Bool in
            !self.cancellation.isRequested && !observation.stopped
        }
        guard waitForHandshake(windowMs: WireGuardController.handshakeWindowMs, attemptDeadline: attemptsDeadline,
                               solicit: solicit, read: { self.observe(handle, observation) },
                               running: running) else { return false }
        let first = observation.stats
        guard running() else { return false }
        return waitForHandshake(windowMs: WireGuardController.initialTrafficWindowMs,
                                attemptDeadline: attemptsDeadline, solicit: solicit, read: {
            self.observe(handle, observation) &&
                observation.stats.handshake == first.handshake && observation.stats.rx > first.rx
        }, running: running)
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
                              secret: SecretKey) -> WireGuardFailure {
        var committed = false
        var failure = connectAmneziaWgEngine(configuration, ipv4Only: ipv4Only, secret: secret, committed: &committed)
        if failure != .none && committed {
            failure = cleanUpFailedConnect(failure)
        }
        return failure
    }

    /// ConnectAmneziaWg.
    private func connectAmneziaWgEngine(_ configuration: AmneziaWgConfiguration, ipv4Only: Bool,
                                        secret: SecretKey, committed: inout Bool) -> WireGuardFailure {
        if services.isOpenVpnRunning() { return .tunnelActive }
        guard let ipv4Address = IpPrefix.parseInterfaceAddress(configuration.address) else {
            return .awgConfiguration
        }
        var protection = configuration.protection
        protection.ipv4Only = ipv4Only
        let deadline = MonotonicClock.nowMs() + WireGuardController.amneziaWgBudgetMs

        committed = true
        stopEngines()
        // AmneziaWG has no split tunnel: whatever a previous WireGuard tunnel
        // learned is removed.
        services.domainRoutes.clear()
        lock.lock()
        reconnectCache = nil
        diagnosticPhase = "tunnel_start"
        cleanupState = "not_requested"
        lock.unlock()
        services.options.current = protection
        host.updateSession(owner: .amneziawg, phase: .standby, engineRunning: false)
        if let error = enterStandbyAndWait() {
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
        if applySettingsAndWait(plan) != nil { return .awgAdapterConfig }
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
        diagnosticPhase = "handshake"
        lock.unlock()
        renewPath(ifChangedFrom: boundInterface)

        var initial: WireGuardPeerStats?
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
            let first = initial ?? stats
            if initial == nil { initial = stats }
            let nowUnix = WireGuardController.unixSeconds()
            let fresh = stats.handshake >= startedAt && stats.handshake <= nowUnix + 1
            if window.expired(MonotonicClock.nowMs(), freshHandshake: fresh) { break }
            if fresh && sample.probePassed && stats.rx > first.rx && stats.tx > first.tx {
                let now = MonotonicClock.nowMs()
                lock.lock()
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

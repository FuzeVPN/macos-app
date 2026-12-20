// SPDX-License-Identifier: MPL-2.0
//
// Message layer of the provider (wireguard-channel spec 14.3, DESIGN.md
// 2.4-2.7): request decoding, the serial work queue and the concurrent
// status queue, the session-level methods, and the steps the Windows
// privileged broker runs around every engine call (Dispatch): the server
// authorization gate with resolver sanitization, the OpenVPN versus
// AmneziaWG exclusion, the connect cancellation token and the native trace
// stages and operations. The restore record of DESIGN.md 2.6 is kept here.

import Foundation
import NetworkExtension
import os

extension PacketTunnelProvider {
    /// Requests waiting on the work queue before `broker_busy` (as PB).
    static let maximumQueuedRequests = 64
    /// Upper bound of one engine call; the application gives up after 80 s.
    static let engineCallTimeout: TimeInterval = 150
    /// Provider-resolved API addresses are reused for this long.
    static let apiAddressLifetimeMs: UInt64 = 300_000
    /// The encoded `session.trace` reply must fit in one message.
    static let maximumTraceLogBytes = 60 * 1024

    /// Requests that may start the session (start options). They never
    /// carry a secret: start options are not wiped.
    static let prepareMethods: Set<String> = [
        TunnelMethod.wireguard("prepareConnection"),
        TunnelMethod.wireguard("prepareAmneziaWgConnection"),
        TunnelMethod.openvpn("prepareConnection"),
        TunnelMethod.sessionStandby,
    ]

    /// IsCancellableConnectMethod.
    static let cancellableMethods: Set<String> = [
        "wireguard.connect", "wireguard.reconnect", "wireguard.connectAmneziaWg",
        "wireguard.connectStealth", "openvpn.importAndConnect", "openvpn.reconnect",
    ]

    /// Connect requests whose success replaces the restore record.
    static let restorableMethods: Set<String> = [
        "wireguard.connect", "wireguard.connectStealth", "wireguard.connectAmneziaWg",
        "openvpn.importAndConnect",
    ]

    /// Requests after which no restore record may survive: an explicit
    /// disconnect, an engine stop for an identity change, or an identity or
    /// profile removal.
    static let recordClearingMethods: Set<String> = [
        "wireguard.disconnect", "openvpn.disconnect",
        "wireguard.suspendForMigration", "openvpn.suspendForMigration",
        "wireguard.resetIdentity", "wireguard.recreateIdentityForAccount",
        "wireguard.resetAmneziaWgIdentity", "openvpn.deleteProfile",
    ]

    /// The application's explicit Disconnect: a release (RestorePolicy).
    static let releasingMethods: Set<String> = ["wireguard.disconnect", "openvpn.disconnect"]

    /// Requests after which the application drives the recovery, or no
    /// record remains: a pending replay of the restore record stops.
    static func takesOverRecovery(_ method: String) -> Bool {
        prepareMethods.contains(method) || cancellableMethods.contains(method) ||
            recordClearingMethods.contains(method)
    }

    /// Refused while AmneziaWG runs (PB Dispatch).
    static let amneziaWgExclusiveMethods: Set<String> = [
        "openvpn.importAndConnect", "openvpn.reconnect", "openvpn.prepareConnection",
    ]

    /// Requests that write no broker stage (status reads and counters are
    /// polled; Windows answers them outside Dispatch or quietly).
    static func isQuiet(_ method: String) -> Bool {
        (method.hasPrefix("session.") && method != TunnelMethod.sessionStandby) ||
            method.hasSuffix(".trafficStatistics") || method.hasSuffix(".cancelConnect")
    }

    static func unknownMethod(_ id: String) -> TunnelReply {
        .failure(id, TunnelError("invalid_request", details: ["stage": .string("unknown_method")]))
    }

    /// Converts an Encodable value to the JSON value of a reply.
    static func jsonValue<T: Encodable>(_ value: T) -> JSONValue? {
        guard let data = try? JSONEncoder().encode(value) else { return nil }
        return try? JSONDecoder().decode(JSONValue.self, from: data)
    }

    // MARK: Routing

    func controller(for method: String) -> EngineController? {
        if method.hasPrefix(TunnelMethod.wireguardPrefix) { return wireGuard }
        if method.hasPrefix(TunnelMethod.openvpnPrefix) { return openVpn }
        return nil
    }

    /// Methods answered on the concurrent status queue: never behind a
    /// connect (WT:2933-2936).
    func isConcurrent(_ method: String) -> Bool {
        switch method {
        case TunnelMethod.sessionStatus, TunnelMethod.sessionSnapshot, TunnelMethod.sessionTrace,
             TunnelMethod.wireguard("resolveApiAddresses"):
            return true
        default:
            if method.hasSuffix(".cancelConnect") || method.hasSuffix(".trafficStatistics") { return true }
            return controller(for: method)?.concurrentMethods.contains(method) ?? false
        }
    }

    /// Entry point of `handleAppMessage`. `completion` runs exactly once,
    /// asynchronously.
    func receiveAppMessage(_ data: Data, completion: @escaping (TunnelReply) -> Void) {
        let request: TunnelRequest
        do {
            request = try TunnelRequest.decode(data)
        } catch {
            let stage = (error as? TunnelIPCError) == .messageTooLarge ? "message_size" : "decode"
            DispatchQueue.global(qos: .userInitiated).async {
                completion(.failure("", TunnelError("invalid_request", details: ["stage": .string(stage)])))
            }
            return
        }
        if isConcurrent(request.method) {
            statusQueue.async { [weak self] in
                guard let self = self else {
                    completion(.failure(request.id, TunnelError("broker_unavailable")))
                    return
                }
                completion(self.answerConcurrent(request))
            }
            return
        }
        stateLock.lock()
        let accepted = pendingSerial < PacketTunnelProvider.maximumQueuedRequests
        if accepted { pendingSerial += 1 }
        if accepted && PacketTunnelProvider.takesOverRecovery(request.method) { replayPending = false }
        stateLock.unlock()
        guard accepted else {
            DispatchQueue.global(qos: .userInitiated).async {
                completion(.failure(request.id, TunnelError("broker_busy")))
            }
            return
        }
        workQueue.async { [weak self] in
            guard let self = self else {
                completion(.failure(request.id, TunnelError("broker_unavailable")))
                return
            }
            self.processSerial(request) { reply in
                self.stateLock.lock()
                self.pendingSerial -= 1
                self.stateLock.unlock()
                completion(reply)
            }
        }
    }

    /// Serves one request on the work queue (application messages, the
    /// start request and the restore record). Returns once it is complete,
    /// so the queue serializes engine operations like Windows' tunnel_mutex.
    func processSerial(_ request: TunnelRequest, completion: (TunnelReply) -> Void) {
        if isStopping {
            // Nothing starts once the session stops; a Disconnect still
            // releases.
            if PacketTunnelProvider.recordClearingMethods.contains(request.method) {
                restoreRecord.delete()
                if PacketTunnelProvider.releasingMethods.contains(request.method) { ledger.markReleased() }
                completion(.success(request.id))
            } else {
                let code = PacketTunnelProvider.cancellableMethods.contains(request.method)
                    ? "connection_cancelled" : "broker_unavailable"
                completion(.failure(request.id, TunnelError(code)))
            }
            return
        }
        let method = request.method
        let quiet = PacketTunnelProvider.isQuiet(method)
        if !quiet { localTrace.stage("request_decoded") }
        localTrace.operation(method, state: "started")
        let reply = route(request)
        if !reply.ok, let error = reply.error { localTrace.diagnostic(method, code: error.code) }
        localTrace.operation(method, state: reply.ok ? "succeeded" : "failed")
        completion(reply)
    }

    /// Calls one controller and waits for its reply (bounded).
    func call(_ controller: EngineController, _ request: TunnelRequest,
              timeout: TimeInterval = PacketTunnelProvider.engineCallTimeout) -> TunnelReply {
        let slot = WireGuardWaitSlot<TunnelReply>()
        controller.handle(request) { reply in
            slot.fill(reply)
        }
        if let answered = slot.wait(timeout: timeout), let reply = answered {
            return reply
        }
        TunnelLog.provider.error("provider engine_call_timeout")
        return .failure(request.id, TunnelError("tunnel_failure", details: ["stage": .string("provider_timeout")]))
    }

    // MARK: Serial requests (PB Dispatch)

    private func route(_ original: TunnelRequest) -> TunnelReply {
        var request = original
        let method = request.method
        if method == TunnelMethod.sessionStandby { return standby(request) }
        if method.hasPrefix("session.") { return answerConcurrent(request) }
        guard let controller = controller(for: method) else { return PacketTunnelProvider.unknownMethod(request.id) }

        // Audit M4: the provider, not only the application, decides whether
        // a connect request names an acceptable server configuration.
        switch ServerAuthorization.gate(method: method, arguments: request.args) {
        case .rejected(let error):
            return .failure(request.id, error)
        case .sanitized(let arguments):
            // An engine never receives a resolver its tunnel cannot carry.
            request.args = arguments
        case .unchanged:
            break
        }
        if PacketTunnelProvider.amneziaWgExclusiveMethods.contains(method) && wireGuard.isAmneziaWgRunning {
            return .failure(request.id, TunnelError(
                "tunnel_active", message: "Stop the AmneziaWG tunnel before connecting OpenVPN."))
        }

        let ownerBefore = currentOwner
        if let reply = prepareSession(for: request) { return reply }

        let family = method.hasPrefix(TunnelMethod.wireguardPrefix) ? "wireguard" : "openvpn"
        let cancellable = PacketTunnelProvider.cancellableMethods.contains(method)
        if cancellable {
            cancellation.begin()
            stateLock.lock()
            cancellableFamily = family
            connectInFlight = true
            stateLock.unlock()
        }
        localTrace.stage("\(family)_dispatch")
        let reply = call(controller, request)
        localTrace.stage("\(family)_complete")
        if cancellable {
            stateLock.lock()
            cancellableFamily = nil
            connectInFlight = false
            stateLock.unlock()
            cancellation.end()
        }
        updateRestoreRecord(after: request, reply: reply, ownerBefore: ownerBefore)
        if method.hasSuffix(".reconnect"), reply.ok, reply.result?.boolValue == false, !isStopping,
           let replay = restoreFallback(for: request) {
            // A session restarted without the application has no reconnect
            // cache: the restore record of the same identity resumes it. A
            // failed replay answers false, so the application runs its full
            // connect; a cancellation or a stop of the session is answered
            // as such, never as nothing to resume.
            TunnelLog.provider.info("provider reconnect_from_record")
            let replayed = route(replay)
            if replayed.ok { return .success(request.id, .bool(true)) }
            TunnelLog.provider.error(
                "provider reconnect_from_record_failed \(replayed.error?.code ?? "unknown", privacy: .public)")
            if let error = replayed.error, error.code == "connection_cancelled" {
                return .failure(request.id, error)
            }
            if isStopping { return .failure(request.id, TunnelError("connection_cancelled")) }
            return .success(request.id, .bool(false))
        }
        return reply
    }

    /// The restore record, when a reconnect behind the kill switch names the
    /// identity it was saved for. Only WireGuard and OpenVPN: Stealth
    /// resumes through the application's full connect, AmneziaWG from its
    /// saved profile. The reconnect's IPv4-only choice applies.
    private func restoreFallback(for request: TunnelRequest) -> TunnelRequest? {
        guard options.current.killSwitch, var record = restoreRecord.load() else { return nil }
        var sameIdentity = false
        switch (request.method, record.method) {
        case ("wireguard.reconnect", "wireguard.connect"):
            var asked = SecretKey.wireGuard(request.secret)
            var kept = SecretKey.wireGuard(record.secret)
            if let askedBinding = asked?.binding, let keptBinding = kept?.binding {
                sameIdentity = keptBinding.matches(askedBinding)
            }
            asked?.wipe()
            kept?.wipe()
        case ("openvpn.reconnect", "openvpn.importAndConnect"):
            var asked = OpenVpnSecret(request.secret)
            var kept = OpenVpnSecret(record.secret)
            if let askedBinding = asked?.binding, let keptBinding = kept?.binding {
                sameIdentity = keptBinding.matches(askedBinding)
            }
            asked?.wipe()
            kept?.wipe()
        default:
            break
        }
        guard sameIdentity else { return nil }
        if let ipv4Only = ArgumentMap(request.args)?.values["ipv4Only"]?.boolValue,
           var arguments = record.args?.objectValue {
            arguments["ipv4Only"] = .bool(ipv4Only)
            record.args = .object(arguments)
        }
        return record
    }

    /// Session-level part of a request before its controller sees it. A
    /// reply ends the request there.
    private func prepareSession(for request: TunnelRequest) -> TunnelReply? {
        switch request.method {
        case "wireguard.prepareConnection", "wireguard.prepareAmneziaWgConnection", "openvpn.prepareConnection":
            return prepareProtection(request)
        case "openvpn.importAndConnect":
            return prepareOpenVpnConnect(request)
        case "openvpn.reconnect":
            if let ipv4Only = ArgumentMap(request.args)?.values["ipv4Only"]?.boolValue {
                options.setIpv4Only(ipv4Only)
            }
            return nil
        default:
            return nil
        }
    }

    /// prepareConnection / prepareAmneziaWgConnection (spec 14.5 #13/#14,
    /// WT:2553-2586, OT:131-146): store the options and arm the standby
    /// settings. Windows prepare never stops a tunnel: with an engine up, the
    /// options apply to the next connect, which carries its own.
    private func prepareProtection(_ request: TunnelRequest) -> TunnelReply? {
        let amneziaWg = request.method == "wireguard.prepareAmneziaWgConnection"
        let openVpnOwner = request.method.hasPrefix(TunnelMethod.openvpnPrefix)
        guard let map = ArgumentMap(request.args), let protection = SessionProtection.decode(map),
              !(amneziaWg && protection.split.isActive) else {
            if openVpnOwner {
                return .failure(request.id, TunnelError("invalid_configuration", message: "OpenVPN operation failed."))
            }
            return .failure(request.id, WireGuardFailure.invalidConfiguration.error())
        }
        let stealth = !amneziaWg && !openVpnOwner && map.bool("stealth", default: false)
        // A missing engine is an incomplete installation, not a filter
        // failure: report it before arming anything.
        if stealth && !wireGuard.isStealthAvailable {
            return .failure(request.id, WireGuardFailure.runtimeUnavailable.error())
        }
        let newOwner: TunnelOwner = openVpnOwner ? .openvpn : amneziaWg ? .amneziawg : stealth ? .stealth : .wireguard
        stateLock.lock()
        let inStandby = phase == .standby && !engineRunning
        let previousOwner = owner
        stateLock.unlock()
        guard inStandby else { return nil }
        options.current = protection
        if newOwner != previousOwner {
            restoreRecord.delete()
            setOwner(newOwner)
        }
        if let error = enterStandbyAndWait() {
            if openVpnOwner {
                return .failure(request.id, TunnelError(
                    "network_protection_failed", message: "OpenVPN operation failed.",
                    details: error.details?.objectValue))
            }
            return .failure(request.id, error)
        }
        return nil
    }

    /// importAndConnect: one utun carries one engine. A WireGuard or Stealth
    /// tunnel is stopped first and the session returns to the fail-closed
    /// standby of the new options before OpenVPN takes it.
    private func prepareOpenVpnConnect(_ request: TunnelRequest) -> TunnelReply? {
        let protection = ArgumentMap(request.args).flatMap { SessionProtection.decode($0) }
        if wireGuard.isEngineRunning {
            stopController(wireGuard)
            if let protection = protection { options.current = protection }
            if let error = enterStandbyAndWait() {
                return .failure(request.id, TunnelError(
                    "network_protection_failed", message: "OpenVPN operation failed.",
                    details: error.details?.objectValue))
            }
        } else if let protection = protection {
            options.current = protection
        }
        return nil
    }

    /// session.standby: enters standby without a connection. Arguments are
    /// the protection options (plus an optional `owner`); without arguments
    /// the options saved in providerConfiguration are used. Running engines
    /// are stopped, the session is kept.
    private func standby(_ request: TunnelRequest) -> TunnelReply {
        let newOwner: TunnelOwner
        let protection: SessionProtection
        if let map = ArgumentMap(request.args) {
            guard let decoded = SessionProtection.decode(map) else {
                return .failure(request.id, WireGuardFailure.invalidConfiguration.error())
            }
            protection = decoded
            if map.has("owner") {
                guard let text = map.string("owner"), let parsed = TunnelOwner(rawValue: text) else {
                    return .failure(request.id, WireGuardFailure.invalidConfiguration.error())
                }
                newOwner = parsed
            } else {
                newOwner = currentOwner
            }
        } else if request.args == nil || request.args?.isNull == true {
            let persisted = persistedConfiguration()
            newOwner = persisted.0
            protection = persisted.1
        } else {
            return .failure(request.id, WireGuardFailure.invalidConfiguration.error())
        }
        for controller in controllers where controller.isEngineRunning {
            stopController(controller)
        }
        options.current = protection
        if newOwner != currentOwner {
            restoreRecord.delete()
            setOwner(newOwner)
        }
        if let error = enterStandbyAndWait() { return .failure(request.id, error) }
        return .success(request.id)
    }

    // MARK: Restore record (DESIGN.md 2.6)

    private func updateRestoreRecord(after request: TunnelRequest, reply: TunnelReply, ownerBefore: TunnelOwner) {
        let method = request.method
        if PacketTunnelProvider.recordClearingMethods.contains(method) {
            restoreRecord.delete()
            if PacketTunnelProvider.releasingMethods.contains(method) { ledger.markReleased() }
            return
        }
        // A request that ends after the stop began leaves the record to the
        // stop. The seal refuses a save that races it, which is no reason to
        // delete the record of a restart.
        if isStopping { return }
        if reply.ok && (PacketTunnelProvider.prepareMethods.contains(method) ||
                        PacketTunnelProvider.cancellableMethods.contains(method)) {
            // The application uses the session: an earlier Disconnect that
            // did not stop it no longer releases it.
            ledger.markRunning()
        }
        if reply.ok && PacketTunnelProvider.restorableMethods.contains(method) {
            // Only behind the kill switch may the provider reconnect by
            // itself; otherwise no key is kept at rest.
            if !options.current.killSwitch || (!restoreRecord.save(request) && !isStopping) {
                restoreRecord.delete()
            }
            return
        }
        if reply.ok && method.hasSuffix(".reconnect") && reply.result?.boolValue == true,
           let ipv4Only = ArgumentMap(request.args)?.values["ipv4Only"]?.boolValue {
            // The record follows the IPv4-only choice of the reconnect.
            if var record = restoreRecord.load(), var arguments = record.args?.objectValue,
               arguments["ipv4Only"]?.boolValue != ipv4Only {
                arguments["ipv4Only"] = .bool(ipv4Only)
                record.args = .object(arguments)
                if !restoreRecord.save(record) && !isStopping { restoreRecord.delete() }
            }
            return
        }
        let ownerAfter = currentOwner
        if ownerAfter != ownerBefore && ownerAfter != .none {
            // Another engine family took the session.
            restoreRecord.delete()
        }
    }

    // MARK: Concurrent requests

    /// Answers a status-queue request (also used when one reaches the
    /// serial path).
    func answerConcurrent(_ request: TunnelRequest) -> TunnelReply {
        let method = request.method
        switch method {
        case TunnelMethod.sessionStatus:
            return .success(request.id, sessionStatusValue())
        case TunnelMethod.sessionSnapshot:
            return .success(request.id, sessionSnapshot())
        case TunnelMethod.sessionTrace:
            return .success(request.id, traceReply(request.args))
        case TunnelMethod.wireguard("resolveApiAddresses"):
            return resolveApiAddresses(request)
        default:
            if method.hasSuffix(".cancelConnect") { return cancelConnect(request) }
            guard let controller = controller(for: method) else { return PacketTunnelProvider.unknownMethod(request.id) }
            return call(controller, request, timeout: 10)
        }
    }

    /// session.status (spec 14.3). Each call runs one peer health
    /// observation when a WireGuard-family engine is connected.
    func sessionStatusValue() -> JSONValue {
        stateLock.lock()
        let currentOwner = owner
        let currentPhase = phase
        let running = engineRunning
        var healthy = peerHealthy
        let inFlight = connectInFlight
        stateLock.unlock()
        if currentOwner.isWireGuardFamily && currentPhase == .tunnel && running,
           let observed = wireGuard.observePeerHealth() {
            updatePeerHealth(observed)
            healthy = observed
        }
        let protection = options.current
        let status = TunnelSessionStatus(
            owner: currentOwner,
            phase: currentPhase,
            killSwitch: protection.killSwitch,
            ipv4Only: protection.ipv4Only,
            engineRunning: running,
            peerHealthy: running ? healthy : nil,
            connectInFlight: inFlight || cancellation.isInFlight,
            relayPort: relay.activePort
        )
        return PacketTunnelProvider.jsonValue(status) ?? .null
    }

    /// `<family>.cancelConnect` (L-Cancel): sets the token of the request in
    /// flight when it belongs to this family. A controller that serves its
    /// own cancellation (listed as concurrent) is asked as well.
    private func cancelConnect(_ request: TunnelRequest) -> TunnelReply {
        let family = request.method.hasPrefix(TunnelMethod.openvpnPrefix) ? "openvpn" : "wireguard"
        stateLock.lock()
        let matches = cancellableFamily == family
        stateLock.unlock()
        var cancelled = matches && cancellation.request()
        if let controller = controller(for: request.method), controller.concurrentMethods.contains(request.method) {
            let reply = call(controller, request, timeout: 2)
            if reply.ok, reply.result?["cancelled"]?.boolValue == true { cancelled = true }
        }
        return .success(request.id, .object(["cancelled": .bool(cancelled)]))
    }

    /// session.trace: the local trace, bounded so that the encoded reply
    /// fits in one message (`max_bytes` may lower the bound).
    private func traceReply(_ arguments: JSONValue?) -> JSONValue {
        var limit = PacketTunnelProvider.maximumTraceLogBytes
        if let requested = ArgumentMap(arguments)?.integer("max_bytes"), requested > 0 {
            limit = min(limit, Int(clamping: requested))
        }
        guard var fields = localTrace.reply().objectValue else { return .null }
        let log = fields["log"]?.stringValue ?? ""
        // Each line ends with CR LF, which JSON escapes to four bytes.
        var lines = log.components(separatedBy: "\r\n").filter { !$0.isEmpty }
        var size = lines.reduce(0) { $0 + $1.utf8.count + 4 }
        var dropped = false
        while size > limit, !lines.isEmpty {
            size -= lines.removeFirst().utf8.count + 4
            dropped = true
        }
        fields["log"] = .string(lines.map { $0 + "\r\n" }.joined())
        if dropped { fields["truncated"] = .bool(true) }
        return .object(fields)
    }

    /// wireguard.resolveApiAddresses (spec 14.5 #21, 14.11): while the kill
    /// switch blocks the session, the provider resolves the API host through
    /// the physical network and offers the loopback relay.
    private func resolveApiAddresses(_ request: TunnelRequest) -> TunnelReply {
        if currentPhase == .tunnel { return .success(request.id, .array([])) }
        let now = MonotonicClock.nowMs()
        stateLock.lock()
        var addresses: [String]?
        if let cached = apiAddresses, now &- cached.at < PacketTunnelProvider.apiAddressLifetimeMs {
            addresses = cached.addresses
        }
        stateLock.unlock()
        if addresses == nil {
            guard let resolved = resolver.resolveApiAddresses(ipv4Only: options.current.ipv4Only),
                  !resolved.isEmpty else {
                return .failure(request.id, TunnelError.stage("api_bootstrap_unavailable", "resolution"))
            }
            stateLock.lock()
            apiAddresses = (addresses: resolved, at: MonotonicClock.nowMs())
            stateLock.unlock()
            addresses = resolved
        }
        guard let port = relay.activate(addresses: addresses ?? []) else {
            return .failure(request.id, TunnelError.stage("api_bootstrap_unavailable", "relay"))
        }
        // A tunnel that came up meanwhile carries the API itself.
        if currentPhase == .tunnel {
            relay.deactivate()
            return .success(request.id, .array([]))
        }
        return .success(request.id, .array([.string("127.0.0.1:\(port)")]))
    }
}

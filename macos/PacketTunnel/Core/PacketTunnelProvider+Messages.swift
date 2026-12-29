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
    /// The encoded `session.trace` reply must fit in one message.
    static let maximumTraceLogBytes = 60 * 1024

    /// Requests that may start the session (start options). They never
    /// carry a secret: start options are not wiped.
    static let prepareMethods = SessionMutation.prepareMethods

    /// IsCancellableConnectMethod.
    static let cancellableMethods = SessionMutation.connectMethods

    /// Connect requests whose success replaces the restore record.
    static let restorableMethods: Set<String> = [
        "wireguard.connect", "wireguard.connectStealth", "wireguard.connectAmneziaWg",
        "openvpn.importAndConnect",
    ]

    /// Requests that end a connection or remove its identity: an explicit
    /// disconnect, an engine stop before another connection, an identity or
    /// profile removal. RestorePolicy.clearsRecord names the restore record
    /// each one ends.
    static let endingMethods: Set<String> = [
        "wireguard.disconnect", "openvpn.disconnect",
        "wireguard.suspendForMigration", "openvpn.suspendForMigration",
        "wireguard.resetIdentity", "wireguard.recreateIdentityForAccount",
        "wireguard.resetAmneziaWgIdentity", "openvpn.deleteProfile",
    ]

    /// How long a released session waits for the application's stop.
    static let releasedSessionGrace: TimeInterval = 5

    /// The application's explicit Disconnect: a release (RestorePolicy).
    static let releasingMethods = SessionMutation.releases

    /// Requests after which the application drives the recovery, or no
    /// record may remain: a pending replay of the restore record stops, also
    /// while it runs.
    static func takesOverRecovery(_ method: String) -> Bool {
        prepareMethods.contains(method) || cancellableMethods.contains(method) ||
            endingMethods.contains(method)
    }

    /// Refused while AmneziaWG runs (PB Dispatch).
    static let amneziaWgExclusiveMethods: Set<String> = [
        "openvpn.importAndConnect", "openvpn.reconnect", "openvpn.prepareConnection",
    ]

    /// Requests that write no broker stage (status reads and counters are
    /// polled; Windows answers them outside Dispatch or quietly).
    static func isQuiet(_ method: String) -> Bool {
        method.hasPrefix("session.") || method.hasSuffix(".trafficStatistics") || method.hasSuffix(".cancelConnect")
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

    private func noteConnectionOwner(_ request: TunnelRequest, reply: inout TunnelReply) {
        let prepared = PacketTunnelProvider.prepareMethods.contains(request.method)
        guard reply.ok, prepared || PacketTunnelProvider.cancellableMethods.contains(request.method),
              reply.result?.boolValue != false else { return }
        let savedUser = savedConfiguration?[TunnelIPC.configurationUserKey] as? String
        let boundUser = request.secret?["binding"]?["user"]?.stringValue ??
            request.secret?["amneziaWgProfile"]?["binding"]?["user"]?.stringValue
        stateLock.lock()
        defer { stateLock.unlock() }
        // A prepare leaves a running engine and its owner in place. A
        // completed connection (also a replay) carries its own binding.
        let user = prepared && engineRunning ? mutationTarget?.user : boundUser ?? savedUser
        mutationTarget = user.map { SessionMutation(user: $0, generation: UUID().uuidString) }
        reply.mutationGeneration = mutationTarget?.generation
    }

    func controller(for method: String) -> EngineController? {
        if method.hasPrefix(TunnelMethod.wireguardPrefix) { return wireGuard }
        if method.hasPrefix(TunnelMethod.openvpnPrefix) { return openVpn }
        return nil
    }

    /// Methods answered on the concurrent status queue: never behind a
    /// connect (WT:2933-2936).
    func isConcurrent(_ method: String) -> Bool {
        switch method {
        case TunnelMethod.sessionStatus, TunnelMethod.sessionWireGuardResult, TunnelMethod.sessionSnapshot,
             TunnelMethod.sessionTrace, TunnelMethod.sessionRestarting, TunnelMethod.wireguard("resolveApiAddresses"):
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
        let scoped = SessionMutation.protects(request)
        // A probe preceding a refused request must not postpone recovery
        // on the desktop that took over in the meantime.
        let probe = request.method == TunnelMethod.sessionStatus && request.args?["mutationProbe"]?.boolValue == true
        if !scoped && !probe { noteApplicationRequest() }
        if request.method.hasSuffix(".cancelConnect") {
            // Record the cancellation before handing the answer to another
            // queue. The targeted operation can still be waiting for its turn.
            let reply = cancelConnect(request)
            statusQueue.async { completion(reply) }
            return
        }
        if (!scoped || request.method == TunnelMethod.sessionRestarting) && isConcurrent(request.method) {
            statusQueue.async { [weak self] in
                guard let self = self else {
                    completion(.failure(request.id, TunnelError("broker_unavailable")))
                    return
                }
                completion(self.answerConcurrent(request))
            }
            return
        }
        let transaction = restoreRecord.sessionID
        let takesOver = PacketTunnelProvider.takesOverRecovery(request.method)
        let saved = scoped ? savedConfiguration : nil
        stateLock.lock()
        // Check the generation under the very lock that protects recovery.
        // A stale request must not even cancel a replay or defer its timer.
        if let error = SessionMutation.refusal(request, live: mutationTarget, saved: saved, plan: planInForce.generation) {
            stateLock.unlock()
            statusQueue.async { completion(.failure(request.id, error)) }
            return
        }
        if owner.isOtherFamilyStop(request.method) {
            stateLock.unlock()
            statusQueue.async { completion(.success(request.id)) }
            return
        }
        let accepted = pendingSerial < PacketTunnelProvider.maximumQueuedRequests
        if accepted { pendingSerial += 1 }
        if accepted && scoped { applicationSeenAtMs = MonotonicClock.nowMs() }
        if accepted && takesOver {
            pendingTakeovers += 1
            replayPending = false
            if replayInFlight {
                // The replay ahead of this request ends at once, whatever
                // its family. Under `stateLock`: the token is the replay's
                // for as long as `replayInFlight` holds, and a replay that
                // has not armed it yet reads `replayInterrupted`.
                replayInterrupted = true
                cancellation.request()
            }
        }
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
            let finish: (TunnelReply) -> Void = { reply in
                self.stateLock.lock()
                self.pendingSerial -= 1
                if takesOver { self.pendingTakeovers -= 1 }
                self.stateLock.unlock()
                completion(reply)
            }
            guard transaction == self.restoreRecord.sessionID else {
                finish(self.obsoleteSessionReply(request))
                return
            }
            if scoped {
                // A connection ahead of this message may have handed the
                // running session over to another account.
                self.stateLock.lock()
                let live = self.mutationTarget
                let plan = self.planInForce.generation
                self.stateLock.unlock()
                if let error = SessionMutation.refusal(request, live: live, saved: self.savedConfiguration, plan: plan) {
                    finish(.failure(request.id, error))
                    return
                }
            }
            // A handoff ahead of this queued stop can have changed ownership.
            if self.currentOwner.isOtherFamilyStop(request.method) {
                finish(.success(request.id))
            } else {
                self.processSerial(request, completion: finish)
            }
            if takesOver && transaction == self.restoreRecord.sessionID { self.followStandby() }
        }
    }

    /// Runner must not renew a successor's epoch to work around an old
    /// provider's refusal to remove an identity.
    private func obsoleteSessionReply(_ request: TunnelRequest) -> TunnelReply {
        let code = SessionMutation.protects(request) ? "connection_cancelled" : "broker_unavailable"
        return .failure(request.id, TunnelError(code))
    }

    /// Serves one request on the work queue (application messages, the
    /// start request and the restore record). Returns once it is complete,
    /// so the queue serializes engine operations like Windows' tunnel_mutex.
    /// `acceptedBefore`: the restore record, a request that the server
    /// authorization gate accepted when it connected.
    func processSerial(_ request: TunnelRequest, acceptedBefore: Bool = false, completion: (TunnelReply) -> Void) {
        if isStopping {
            // Nothing starts once the session stops; a Disconnect still
            // releases.
            if PacketTunnelProvider.endingMethods.contains(request.method) {
                let cleared = clearRestoreRecord(after: request.method)
                if PacketTunnelProvider.releasingMethods.contains(request.method) { ledger.markReleased() }
                if !cleared && restoreRecord.session.isSuperseded {
                    completion(obsoleteSessionReply(request))
                } else {
                    completion(cleared ? .success(request.id) : .failure(request.id, TunnelError("storage_failure")))
                }
            } else {
                let code = PacketTunnelProvider.cancellableMethods.contains(request.method)
                    ? "connection_cancelled" : "broker_unavailable"
                completion(.failure(request.id, TunnelError(code)))
            }
            return
        }
        guard !restoreRecord.session.isSuperseded else {
            completion(obsoleteSessionReply(request))
            return
        }
        completion(routeTraced(request, acceptedBefore: acceptedBefore))
    }

    // MARK: Serial requests (PB Dispatch)

    /// `route`, with the operation and its failure in the native trace.
    private func routeTraced(_ request: TunnelRequest, acceptedBefore: Bool) -> TunnelReply {
        localTrace.withRequest(request, replay: acceptedBefore) {
            if acceptedBefore { localTrace.record(area: "broker", event: "restore_started") }
            if !PacketTunnelProvider.isQuiet(request.method) { localTrace.stage("request_decoded") }
            localTrace.operation(request.method, state: "started")
            let reply = route(request, acceptedBefore: acceptedBefore)
            if !reply.ok, let error = reply.error { localTrace.diagnostic(request.method, error: error) }
            localTrace.operation(request.method, state: reply.ok ? "succeeded" : "failed")
            return reply
        }
    }

    private func route(_ original: TunnelRequest, acceptedBefore: Bool) -> TunnelReply {
        var request = original
        let method = request.method
        if method == TunnelMethod.sessionRenewStealth { return renewStealth(request) }
        if method == TunnelMethod.sessionCommitRestore {
            guard options.current.killSwitch, let token = request.args?.stringValue,
                  restoreRecord.commit(token: token, epoch: request.epoch) else {
                return .failure(request.id, TunnelError("storage_failure"))
            }
            return .success(request.id)
        }
        if method.hasPrefix("session.") { return answerConcurrent(request) }
        guard let controller = controller(for: method) else { return PacketTunnelProvider.unknownMethod(request.id) }

        let family = method.hasPrefix(TunnelMethod.wireguardPrefix) ? "wireguard" : "openvpn"
        let cancellable = PacketTunnelProvider.cancellableMethods.contains(method)
        // Arm before preparation. A reconnect that falls back to the saved
        // record keeps its token across both parts of the same request.
        let takesToken = cancellable || PacketTunnelProvider.prepareMethods.contains(method)
        let ownsToken = takesToken && !cancellation.isInFlight
        if ownsToken {
            if acceptedBefore {
                cancellation.begin()
            } else {
                cancellation.begin(family: family, requestID: request.id)
            }
            stateLock.lock()
            connectInFlight = cancellable
            if replayInFlight && replayInterrupted { cancellation.request() }
            stateLock.unlock()
        }
        defer {
            if ownsToken {
                stateLock.lock()
                connectInFlight = false
                stateLock.unlock()
                cancellation.end()
            }
        }
        if takesToken && cancellation.isRequested {
            return .failure(request.id, TunnelError("connection_cancelled"))
        }

        // A server rejection must not bring the previous account back.
        if cancellable && !acceptedBefore && !restoreRecord.retainOnlyAccount(of: request) {
            return .failure(request.id, TunnelError("storage_failure"))
        }

        // Audit M4: the provider, not only the application, decides whether
        // a connect request names an acceptable server configuration.
        let policy = ServerAuthorization.productionPolicy(acceptedBefore: acceptedBefore)
        switch ServerAuthorization.gate(method: method, arguments: request.args, policy: policy) {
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

        // Imports and reconnects install their own protection at the
        // controller's commit point, once the new profile is validated.
        if PacketTunnelProvider.prepareMethods.contains(method),
           let reply = prepareProtection(request) { return reply }

        if takesToken && cancellation.isRequested {
            return .failure(request.id, TunnelError("connection_cancelled"))
        }
        localTrace.stage("\(family)_dispatch")
        let transaction = restoreRecord.sessionID
        var reply: TunnelReply
        if acceptedBefore && method == TunnelMethod.openvpn("importAndConnect") {
            reply = openVpn.importAndConnect(request, restoring: true)
        } else {
            reply = controller.handle(request)
        }
        guard transaction == restoreRecord.sessionID else {
            return obsoleteSessionReply(request)
        }
        localTrace.stage("\(family)_complete")
        // The direct reply and a later confirmation must identify the
        // same activation, even if persisting its record takes a long time.
        noteConnectionOwner(request, reply: &reply)
        // A slow Keychain write or delayed reply must not hide a successful
        // connect. The receipt is invalidated as soon as its engine stops.
        if TunnelMethod.usesWireGuardDeadline(method) {
            wireGuard.rememberConnection(request, reply: reply)
        }
        if let failure = updateRestoreRecord(after: request, reply: reply) {
            return failure
        }
        let openVpnReconnect = method == TunnelMethod.openvpn("reconnect")
        let refusedCache = openVpnReconnect && OpenVpnReply.isProfileRejection(reply.error?.code ?? "")
        if method.hasSuffix(".reconnect"), (reply.ok && reply.result?.boolValue == false) || refusedCache, !isStopping,
           let replay = restoreFallback(for: request) {
            // A session restarted without the application has no reconnect
            // cache: the restore record of the same identity resumes it. A
            // failed replay answers false, so the application runs its full
            // connect. A cancellation, stop or definitive profile rejection
            // is answered as such, never as nothing to resume.
            TunnelLog.provider.info("provider reconnect_from_record")
            let replayed = routeTraced(replay, acceptedBefore: true)
            if replayed.ok {
                return .success(request.id, .bool(true), mutationGeneration: replayed.mutationGeneration)
            }
            TunnelLog.provider.error(
                "provider reconnect_from_record_failed \(replayed.error?.code ?? "unknown", privacy: .public)")
            if let error = replayed.error,
               error.code == "connection_cancelled" || (openVpnReconnect && OpenVpnReply.isProfileRejection(error.code)) {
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
    /// saved profile. The protection is that of the prepare that came
    /// before, with the reconnect's IPv4-only choice.
    private func restoreFallback(for request: TunnelRequest) -> TunnelRequest? {
        let protection = options.current.resumed(by: ArgumentMap(request.args))
        guard protection.killSwitch, let record = currentRecord().request,
              RestorePolicy.isCurrent(record, epoch: request.epoch) else { return nil }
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
        var replay = RestorePolicy.replay(of: record, protection: protection.arguments)
        if let deadline = request.wireGuardDeadlineMs, TunnelMethod.usesWireGuardDeadline(request.method) {
            replay.id = request.id
            replay.wireGuardDeadlineMs = deadline
        }
        return replay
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
        let running = engineRunning
        stateLock.unlock()
        guard !running else { return nil }
        options.current = protection
        setOwner(newOwner)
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

    // MARK: Restore record (DESIGN.md 2.6)

    /// Deletes the record when `method`, one of `endingMethods`, ends the
    /// connection it holds. A Disconnect does not have to read it.
    private func clearRestoreRecord(after method: String) -> Bool {
        if PacketTunnelProvider.releasingMethods.contains(method) {
            return restoreRecord.delete()
        }
        if method.hasSuffix(".suspendForMigration") {
            restoreRecord.discardPending()
            return true
        }
        return restoreRecord.deleteIfMatching { record in
            RestorePolicy.clearsRecord(method, of: record.method)
        }
    }

    /// The record is the last connection that succeeded: only the next one
    /// replaces it. An attempt that fails, also with another protocol or
    /// another server, keeps it.
    private func updateRestoreRecord(after request: TunnelRequest, reply: TunnelReply) -> TunnelReply? {
        let method = request.method
        if PacketTunnelProvider.endingMethods.contains(method) {
            let cleared = clearRestoreRecord(after: method)
            if PacketTunnelProvider.releasingMethods.contains(method) {
                ledger.markReleased()
                endReleasedSession()
            }
            if !cleared && restoreRecord.session.isSuperseded { return obsoleteSessionReply(request) }
            if !cleared && reply.ok { return .failure(request.id, TunnelError("storage_failure")) }
            return nil
        }
        // A request that ends after the stop began leaves the record to the
        // stop. The seal refuses a save that races it, which is no reason to
        // delete the record of a restart.
        if isStopping { return nil }
        if reply.ok && (PacketTunnelProvider.prepareMethods.contains(method) ||
                        PacketTunnelProvider.cancellableMethods.contains(method)) {
            // The application uses the session: an earlier Disconnect that
            // did not stop it no longer releases it.
            ledger.markRunning()
        }
        if reply.ok && PacketTunnelProvider.restorableMethods.contains(method) {
            restoreRecord.discardPending()
            if options.current.killSwitch && restoreRecord.stage(request) { return nil }
            // Only behind the kill switch may the provider reconnect by
            // itself; otherwise no key is kept at rest.
            if !options.current.killSwitch || (!restoreRecord.save(request) && !isStopping) {
                restoreRecord.delete()
            }
            return nil
        }
        if reply.ok && method.hasSuffix(".reconnect") {
            // WireGuard and OpenVPN resume the connection of their record,
            // or answer false. AmneziaWG also resumes from the application's
            // saved profile, without any record or behind that of another
            // protocol.
            if reply.result?.boolValue == true, options.current.killSwitch, wireGuard.isAmneziaWgRunning,
               let record = RestorePolicy.amneziaWgRecord(from: request, protection: options.current.arguments),
               !restoreRecord.save(record) && !isStopping {
                restoreRecord.delete()
            }
            return nil
        }
        // Turned off by a prepare, or by a connection that failed: no key
        // is kept at rest without the kill switch.
        if let map = ArgumentMap(request.args), !map.bool("killSwitch", default: true),
           currentPhase != .tunnel {
            restoreRecord.delete()
        }
        return nil
    }

    /// The application renewed the access of the running Stealth tunnel: the
    /// restore record takes its entry, for a replay without the application.
    /// The tunnel keeps the one it connected with. A record that cannot be
    /// written stays as it was.
    private func renewStealth(_ request: TunnelRequest) -> TunnelReply {
        guard let entries = request.args?["entries"]?.arrayValue, !entries.isEmpty,
              entries.allSatisfy({ $0.objectValue.flatMap(StealthProfile.decode) != nil }) else {
            return .failure(request.id, WireGuardFailure.invalidConfiguration.error())
        }
        if options.current.killSwitch, let record = currentRecord().request,
           let renewed = RestorePolicy.renewStealth(record, with: request), restoreRecord.save(renewed) {
            TunnelLog.provider.info("provider restore_record_renewed")
        }
        return .success(request.id)
    }

    /// The application stops the session as soon as its Disconnect is
    /// answered. When it ended in between (a crash, a forced quit), nothing
    /// else would lift the blocking standby: the session ends by itself
    /// then, unless the application uses it again. On-demand's starts are
    /// refused after a release, should macOS have refused to save it off.
    private func endReleasedSession() {
        workQueue.asyncAfter(deadline: .now() + PacketTunnelProvider.releasedSessionGrace) { [weak self] in
            guard let self = self, self.ledger.isReleased, !self.isStopping else { return }
            TunnelLog.provider.info("provider released_session_ended")
            self.cancelTunnelWithError(nil)
        }
    }

    // MARK: Concurrent requests

    /// Answers a status-queue request (also used when one reaches the
    /// serial path).
    func answerConcurrent(_ request: TunnelRequest) -> TunnelReply {
        let method = request.method
        switch method {
        case TunnelMethod.sessionStatus:
            let observe = request.args?["mutationProbe"]?.boolValue != true
            return sessionStatusReply(request, observePeer: observe)
        case TunnelMethod.sessionWireGuardResult:
            stateLock.lock()
            let active = !stopping && owner.isWireGuardFamily && phase == .tunnel && engineRunning
            stateLock.unlock()
            guard active, let receipt = wireGuard.confirmConnection(for: request.args?.stringValue) else {
                return .failure(request.id, TunnelError("broker_unavailable"))
            }
            return .success(request.id, receipt.result, mutationGeneration: receipt.mutationGeneration)
        case TunnelMethod.sessionSnapshot:
            guard let snapshot = sessionSnapshot(requester: request.secret?["diagnosticUser"]?.stringValue) else {
                return .failure(request.id, TunnelError("runtime_status_unavailable"))
            }
            return .success(request.id, snapshot)
        case TunnelMethod.sessionTrace:
            return .success(request.id, traceReply(request.args))
        case TunnelMethod.sessionRestarting:
            let saved = savedConfiguration
            stateLock.lock()
            if let error = SessionMutation.refusal(request, live: mutationTarget, saved: saved) {
                stateLock.unlock()
                return .failure(request.id, error)
            }
            let now = MonotonicClock.nowMs()
            restartAnnouncedAtMs = now
            applicationSeenAtMs = now
            stateLock.unlock()
            TunnelLog.provider.info("provider restart_announced")
            return .success(request.id)
        case TunnelMethod.wireguard("resolveApiAddresses"):
            return resolveApiAddresses(request)
        default:
            if method.hasSuffix(".cancelConnect") { return cancelConnect(request) }
            guard let controller = controller(for: method) else { return PacketTunnelProvider.unknownMethod(request.id) }
            if method.hasSuffix(".trafficStatistics") {
                stateLock.lock()
                let active = owner.reportsTraffic(for: method, phase: phase, running: engineRunning)
                stateLock.unlock()
                guard active else { return .success(request.id, .null) }
            }
            return controller.handle(request)
        }
    }

    /// session.status (spec 14.3). An ownership probe reads the existing
    /// health sample without advancing another desktop's observation.
    private func sessionStatusReply(_ request: TunnelRequest, observePeer: Bool) -> TunnelReply {
        stateLock.lock()
        let observe = observePeer && owner.isWireGuardFamily && phase == .tunnel && engineRunning
        let before = planInForce.generation
        stateLock.unlock()
        let observed = observe ? wireGuard.observePeerHealth() : nil
        stateLock.lock()
        if let refusal = SessionMutation.probeRefusal(
            expectedUser: request.secret?["expectedUser"]?.stringValue, live: mutationTarget
        ) {
            stateLock.unlock()
            return .failure(request.id, refusal)
        }
        let currentOwner = owner
        let currentPhase = phase
        let running = engineRunning
        let healthy = before == planInForce.generation ? observed ?? peerHealthy : peerHealthy
        let unrouted = splitRangesUnrouted
        let inFlight = connectInFlight
        let generation = mutationTarget?.generation
        let sessionGeneration = SessionMutation.displayedGeneration(plan: planInForce.generation, live: mutationTarget)
        let protection = options.current
        let applied = confirmedProtection(protection)
        stateLock.unlock()
        let status = TunnelSessionStatus(
            owner: currentOwner,
            phase: currentPhase,
            killSwitch: protection.killSwitch,
            ipv4Only: protection.ipv4Only,
            engineRunning: running,
            peerHealthy: running ? healthy : nil,
            connectInFlight: inFlight,
            relayPort: relay.activePort,
            splitTunnelRangesUnrouted: currentPhase == .tunnel && running ? unrouted : nil,
            mutationGeneration: generation,
            sessionGeneration: sessionGeneration,
            appliedProtection: applied
        )
        return .success(request.id, PacketTunnelProvider.jsonValue(status) ?? .null)
    }

    /// `<family>.cancelConnect` (L-Cancel): targets the request IDs the
    /// application assigned before sending work to this provider.
    private func cancelConnect(_ request: TunnelRequest) -> TunnelReply {
        guard controller(for: request.method) != nil else { return PacketTunnelProvider.unknownMethod(request.id) }
        let family = request.method.hasPrefix(TunnelMethod.openvpnPrefix) ? "openvpn" : "wireguard"
        var cancelled = false
        if let ids = request.args?["requestIds"]?.arrayValue {
            for id in ids.prefix(PacketTunnelProvider.maximumQueuedRequests) {
                if let value = id.stringValue, cancellation.request(family: family, requestID: value) {
                    cancelled = true
                }
            }
        } else if request.args == nil {
            cancelled = cancellation.request(family: family, requestID: nil)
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
    /// the physical network and offers the loopback relay. Every request asks
    /// the resolvers: the application keeps the answer for 30 s, and asks
    /// again when no connection worked with it.
    private func resolveApiAddresses(_ request: TunnelRequest) -> TunnelReply {
        guard EngineHandoff.canOfferRelay(in: currentPhase) else { return .success(request.id, .array([])) }
        guard let addresses = resolver.resolveApiAddresses(ipv4Only: options.current.ipv4Only) else {
            return .failure(request.id, TunnelError.stage("api_bootstrap_unavailable", "resolution"))
        }
        guard let endpoint = relay.activate(addresses: addresses) else {
            return .failure(request.id, TunnelError.stage("api_bootstrap_unavailable", "relay"))
        }
        // The stop that began meanwhile may have released the relay already.
        if isStopping {
            relay.deactivate(release: true)
            return .failure(request.id, TunnelError.stage("api_bootstrap_unavailable", "relay"))
        }
        // A tunnel that came up meanwhile carries the API itself.
        if !EngineHandoff.canOfferRelay(in: currentPhase) {
            relay.deactivate()
            return .success(request.id, .array([]))
        }
        return .success(request.id, .array([.string(endpoint)]))
    }
}

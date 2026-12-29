// SPDX-License-Identifier: MPL-2.0
//
// MethodChannel "com.fuzevpn/wireguard": the 24 methods of the Windows
// channel (wireguard_tunnel.cpp RegisterWireGuardChannel and the broker's
// HandleWireGuardPrivilegedCall), with the same arguments, results and error
// codes. The application answers identity, availability and status methods
// itself and forwards the tunnel work to the packet tunnel extension
// (wireguard-channel spec §14.5).

import FlutterMacOS
import Foundation
import NetworkExtension
import os

final class WireGuardChannel {
    static let channelName = "com.fuzevpn/wireguard"
    /// Version of the xray-core fork linked into the extension; identical to
    /// what the Windows helper reports for the same fork.
    static let stealthEngineVersion = "26.11.9"

    private static var registered: [AnyObject] = []

    private let controller = TunnelController.shared
    private let log = Logger(subsystem: "com.fuzevpn.mac", category: "wireguard")

    static func register(with messenger: FlutterBinaryMessenger) {
        let channel = FlutterMethodChannel(name: channelName, binaryMessenger: messenger)
        let handler = WireGuardChannel()
        channel.setMethodCallHandler { call, result in
            handler.handle(call, result: result)
        }
        registered.append(channel)
        registered.append(handler)
        TunnelController.shared.start()
    }

    // MARK: Errors

    /// Messages of the Windows PublicFailure table (Dart maps the codes and
    /// never shows these texts).
    private static let messages: [String: String] = [
        "runtime_unavailable": "L’installation de FuzeVPN est incomplète. Réinstallez l’application.",
        "key_unavailable": "L’identité sécurisée de cet appareil ne peut pas être utilisée.",
        "storage_failure": "FuzeVPN ne peut pas préparer la configuration sécurisée.",
        "permission_denied": "macOS doit autoriser FuzeVPN à configurer le tunnel VPN.",
        "invalid_configuration": "La configuration reçue du service VPN est invalide.",
        "tunnel_failure": "Le tunnel VPN n’a pas pu être démarré.",
        "network_protection_failed": "macOS n’a pas pu activer la protection contre les fuites réseau.",
        "tunnel_handshake_timeout": "Le serveur VPN n’a pas confirmé la connexion sécurisée.",
        "stealth_transport_failed": "La connexion en mode furtif a échoué.",
        "tunnel_active": "Déconnectez le VPN avant de changer de compte.",
        "connection_cancelled": "La connexion VPN a été annulée.",
        "runtime_owned_by_another_user": "Le VPN a été connecté depuis un autre compte de ce Mac.",
    ]

    private static func failure(_ error: TunnelError) -> TunnelError {
        guard error.message == nil, let message = messages[error.code] else { return error }
        var described = error
        described.message = message
        return described
    }

    private static func failure(_ code: String) -> TunnelError {
        failure(TunnelError(code))
    }

    private static func complete(_ reply: OnceResult, _ result: Result<JSONValue, TunnelError>) {
        switch result {
        case .success(let value): reply.success(value.anyValue)
        case .failure(let error): reply.failure(failure(error))
        }
    }

    private static func complete(_ reply: OnceResult, _ error: TunnelError?) {
        if let error = error {
            reply.failure(failure(error))
        } else {
            reply.success(nil)
        }
    }

    // MARK: Dispatch

    private func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        let reply = OnceResult(result)
        let arguments = ChannelArguments(call)
        switch call.method {
        case "activeProtocol": activeProtocol(reply)
        case "cancelConnect": cancelConnect(reply)
        case "connect": connect(arguments, stealth: false, reply: reply)
        case "connectAmneziaWg": connectAmneziaWg(arguments, reply: reply)
        case "connectStealth": connect(arguments, stealth: true, reply: reply)
        case "disconnect": disconnect(arguments, reply: reply)
        case "getOrCreateAmneziaWgPublicKey": getOrCreateAmneziaWgPublicKey(arguments, reply: reply)
        case "getOrCreatePublicKey": getOrCreatePublicKey(arguments, reply: reply)
        case "isAmneziaWgAvailable": reply.success(SystemExtensionActivator.shared.isExtensionBundlePresent)
        case "isConnected": isConnected(reply)
        case "isNetworkProtectionActive": isNetworkProtectionActive(reply)
        case "networkProtectionStatus": networkProtectionStatus(reply)
        case "prepareAmneziaWgConnection": prepare(arguments, amneziaWg: true, reply: reply)
        case "prepareConnection": prepare(arguments, amneziaWg: false, reply: reply)
        case "prepareIdentityForAccount": prepareIdentityForAccount(arguments, reply: reply)
        case "reconnect": reconnect(arguments, reply: reply)
        case "recreateIdentityForAccount": recreateIdentityForAccount(arguments, reply: reply)
        case "releaseRuntimeAsAdministrator":
            // No per-user runtime ownership on macOS (DESIGN §2.14).
            reply.success(["status": "unsupported", "win32_error": 0] as [String: Any])
        case "renewStealth": renewStealth(arguments, reply: reply)
        case "resetAmneziaWgIdentity": resetAmneziaWgIdentity(arguments, reply: reply)
        case "resetIdentity": resetIdentity(reply)
        case "resolveApiAddresses": resolveApiAddresses(reply)
        case "stealthEngineVersion":
            reply.success(SystemExtensionActivator.shared.isExtensionBundlePresent
                ? WireGuardChannel.stealthEngineVersion : nil)
        case "suspendForMigration": suspendForMigration(reply)
        case "trafficStatistics": trafficStatistics(reply)
        default: result(FlutterMethodNotImplemented)
        }
    }

    /// Queues `work` behind the other tunnel operations; answers
    /// `broker_busy` when the queue is full.
    private func serialized(_ reply: OnceResult, _ work: @escaping TunnelController.QueuedOperation) {
        if !controller.enqueue(work) {
            reply.failure(TunnelError("broker_busy"))
        }
    }

    /// Queues a cancellable prepare or connect-class call. `finish` ends the
    /// attempt, answers and releases the queue.
    private func attemptSerialized(
        _ reply: OnceResult,
        _ work: @escaping (_ attempt: ConnectAttempt, _ finish: @escaping (Result<JSONValue, TunnelError>) -> Void) -> Void
    ) {
        let attempt = controller.beginAttempt(.wireguard)
        attempt.onCancel {
            reply.failure(WireGuardChannel.failure("connection_cancelled"))
        }
        let accepted = controller.enqueue { done in
            let finish: (Result<JSONValue, TunnelError>) -> Void = { result in
                self.controller.endAttempt(attempt)
                WireGuardChannel.complete(reply, result)
                done()
            }
            guard !attempt.isCancelled else {
                finish(.failure(TunnelError("connection_cancelled")))
                return
            }
            work(attempt, finish)
        }
        if !accepted {
            controller.endAttempt(attempt)
            reply.failure(TunnelError("broker_busy"))
        }
    }

    /// Tells a running session that a local identity changed, so that it
    /// drops its reconnect caches and its restore record (DESIGN §2.6).
    /// Without a session that answers, the record is given up through the
    /// configuration, for the next start (TunnelController). Report a
    /// partial cleanup even when the local Keychain operation succeeded.
    private func notifyIdentityChange(
        _ method: String,
        arguments: JSONValue? = nil,
        completion: @escaping (TunnelError?) -> Void
    ) {
        guard controller.isSessionRunning else {
            controller.forgetRestoreRecord(completion: completion)
            return
        }
        controller.send(
            method: TunnelMethod.wireguard(method), args: arguments, secret: nil,
            timeout: TunnelController.Timeout.cancel
        ) { result in
            guard case .failure(let error) = result else {
                completion(nil)
                return
            }
            if error.code == "runtime_owned_by_another_user" {
                completion(nil)
                return
            }
            if error.code == "connection_cancelled" {
                completion(error)
                return
            }
            self.log.info("identity change notice not delivered: \(error.code, privacy: .public)")
            self.controller.forgetRestoreRecord(completion: completion)
        }
    }

    private static func accountArgument(_ arguments: ChannelArguments?) -> String? {
        guard let account = arguments?.string("accountId"), FuzeValidation.isAccountID(account) else {
            return nil
        }
        return account
    }

    // MARK: 1. activeProtocol

    private func activeProtocol(_ reply: OnceResult) {
        controller.currentStatus(unavailable: { reply.failure(TunnelError("runtime_status_unavailable")) }) { status in
            guard TunnelController.isRunning(status) else {
                reply.success(nil)
                return
            }
            self.controller.sessionStatus { result in
                switch result {
                case .success(let session):
                    reply.success(session.owner.isWireGuardFamily ? session.owner.rawValue : nil)
                case .failure:
                    let now = self.controller.vpnStatus
                    let transitional: [NEVPNStatus] = [.connecting, .reasserting, .disconnecting]
                    if transitional.contains(now) {
                        let owner = self.controller.savedOwner
                        reply.success(owner?.isWireGuardFamily == true ? owner?.rawValue : nil)
                    } else if !TunnelController.isRunning(now) {
                        reply.success(nil)
                    } else {
                        reply.failure(TunnelError("runtime_status_unavailable"))
                    }
                }
            }
        }
    }

    // MARK: 2. cancelConnect

    private func cancelConnect(_ reply: OnceResult) {
        controller.cancelConnect(family: .wireguard) { cancelled in
            reply.success(["cancelled": cancelled] as [String: Any])
        }
    }

    // MARK: 3/5. connect, connectStealth

    private func connect(_ arguments: ChannelArguments?, stealth: Bool, reply: OnceResult) {
        guard var received = arguments?.object else {
            reply.failure(WireGuardChannel.failure("invalid_configuration"))
            return
        }
        // An automatic resume of Dart (absent or not a bool: the user's).
        // Stays in the application.
        let automaticResume = received.removeValue(forKey: "automaticResume")?.boolValue ?? false
        let object = received
        guard let activation = WireGuardActivation.decode(object) else {
            reply.failure(WireGuardChannel.failure("invalid_configuration"))
            return
        }
        var claimed: StealthAttempt?
        if stealth {
            guard let decoded = StealthAttempt.decode(object) else {
                reply.failure(WireGuardChannel.failure("invalid_configuration"))
                return
            }
            claimed = decoded
        }
        attemptSerialized(reply) { attempt, finish in
            // The account comes from the stored binding, never from Dart.
            let identity: WireGuardIdentity
            switch IdentityStore.readWireGuard() {
            case .failure(let error):
                finish(.failure(error))
                return
            case .success(nil):
                finish(.failure(TunnelError("key_unavailable")))
                return
            case .success(let stored?):
                identity = stored
            }
            if let claimed = claimed,
               claimed.accountId != identity.account || claimed.clientPublicKey != identity.publicKey {
                finish(.failure(TunnelError("key_unavailable")))
                return
            }
            let request = ConnectRequest(
                plan: SessionPlan(owner: stealth ? .stealth : .wireguard, protection: activation.protection),
                prepare: TunnelRequest(
                    method: TunnelMethod.wireguard("prepareConnection"),
                    args: ProtectionOptions.prepareArguments(from: object, stealth: stealth)
                ),
                method: TunnelMethod.wireguard(stealth ? "connectStealth" : "connect"),
                arguments: .object(object),
                secret: .object(identity.secret)
            )
            self.controller.connect(
                request, automaticResume: automaticResume, attempt: attempt, completion: finish
            )
        }
    }

    // MARK: 4. connectAmneziaWg

    private func connectAmneziaWg(_ arguments: ChannelArguments?, reply: OnceResult) {
        guard var received = arguments?.object else {
            reply.failure(WireGuardChannel.failure("invalid_configuration"))
            return
        }
        // An automatic resume of Dart (absent or not a bool: the user's).
        // Stays in the application, out of the saved profile too.
        let automaticResume = received.removeValue(forKey: "automaticResume")?.boolValue ?? false
        let object = received
        guard let configuration = AmneziaWgConfiguration.decode(object) else {
            reply.failure(WireGuardChannel.failure("invalid_configuration"))
            return
        }
        attemptSerialized(reply) { attempt, finish in
            guard let keys = IdentityStore.amneziaWgIdentity(
                account: configuration.accountId, create: false, engineRunning: true
            ) else {
                finish(.failure(TunnelError("key_unavailable")))
                return
            }
            let transaction = configuration.protection.killSwitch ? UUID().uuidString : nil
            var secret: [String: JSONValue] = [
                "privateKey": .string(keys.privateKey),
                "binding": .object([
                    "user": .string(IdentityKeychain.userBinding),
                    "account": .string(configuration.accountId),
                    "publicKey": .string(keys.publicKey),
                ]),
            ]
            if let transaction = transaction { secret[TunnelIPC.restoreTransaction] = .string(transaction) }
            let request = ConnectRequest(
                plan: SessionPlan(owner: .amneziawg, protection: configuration.protection),
                prepare: TunnelRequest(
                    method: TunnelMethod.wireguard("prepareAmneziaWgConnection"),
                    args: ProtectionOptions.prepareArguments(from: object, stealth: false)
                ),
                method: TunnelMethod.wireguard("connectAmneziaWg"),
                arguments: .object(object),
                secret: .object(secret)
            )
            self.controller.connect(request, automaticResume: automaticResume, attempt: attempt) { result in
                guard case .success(let value) = result else {
                    finish(result)
                    return
                }
                if IdentityStore.saveAmneziaWgProfile(arguments: .object(object), publicKey: keys.publicKey) {
                    self.controller.commitRestore(transaction) { finish(.success(value)) }
                    return
                }
                // RememberAmneziaWgProfile failing fails the connection
                // (WT:1578): stop the engine, then the usual failure cleanup.
                let error = TunnelError.stage("storage_failure", "amneziawg_profile")
                self.controller.endFailedLocalCommit(
                    error,
                    retainsProtection: configuration.protection.retainsProtectionAfterFailure,
                    attempt: attempt,
                    completion: finish
                )
            }
        }
    }

    // MARK: 6. disconnect

    private func disconnect(_ arguments: ChannelArguments?, reply: OnceResult) {
        guard let arguments = arguments, let scope = DisconnectScope(arguments.value) else {
            reply.failure(TunnelError("invalid_argument"))
            return
        }
        serialized(reply) { done in
            self.controller.disconnect(
                family: .wireguard, stopTimeoutCode: "tunnel_failure",
                onlyCurrentUser: scope.onlyCurrentUser, sharedSession: scope.sharedSession,
                expectedSessionGeneration: scope.expectedSessionGeneration
            ) { error in
                WireGuardChannel.complete(reply, error)
                done()
            }
        }
    }

    // MARK: 7. getOrCreateAmneziaWgPublicKey

    private func getOrCreateAmneziaWgPublicKey(_ arguments: ChannelArguments?, reply: OnceResult) {
        guard let account = WireGuardChannel.accountArgument(arguments) else {
            reply.failure(WireGuardChannel.failure("key_unavailable"))
            return
        }
        serialized(reply) { done in
            if let keys = IdentityStore.amneziaWgIdentity(account: account, create: false, engineRunning: true) {
                reply.success(keys.publicKey)
                done()
                return
            }
            self.controller.engineRunning(where: { $0.owner == .amneziawg && $0.engineRunning }) { running in
                // An unreadable status counts as a running engine: a key is
                // never replaced under a live AmneziaWG tunnel.
                if let keys = IdentityStore.amneziaWgIdentity(
                    account: account, create: true, engineRunning: running != false
                ) {
                    reply.success(keys.publicKey)
                } else {
                    reply.failure(WireGuardChannel.failure("key_unavailable"))
                }
                done()
            }
        }
    }

    // MARK: 8. getOrCreatePublicKey

    private func getOrCreatePublicKey(_ arguments: ChannelArguments?, reply: OnceResult) {
        guard let account = WireGuardChannel.accountArgument(arguments) else {
            reply.failure(WireGuardChannel.failure("key_unavailable"))
            return
        }
        serialized(reply) { done in
            let complete: (Result<String, TunnelError>) -> Void = { result in
                WireGuardChannel.complete(reply, result.map { JSONValue.string($0) })
                done()
            }
            switch IdentityStore.readWireGuard() {
            case .failure(let error):
                complete(.failure(error))
                return
            case .success(let identity?) where identity.account == account:
                complete(.success(identity.publicKey))
                return
            default:
                break
            }
            // Missing identity or another account: replace it, keeping the
            // prepared protection (GetOrCreatePublicKey with release=false).
            self.replaceIdentity(account: account, renew: false, completion: complete)
        }
    }

    /// ResetIdentity(release=false) + CreateIdentityForAccount: a running
    /// WireGuard-family engine is suspended first (standby is kept). The
    /// identity of another account is kept for its return; `renew` drops the
    /// one that `account` has.
    private func replaceIdentity(
        account: String,
        renew: Bool,
        completion: @escaping (Result<String, TunnelError>) -> Void
    ) {
        controller.engineRunning(where: { $0.owner.isWireGuardFamily && $0.engineRunning }) { running in
            let replace: () -> Void = {
                // Whatever the WireGuard item holds: the others may still be
                // those of another account.
                var failure = IdentityStore.switchAccount(to: account)
                if failure == nil, renew { failure = IdentityStore.deleteWireGuard() }
                if let error = failure {
                    completion(.failure(error))
                    return
                }
                let ready = IdentityStore.wireGuard(for: account).map { $0.publicKey }
                self.notifyIdentityChange("recreateIdentityForAccount") { error in
                    if let error = error { completion(.failure(error)) } else { completion(ready) }
                }
            }
            switch running {
            case .some(false):
                replace()
            case .none:
                completion(.failure(TunnelError("runtime_status_unavailable")))
            case .some(true):
                self.controller.send(
                    method: TunnelMethod.wireguard("suspendForMigration"), args: nil, secret: nil,
                    timeout: TunnelController.Timeout.control
                ) { result in
                    if case .failure(let error) = result {
                        completion(.failure(error))
                    } else {
                        replace()
                    }
                }
            }
        }
    }

    /// IsWireGuardSessionActive: a running session of the WireGuard family,
    /// an on-demand rule armed for it, or a state that cannot be read.
    private func wireGuardSessionActive(completion: @escaping (Bool) -> Void) {
        controller.currentStatus(unavailable: { completion(true) }) { status in
            if self.controller.sessionOfAnotherUser {
                completion(false)
                return
            }
            let savedOwner = self.controller.savedOwner ?? TunnelOwner.none
            if self.controller.isOnDemandEnabled && TunnelFamily.wireguard.reports(savedOwner) {
                completion(true)
                return
            }
            guard TunnelController.isRunning(status) else {
                completion(false)
                return
            }
            self.controller.sessionStatus { result in
                switch result {
                case .success(let session): completion(TunnelFamily.wireguard.reports(session.owner))
                case .failure: completion(true)
                }
            }
        }
    }

    // MARK: 10-12. Status

    private func isConnected(_ reply: OnceResult) {
        controller.isConnected(family: .wireguard) { result in
            switch result {
            case .success(let connected): reply.success(connected)
            case .failure(let error): reply.failure(WireGuardChannel.failure(error))
            }
        }
    }

    private func isNetworkProtectionActive(_ reply: OnceResult) {
        controller.networkProtectionStatus(family: .wireguard) { result in
            switch result {
            case .success(let status): reply.success(status["active"]?.boolValue ?? false)
            case .failure(let error): reply.failure(error)
            }
        }
    }

    private func networkProtectionStatus(_ reply: OnceResult) {
        controller.networkProtectionStatus(family: .wireguard) { result in
            switch result {
            case .success(let status): reply.success(JSONValue.object(status).anyValue)
            case .failure(let error): reply.failure(error)
            }
        }
    }

    // MARK: 13/14. prepareAmneziaWgConnection, prepareConnection

    private func prepare(_ arguments: ChannelArguments?, amneziaWg: Bool, reply: OnceResult) {
        guard var object = arguments?.object,
              let protection = ProtectionOptions.decode(object),
              !(amneziaWg && protection.split.isActive) else {
            reply.failure(WireGuardChannel.failure("invalid_configuration"))
            return
        }
        // `stealth` is ignored for AmneziaWG; absent or not a bool is false.
        let stealth = !amneziaWg && (object["stealth"]?.boolValue ?? false)
        // An automatic resume of Dart (absent or not a bool: the user's).
        // Stays in the application.
        let automaticResume = object.removeValue(forKey: "automaticResume")?.boolValue ?? false
        let owner: TunnelOwner = amneziaWg ? .amneziawg : (stealth ? .stealth : .wireguard)
        let request = TunnelRequest(
            method: TunnelMethod.wireguard(amneziaWg ? "prepareAmneziaWgConnection" : "prepareConnection"),
            args: .object(object)
        )
        attemptSerialized(reply) { attempt, finish in
            self.controller.admitRequest(automaticResume: automaticResume) { refusal in
                if let refusal = refusal {
                    finish(.failure(refusal))
                    return
                }
                // Nothing to block without kill switch nor IPv4-only (Dart
                // only prepares for those): no session is started for it.
                guard protection.blocksBeforeTunnel || self.controller.isSessionRunning else {
                    finish(.success(.null))
                    return
                }
                self.controller.prepare(
                    plan: SessionPlan(owner: owner, protection: protection),
                    request: request,
                    attempt: attempt,
                    completion: finish
                )
            }
        }
    }

    // MARK: 15. prepareIdentityForAccount

    private func prepareIdentityForAccount(_ arguments: ChannelArguments?, reply: OnceResult) {
        guard let account = WireGuardChannel.accountArgument(arguments) else {
            reply.failure(WireGuardChannel.failure("key_unavailable"))
            return
        }
        serialized(reply) { done in
            let complete: (TunnelError?) -> Void = { error in
                WireGuardChannel.complete(reply, error)
                done()
            }
            let damaged: Bool
            switch IdentityStore.readWireGuard() {
            case .failure(let error) where error.code == "key_unavailable":
                // A damaged identity serves no account. The sign-in goes on:
                // the next connection says so and offers a new one.
                damaged = true
            case .failure(let error):
                complete(error)
                return
            case .success(let identity?) where identity.account == account:
                // A change to another account may have stopped half-way: the
                // keys of this one come back. No session uses those that
                // leave.
                complete(IdentityStore.switchAccount(to: account))
                return
            default:
                damaged = false
            }
            // GetOrCreatePublicKey(release=true): refused while a WireGuard
            // session is active; nothing is stopped.
            self.wireGuardSessionActive { active in
                if active {
                    complete(damaged ? nil : TunnelError("tunnel_active"))
                    return
                }
                if let error = IdentityStore.switchAccount(to: account) {
                    complete(error)
                    return
                }
                if damaged {
                    complete(nil)
                    return
                }
                let ready = IdentityStore.wireGuard(for: account)
                self.notifyIdentityChange("recreateIdentityForAccount") { invalidationError in
                    switch ready {
                    case .failure(let error): complete(error)
                    case .success: complete(invalidationError)
                    }
                }
            }
        }
    }

    // MARK: 16. reconnect

    private func reconnect(_ arguments: ChannelArguments?, reply: OnceResult) {
        let forwarded = arguments?.value ?? .null
        attemptSerialized(reply) { attempt, finish in
            var secret: [String: JSONValue] = [:]
            if case .success(let identity?) = IdentityStore.readWireGuard() {
                secret.merge(identity.secret) { _, new in new }
            }
            if let profile = IdentityStore.amneziaWgReconnectProfile() {
                secret["amneziaWgProfile"] = profile
            }
            self.controller.reconnect(
                family: .wireguard,
                arguments: forwarded,
                secret: secret.isEmpty ? nil : .object(secret),
                requiresConnectedStatus: true,
                attempt: attempt,
                completion: finish
            )
        }
    }

    // MARK: 17. recreateIdentityForAccount

    private func recreateIdentityForAccount(_ arguments: ChannelArguments?, reply: OnceResult) {
        guard let account = WireGuardChannel.accountArgument(arguments) else {
            reply.failure(WireGuardChannel.failure("key_unavailable"))
            return
        }
        serialized(reply) { done in
            self.replaceIdentity(account: account, renew: true) { result in
                WireGuardChannel.complete(reply, result.map { _ in JSONValue.null })
                done()
            }
        }
    }

    // MARK: 19. resetAmneziaWgIdentity

    private func resetAmneziaWgIdentity(_ arguments: ChannelArguments?, reply: OnceResult) {
        guard let arguments = arguments else {
            reply.failure(TunnelError("invalid_argument", message: "Invalid account identifier."))
            return
        }
        // Windows local path: a non-empty map must carry a valid account;
        // anything else resets every AmneziaWG identity.
        var account: String?
        if let object = arguments.object, !object.isEmpty {
            guard let value = object["accountId"]?.stringValue, FuzeValidation.isAccountID(value) else {
                reply.failure(TunnelError("invalid_argument", message: "Invalid account identifier."))
                return
            }
            account = value
        }
        let forwarded = arguments.value
        serialized(reply) { done in
            self.controller.engineRunning(where: { $0.owner == .amneziawg && $0.engineRunning }) { running in
                if running != false {
                    reply.failure(WireGuardChannel.failure("tunnel_active"))
                    done()
                } else if IdentityStore.resetAmneziaWg(account: account) {
                    self.notifyIdentityChange("resetAmneziaWgIdentity", arguments: forwarded) { error in
                        WireGuardChannel.complete(reply, error)
                        done()
                    }
                } else {
                    reply.failure(TunnelError(
                        "storage_failure", message: "The AmneziaWG identity could not be removed."
                    ))
                    done()
                }
            }
        }
    }

    // MARK: 20. resetIdentity

    private func resetIdentity(_ reply: OnceResult) {
        serialized(reply) { done in
            self.wireGuardSessionActive { active in
                if active {
                    WireGuardChannel.complete(reply, TunnelError("tunnel_active"))
                    done()
                } else if let error = IdentityStore.deleteWireGuard() {
                    WireGuardChannel.complete(reply, error)
                    done()
                } else {
                    self.notifyIdentityChange("resetIdentity") { error in
                        WireGuardChannel.complete(reply, error)
                        done()
                    }
                }
            }
        }
    }

    // MARK: 21. resolveApiAddresses

    private func resolveApiAddresses(_ reply: OnceResult) {
        controller.currentStatus(unavailable: { reply.failure(TunnelError("runtime_status_unavailable")) }) { status in
            // No session, or no kill switch: the system DNS works. With the
            // kill switch the standby blocks everything but the split
            // exclusions, whatever the split mode.
            guard TunnelController.isRunning(status), self.controller.savedKillSwitch else {
                reply.success([String]())
                return
            }
            self.controller.sessionStatus { status in
                // Tunnel up: normal DNS through the tunnel. An unreadable
                // status leaves the decision to the provider.
                if case .success(let session) = status, session.phase == .tunnel {
                    reply.success([String]())
                    return
                }
                self.controller.send(
                    method: TunnelMethod.wireguard("resolveApiAddresses"), args: nil, secret: nil,
                    timeout: TunnelController.Timeout.resolve
                ) { result in
                    switch result {
                    case .failure(let error) where error.code == "api_bootstrap_unavailable":
                        reply.failure(error)
                    case .failure(let error):
                        reply.failure(TunnelError.stage("api_bootstrap_unavailable", error.code))
                    case .success(let value):
                        guard let addresses = ChannelArgumentReader.stringList(value),
                              addresses.count <= 16 else {
                            reply.failure(TunnelError.stage("api_bootstrap_unavailable", "provider_reply"))
                            return
                        }
                        reply.success(addresses)
                    }
                }
            }
        }
    }

    // MARK: 23. suspendForMigration

    private func suspendForMigration(_ reply: OnceResult) {
        serialized(reply) { done in
            self.controller.suspendForMigration(family: .wireguard) { error in
                WireGuardChannel.complete(reply, error)
                done()
            }
        }
    }

    // MARK: 24. trafficStatistics

    private func trafficStatistics(_ reply: OnceResult) {
        controller.trafficStatistics(family: .wireguard, allowsReasserting: false) { value in
            reply.success(value.anyValue)
        }
    }

    // MARK: 25. renewStealth

    /// macOS only: the access of the connected Stealth tunnel was renewed.
    /// The provider checks the entries and puts them in its restore record,
    /// in turn with its connections. It does nothing to the tunnel.
    private func renewStealth(_ arguments: ChannelArguments?, reply: OnceResult) {
        guard let object = arguments?.object else {
            reply.failure(WireGuardChannel.failure("invalid_configuration"))
            return
        }
        controller.send(
            method: TunnelMethod.sessionRenewStealth, args: .object(object), secret: nil,
            timeout: TunnelController.Timeout.control
        ) { result in
            WireGuardChannel.complete(reply, result)
        }
    }
}

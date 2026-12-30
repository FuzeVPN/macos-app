// SPDX-License-Identifier: MPL-2.0
//
// MethodChannel "com.fuzevpn/openvpn": the 14 methods of the Windows
// channel (openvpn_tunnel.cpp RegisterOpenVpnChannel and
// HandleOpenVpnPrivilegedCall), with the same arguments, results and error
// codes. The P-256 identity, its CSR and the certificate-to-identity
// selection live in the application (DESIGN §2.3); the OpenVPN engine runs
// in the packet tunnel extension and receives the private key only in the
// `secret` of importAndConnect and reconnect.

import CryptoKit
import FlutterMacOS
import Foundation
import Security
import os

final class OpenVpnChannel {
    static let channelName = "com.fuzevpn/openvpn"

    /// openvpn_tunnel.cpp Fail().
    static let operationFailed = "OpenVPN operation failed."
    /// disconnect and suspendForMigration failures (openvpn_tunnel.cpp:199, 209).
    static let shutdownUnconfirmed = "OpenVPN could not confirm tunnel shutdown."

    private static var registered: [AnyObject] = []

    private let controller = TunnelController.shared
    private let log = Logger(subsystem: "com.fuzevpn.app", category: "openvpn")

    /// The active identity was replaced or deleted since the last successful
    /// import (GetCsr's `reconnect_cache.reset()`): the extension's reconnect
    /// cache belongs to that key and must not be used. Main queue only.
    private var reconnectInvalidated = false

    static func register(with messenger: FlutterBinaryMessenger) {
        let channel = FlutterMethodChannel(name: channelName, binaryMessenger: messenger)
        let handler = OpenVpnChannel()
        channel.setMethodCallHandler { call, result in
            handler.handle(call, result: result)
        }
        registered.append(channel)
        registered.append(handler)
        TunnelController.shared.start()
    }

    // MARK: Errors

    private static func failure(_ error: TunnelError, message: String = operationFailed) -> TunnelError {
        guard error.message == nil else { return error }
        var described = error
        described.message = message
        return described
    }

    private static func failure(_ code: String) -> TunnelError {
        TunnelError(code, message: operationFailed)
    }

    private static func complete(_ reply: OnceResult, _ result: Result<JSONValue, TunnelError>) {
        switch result {
        case .success(let value): reply.success(value.anyValue)
        case .failure(let error): reply.failure(failure(error))
        }
    }

    // MARK: Dispatch

    private func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        let reply = OnceResult(result)
        let arguments = ChannelArguments(call)
        switch call.method {
        case "isAvailable": reply.success(SystemExtensionActivator.shared.isOpenVpnPresent)
        case "isConnected": isConnected(reply)
        case "isNetworkProtectionActive": isNetworkProtectionActive(reply)
        case "networkProtectionStatus": networkProtectionStatus(reply)
        case "trafficStatistics": trafficStatistics(reply)
        case "prepareConnection": prepareConnection(arguments, reply: reply)
        case "reconnect": reconnect(arguments, reply: reply)
        case "getOrCreateCsr": csr(arguments, renew: false, reply: reply)
        case "renewCsr": csr(arguments, renew: true, reply: reply)
        case "importAndConnect": importAndConnect(arguments, reply: reply)
        case "disconnect": disconnect(arguments, reply: reply)
        case "cancelConnect": cancelConnect(reply)
        case "suspendForMigration": suspendForMigration(reply)
        case "deleteProfile": deleteProfile(reply)
        default: result(FlutterMethodNotImplemented)
        }
    }

    private func serialized(_ reply: OnceResult, _ work: @escaping TunnelController.QueuedOperation) {
        if !controller.enqueue(work) {
            reply.failure(OpenVpnChannel.failure("broker_busy"))
        }
    }

    /// Queues a cancellable prepare or connect-class call (see
    /// WireGuardChannel.attemptSerialized).
    private func attemptSerialized(
        _ reply: OnceResult,
        _ work: @escaping (_ attempt: ConnectAttempt, _ finish: @escaping (Result<JSONValue, TunnelError>) -> Void) -> Void
    ) {
        let attempt = controller.beginAttempt(.openvpn)
        attempt.onCancel {
            reply.failure(OpenVpnChannel.failure("connection_cancelled"))
        }
        let accepted = controller.enqueue { done in
            let finish: (Result<JSONValue, TunnelError>) -> Void = { result in
                self.controller.endAttempt(attempt)
                OpenVpnChannel.complete(reply, result)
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
            reply.failure(OpenVpnChannel.failure("broker_busy"))
        }
    }

    // MARK: Status

    private func isConnected(_ reply: OnceResult) {
        controller.isConnected(family: .openvpn) { result in
            switch result {
            case .success(let connected): reply.success(connected)
            case .failure(let error): reply.failure(OpenVpnChannel.failure(error))
            }
        }
    }

    private func isNetworkProtectionActive(_ reply: OnceResult) {
        controller.networkProtectionStatus(family: .openvpn) { result in
            switch result {
            case .success(let status): reply.success(status["active"]?.boolValue ?? false)
            case .failure(let error): reply.failure(error)
            }
        }
    }

    private func networkProtectionStatus(_ reply: OnceResult) {
        controller.networkProtectionStatus(family: .openvpn) { result in
            switch result {
            case .success(let status): reply.success(JSONValue.object(status).anyValue)
            case .failure(let error): reply.failure(error)
            }
        }
    }

    private func trafficStatistics(_ reply: OnceResult) {
        controller.trafficStatistics(family: .openvpn, allowsReasserting: true) { value in
            reply.success(value.anyValue)
        }
    }

    // MARK: prepareConnection

    private func prepareConnection(_ arguments: ChannelArguments?, reply: OnceResult) {
        guard let object = arguments?.object, let protection = ProtectionOptions.decode(object) else {
            reply.failure(OpenVpnChannel.failure("invalid_configuration"))
            return
        }
        let request = TunnelRequest(
            method: TunnelMethod.openvpn("prepareConnection"),
            args: ProtectionOptions.prepareArguments(from: object, stealth: false)
        )
        // An automatic resume of Dart (absent or not a bool: the user's).
        let automaticResume = object["automaticResume"]?.boolValue ?? false
        attemptSerialized(reply) { attempt, finish in
            self.controller.admitRequest(automaticResume: automaticResume) { refusal in
                if let refusal = refusal {
                    finish(.failure(refusal))
                    return
                }
                // Nothing to block without kill switch nor IPv4-only.
                guard protection.blocksBeforeTunnel || self.controller.isSessionRunning else {
                    finish(.success(.null))
                    return
                }
                self.controller.prepare(
                    plan: SessionPlan(owner: .openvpn, protection: protection),
                    request: request,
                    attempt: attempt,
                    completion: finish
                )
            }
        }
    }

    // MARK: reconnect

    private func reconnect(_ arguments: ChannelArguments?, reply: OnceResult) {
        var forwarded: [String: JSONValue] = [:]
        if let ipv4Only = arguments?.object?["ipv4Only"]?.boolValue { forwarded["ipv4Only"] = .bool(ipv4Only) }
        attemptSerialized(reply) { attempt, finish in
            // OpenVpnCoreReconnect's preconditions on the local side: the
            // active identity is readable and belongs to the signed-in
            // account. Without them the request carries no secret and the
            // extension drops its cache and answers false.
            var secret: JSONValue?
            if !self.reconnectInvalidated,
               case .success(let identity?) = IdentityStore.readOpenVpn(pending: false),
               case .success(let account?) = IdentityStore.readWireGuard(),
               account.account == identity.account {
                secret = .object(identity.secret)
            }
            self.controller.reconnect(
                family: .openvpn,
                arguments: .object(forwarded),
                secret: secret,
                requiresConnectedStatus: false,
                attempt: attempt,
                completion: finish
            )
        }
    }

    // MARK: getOrCreateCsr, renewCsr

    private func csr(_ arguments: ChannelArguments?, renew: Bool, reply: OnceResult) {
        guard let account = arguments?.string("accountId"), FuzeValidation.isAccountID(account),
              let device = arguments?.string("deviceId"), FuzeValidation.isAccountID(device) else {
            reply.failure(OpenVpnChannel.failure("openvpn_signer_unavailable"))
            return
        }
        serialized(reply) { done in
            defer { done() }
            // The key of another account is kept for its return.
            let item = renew ? IdentityStore.openVpnPendingItem : IdentityStore.openVpnActiveItem
            guard IdentityStore.switchItem(item, to: account) == nil else {
                reply.failure(OpenVpnChannel.failure("openvpn_signer_unavailable"))
                return
            }
            switch IdentityStore.openVpnForCsr(renew: renew) {
            case .failure:
                reply.failure(OpenVpnChannel.failure("openvpn_signer_unavailable"))
                return
            case .success(let identity?) where identity.account == account && identity.device == device:
                // Idempotent: the stored key and CSR are reused.
                reply.success(identity.csrPem)
                return
            default:
                break
            }
            // A pending key leaves the active one and its certificate, which
            // still resume the tunnel when the renewal gets no answer
            // (Windows gives its cache up for a pending key as well).
            if !renew { self.reconnectInvalidated = true }
            let created: (privateKeyPem: String, csrPem: String)
            do {
                created = try CSRBuilder.makeIdentity()
            } catch {
                self.log.error("CSR generation failed")
                reply.failure(OpenVpnChannel.failure("openvpn_signer_unavailable"))
                return
            }
            let identity = OpenVpnIdentity(
                keyPem: created.privateKeyPem, csrPem: created.csrPem, account: account, device: device
            )
            guard identity.isValid, IdentityStore.saveOpenVpn(identity, pending: renew) else {
                reply.failure(OpenVpnChannel.failure("openvpn_signer_unavailable"))
                return
            }
            reply.success(identity.csrPem)
        }
    }

    // MARK: importAndConnect

    private func importAndConnect(_ arguments: ChannelArguments?, reply: OnceResult) {
        guard var received = arguments?.object else {
            reply.failure(OpenVpnChannel.failure("openvpn_profile_rejected"))
            return
        }
        // An automatic resume of Dart (absent or not a bool: the user's).
        // Stays in the application.
        let automaticResume = received.removeValue(forKey: "automaticResume")?.boolValue ?? false
        let object = received
        guard let activation = OpenVpnActivation.decode(object) else {
            reply.failure(OpenVpnChannel.failure("openvpn_profile_rejected"))
            return
        }
        attemptSerialized(reply) { attempt, finish in
            let selection: (identity: OpenVpnIdentity, pending: Bool)
            switch OpenVpnChannel.selectIdentity(certificatePem: activation.certificatePem) {
            case .failure(let error):
                finish(.failure(error))
                return
            case .success(let selected):
                selection = selected
            }
            // ReadProtectedValue("wireguard_account_id") == identity.account.
            guard case .success(let account?) = IdentityStore.readWireGuard(),
                  account.account == selection.identity.account else {
                finish(.failure(TunnelError("openvpn_local_identity_failed")))
                return
            }
            let transaction = selection.pending && activation.protection.killSwitch ? UUID().uuidString : nil
            var secret = selection.identity.secret
            if let transaction = transaction { secret[TunnelIPC.restoreTransaction] = .string(transaction) }
            let request = ConnectRequest(
                plan: SessionPlan(owner: .openvpn, protection: activation.protection),
                prepare: TunnelRequest(
                    method: TunnelMethod.openvpn("prepareConnection"),
                    args: ProtectionOptions.prepareArguments(from: object, stealth: false)
                ),
                method: TunnelMethod.openvpn("importAndConnect"),
                arguments: .object(object),
                secret: .object(secret)
            )
            self.controller.connect(request, automaticResume: automaticResume, attempt: attempt) { result in
                guard case .success(let value) = result else {
                    finish(result)
                    return
                }
                // CommitIdentity: a pending identity becomes active only
                // once the tunnel is connected.
                if !selection.pending || IdentityStore.promoteOpenVpn(selection.identity) {
                    self.reconnectInvalidated = false
                    self.controller.commitRestore(transaction) { finish(.success(value)) }
                    return
                }
                // Promotion failed: stop the engine (protection kept), then
                // the usual failure cleanup.
                let error = TunnelError("openvpn_local_identity_failed")
                self.controller.endFailedLocalCommit(
                    error,
                    retainsProtection: activation.protection.retainsProtectionAfterFailure,
                    attempt: attempt,
                    completion: finish
                )
            }
        }
    }

    /// SelectCertificateIdentity: the identity (active, then pending) whose
    /// private key matches the certificate's public key. An unreadable slot
    /// is skipped, as on Windows.
    static func selectIdentity(
        certificatePem: String
    ) -> Result<(identity: OpenVpnIdentity, pending: Bool), TunnelError> {
        guard certificatePem.utf8.count <= 65536,
              let der = PEMText.decodeAll(certificatePem, label: "CERTIFICATE").first,
              let certificate = SecCertificateCreateWithData(nil, der as CFData),
              let publicKey = SecCertificateCopyKey(certificate) else {
            return .failure(TunnelError("openvpn_profile_rejected"))
        }
        var keyError: Unmanaged<CFError>?
        guard let external = SecKeyCopyExternalRepresentation(publicKey, &keyError) as Data? else {
            keyError?.release()
            return .failure(TunnelError("openvpn_local_identity_failed"))
        }
        for pending in [false, true] {
            guard case .success(let identity?) = IdentityStore.readOpenVpn(pending: pending),
                  let key = try? P256.Signing.PrivateKey(pemRepresentation: identity.keyPem) else {
                continue
            }
            if key.publicKey.x963Representation == external {
                return .success((identity, pending))
            }
        }
        return .failure(TunnelError("openvpn_local_identity_failed"))
    }

    // MARK: disconnect, cancelConnect, suspendForMigration, deleteProfile

    private func disconnect(_ arguments: ChannelArguments?, reply: OnceResult) {
        guard let arguments = arguments, let scope = DisconnectScope(arguments.value) else {
            reply.failure(TunnelError("invalid_argument"))
            return
        }
        serialized(reply) { done in
            self.controller.disconnect(
                family: .openvpn, stopTimeoutCode: "openvpn_stop_timeout",
                onlyCurrentUser: scope.onlyCurrentUser, sharedSession: scope.sharedSession,
                expectedSessionGeneration: scope.expectedSessionGeneration
            ) { error in
                if let error = error {
                    reply.failure(OpenVpnChannel.failure(error, message: OpenVpnChannel.shutdownUnconfirmed))
                } else {
                    reply.success(nil)
                }
                done()
            }
        }
    }

    private func cancelConnect(_ reply: OnceResult) {
        controller.cancelConnect(family: .openvpn) { cancelled in
            reply.success(["cancelled": cancelled] as [String: Any])
        }
    }

    private func suspendForMigration(_ reply: OnceResult) {
        serialized(reply) { done in
            self.controller.suspendForMigration(family: .openvpn) { error in
                if let error = error {
                    reply.failure(OpenVpnChannel.failure(error, message: OpenVpnChannel.shutdownUnconfirmed))
                } else {
                    reply.success(nil)
                }
                done()
            }
        }
    }

    /// OpenVpnCoreDeleteIdentity: stop the OpenVPN engine (when a session
    /// runs, else give up the restore record it left), then delete both
    /// identity records.
    private func deleteProfile(_ reply: OnceResult) {
        serialized(reply) { done in
            let deleteRecords: (TunnelError?) -> Void = { invalidationError in
                self.reconnectInvalidated = true
                let active = IdentityStore.deleteOpenVpn(pending: false)
                let pending = IdentityStore.deleteOpenVpn(pending: true)
                if active && pending && invalidationError == nil {
                    reply.success(nil)
                } else {
                    reply.failure(OpenVpnChannel.failure("storage_error"))
                }
                done()
            }
            self.controller.currentStatus(unavailable: {
                self.controller.forgetRestoreRecord(completion: deleteRecords)
            }) { status in
                guard TunnelController.isRunning(status) else {
                    self.controller.forgetRestoreRecord(completion: deleteRecords)
                    return
                }
                self.controller.send(
                    method: TunnelMethod.openvpn("deleteProfile"), args: nil, secret: nil,
                    timeout: TunnelController.Timeout.control
                ) { result in
                    switch result {
                    case .success:
                        deleteRecords(nil)
                    case .failure(let error) where error.code == "runtime_owned_by_another_user":
                        deleteRecords(nil)
                    case .failure(let error) where error.code == "connection_cancelled":
                        reply.failure(OpenVpnChannel.failure(error))
                        done()
                    case .failure(let error) where error.code == "runtime_status_unavailable":
                        self.controller.forgetRestoreRecord(completion: deleteRecords)
                    case .failure:
                        reply.failure(OpenVpnChannel.failure("storage_error"))
                        done()
                    }
                }
            }
        }
    }
}

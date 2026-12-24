// SPDX-License-Identifier: MPL-2.0
//
// Activation and deactivation of the packet tunnel system extension
// (com.fuzevpn.mac.tunnel) embedded in Contents/Library/SystemExtensions.
// The application asks for the activation at launch, unless the user
// uninstalled the extension, again before the first prepare or connect, and
// after a session start that failed. An installed extension of another version
// is replaced; the same version is kept, so a running tunnel session is never
// restarted by a relaunch of the application.
//
// All state lives on the main queue (the requests are submitted with the
// main queue as their delegate queue).

import Foundation
import os
import SystemExtensions

final class SystemExtensionActivator: NSObject {
    static let shared = SystemExtensionActivator()

    /// The words are those of the local diagnostic.
    enum State: String {
        case idle
        case activating
        case awaitingApproval = "awaiting_approval"
        case rebootRequired = "reboot_required"
        case activated
        case failed
    }

    private(set) var state: State = .idle
    private(set) var lastError: TunnelError?
    private var activationWaiters: [(TunnelError?) -> Void] = []
    private var activationRequest: OSSystemExtensionRequest?
    private var deactivationRequest: OSSystemExtensionRequest?
    private var deactivationWaiters: [(Result<ExtensionRemoval, TunnelError>) -> Void] = []
    private let log = Logger(subsystem: "com.fuzevpn.mac", category: "system-extension")

    /// UserDefaults key: the user uninstalled the extension from the
    /// settings and has not connected since.
    private static let removedKey = "NetworkExtensionRemoved"

    private override init() {
        super.init()
    }

    var extensionIdentifier: String { TunnelController.providerBundleIdentifier }

    /// Bundle of the extension inside the application.
    var extensionBundleURL: URL {
        Bundle.main.bundleURL
            .appendingPathComponent("Contents", isDirectory: true)
            .appendingPathComponent("Library", isDirectory: true)
            .appendingPathComponent("SystemExtensions", isDirectory: true)
            .appendingPathComponent("\(extensionIdentifier).systemextension", isDirectory: true)
    }

    /// Whether the application carries the extension (the engines are
    /// linked into it).
    var isExtensionBundlePresent: Bool {
        var directory: ObjCBool = false
        return FileManager.default.fileExists(atPath: extensionBundleURL.path, isDirectory: &directory) &&
            directory.boolValue
    }

    /// Whether the extension carried by the application connects with
    /// OpenVPN.
    var isOpenVpnPresent: Bool {
        isExtensionBundlePresent &&
            SystemExtensionActivator.includesOpenVpn(Bundle(url: extensionBundleURL)?.infoDictionary)
    }

    /// Only a development build leaves OpenVPN out (FUZE_OPENVPN,
    /// PacketTunnel.xcconfig), and says so in the Info.plist of the extension.
    static func includesOpenVpn(_ info: [String: Any]?) -> Bool {
        (info?["FuzeOpenVpnEnabled"] as? String) != "NO"
    }

    /// Ensures the extension is activated. Completes on the main queue with
    /// nil once it is, or with:
    ///   * extension_approval_required {stage: system_extension_approval}
    ///     while the user has not allowed it in System Settings (the request
    ///     stays pending and completes by itself after the approval);
    ///   * extension_restart_required {stage: system_extension_reboot} when
    ///     the activation completes only after a restart of the Mac;
    ///   * application_location_required when the application is not in
    ///     /Applications;
    ///   * extension_blocked_by_policy {stage, os_error} when the policy of
    ///     a managed Mac forbids the extension;
    ///   * connection_cancelled when the extension is uninstalled before
    ///     macOS has answered;
    ///   * extension_install_failed {stage, os_error} otherwise.
    /// Submitting the request ends an earlier uninstallation (isRemoved).
    func activate(completion: @escaping (TunnelError?) -> Void) {
        onMain {
            switch self.state {
            case .activated:
                completion(nil)
            case .awaitingApproval:
                completion(TunnelError.stage("extension_approval_required", "system_extension_approval"))
            case .rebootRequired:
                completion(SystemExtensionActivator.restartRequired)
            case .activating:
                self.activationWaiters.append(completion)
            case .idle, .failed:
                guard self.isExtensionBundlePresent else {
                    let error = TunnelError.stage("extension_install_failed", "system_extension_missing")
                    self.state = .failed
                    self.lastError = error
                    completion(error)
                    return
                }
                UserDefaults.standard.removeObject(forKey: SystemExtensionActivator.removedKey)
                self.activationWaiters.append(completion)
                self.state = .activating
                let request = OSSystemExtensionRequest.activationRequest(
                    forExtensionWithIdentifier: self.extensionIdentifier,
                    queue: .main
                )
                request.delegate = self
                self.activationRequest = request
                OSSystemExtensionManager.shared.submitRequest(request)
            }
        }
    }

    /// `activate`, asking macOS again when this process already saw the
    /// extension activated: the user may have turned it off or removed it in
    /// System Settings since, and nothing says so. An extension of this build
    /// that is still enabled is kept as it is, with its session.
    func activateAgain(completion: @escaping (TunnelError?) -> Void) {
        onMain {
            if self.state == .activated { self.state = .idle }
            self.activate(completion: completion)
        }
    }

    /// The user uninstalled the extension from the settings: only a
    /// connection of the user asks macOS for it again, not a launch nor an
    /// automatic resume. Outlives the process. Kept for each account of the
    /// Mac: another one may have installed the extension again since.
    var isRemoved: Bool {
        UserDefaults.standard.bool(forKey: SystemExtensionActivator.removedKey)
    }

    /// macOS refused the extension because the application does not run from
    /// /Applications: this process can never connect, whatever is copied
    /// there meanwhile. Main queue.
    var requiresApplicationsFolder: Bool {
        state == .failed && lastError?.code == ExtensionAnswer.locationCode
    }

    /// Completes on the main queue with the error code of the last
    /// activation, once a request under way has settled, or nil. Never
    /// submits a request.
    func settledError(completion: @escaping (String?) -> Void) {
        onMain {
            if self.state == .activating {
                self.activationWaiters.append { _ in completion(self.lastError?.code) }
            } else {
                completion(self.lastError?.code)
            }
        }
    }

    /// Asks for the deactivation of the extension (uninstall path). The
    /// system may ask the user for an administrator authorization. Completes
    /// with extension_uninstall_failed {stage, os_error} when the extension
    /// stays.
    func deactivate(completion: @escaping (Result<ExtensionRemoval, TunnelError>) -> Void) {
        onMain {
            guard self.isExtensionBundlePresent else {
                completion(.success(.done))
                return
            }
            self.deactivationWaiters.append(completion)
            guard self.deactivationRequest == nil else { return }
            let request = OSSystemExtensionRequest.deactivationRequest(
                forExtensionWithIdentifier: self.extensionIdentifier,
                queue: .main
            )
            request.delegate = self
            self.deactivationRequest = request
            OSSystemExtensionManager.shared.submitRequest(request)
        }
    }

    private func onMain(_ work: @escaping () -> Void) {
        if Thread.isMainThread { work() } else { DispatchQueue.main.async(execute: work) }
    }

    private func finishActivation(_ state: State, error: TunnelError?) {
        self.state = state
        lastError = error
        if state != .awaitingApproval { activationRequest = nil }
        let waiters = activationWaiters
        activationWaiters = []
        waiters.forEach { $0(error) }
    }

    private func finishDeactivation(_ result: Result<ExtensionRemoval, TunnelError>) {
        deactivationRequest = nil
        if case .success = result {
            // An activation may still wait for the user's approval: its late
            // answer, whatever it is, must not tell that the extension is
            // active again. The next connection submits its own request.
            activationRequest = nil
            state = .idle
            lastError = nil
            UserDefaults.standard.set(true, forKey: SystemExtensionActivator.removedKey)
            let waiting = activationWaiters
            activationWaiters = []
            waiting.forEach { $0(TunnelError("connection_cancelled")) }
        }
        let waiters = deactivationWaiters
        deactivationWaiters = []
        waiters.forEach { $0(result) }
    }

    /// The activation is accepted and completes at the next restart.
    static let restartRequired = TunnelError.stage("extension_restart_required", "system_extension_reboot")
}

extension SystemExtensionActivator: OSSystemExtensionRequestDelegate {
    func request(
        _ request: OSSystemExtensionRequest,
        actionForReplacingExtension existing: OSSystemExtensionProperties,
        withExtension ext: OSSystemExtensionProperties
    ) -> OSSystemExtensionRequest.ReplacementAction {
        // Same build, enabled and approved: keep the running extension (and
        // its tunnel session). The cancellation completes the request with
        // requestCanceled, which is reported as an activated extension
        // below. A same-build copy that still waits for approval, is
        // disabled or is being uninstalled is replaced, so the request goes
        // through approval again and finishes with its real result.
        if existing.bundleVersion == ext.bundleVersion &&
            existing.bundleShortVersion == ext.bundleShortVersion &&
            existing.isEnabled && !existing.isAwaitingUserApproval && !existing.isUninstalling {
            return .cancel
        }
        log.info("replacing the network extension")
        return .replace
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        guard request === activationRequest else { return }
        log.info("network extension waiting for user approval")
        finishActivation(
            .awaitingApproval,
            error: TunnelError.stage("extension_approval_required", "system_extension_approval")
        )
    }

    func request(
        _ request: OSSystemExtensionRequest,
        didFinishWithResult result: OSSystemExtensionRequest.Result
    ) {
        if request === deactivationRequest {
            log.info("network extension deactivated: \(result.rawValue, privacy: .public)")
            finishDeactivation(.success(ExtensionAnswer.removal(result)))
            return
        }
        guard request === activationRequest else { return }
        switch result {
        case .completed:
            log.info("network extension activated")
            finishActivation(.activated, error: nil)
        case .willCompleteAfterReboot:
            log.info("network extension activation completes after a restart")
            finishActivation(.rebootRequired, error: SystemExtensionActivator.restartRequired)
        @unknown default:
            finishActivation(.activated, error: nil)
        }
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        let nsError = error as NSError
        if request === deactivationRequest {
            log.error("network extension deactivation failed: \(nsError.code, privacy: .public)")
            finishDeactivation(ExtensionAnswer.deactivation(nsError))
            return
        }
        guard request === activationRequest else { return }
        guard let failure = ExtensionAnswer.activation(nsError) else {
            finishActivation(.activated, error: nil)
            return
        }
        log.error("network extension activation failed: \(nsError.code, privacy: .public)")
        finishActivation(.failed, error: failure)
    }
}

/// How far macOS removed the extension.
enum ExtensionRemoval: Equatable {
    case done
    /// macOS finishes at the next restart of the Mac.
    case afterRestart
}

/// What the answers of macOS to the requests above mean for FuzeVPN.
enum ExtensionAnswer {
    static let locationCode = "application_location_required"

    /// OSSystemExtensionError.Code.
    static let errorDomain = "OSSystemExtensionErrorDomain"
    static let unsupportedParentBundleLocation = 3
    static let extensionNotFound = 4
    static let forbiddenBySystemPolicy = 10
    static let requestCanceled = 11

    /// The error of a failed activation; nil when the extension is active
    /// after all: the delegate's own `.cancel`, given only to an installed
    /// extension of this build.
    static func activation(_ error: NSError) -> TunnelError? {
        guard error.domain == errorDomain else { return installFailed(error) }
        switch error.code {
        case requestCanceled:
            return nil
        case unsupportedParentBundleLocation:
            return TunnelError(locationCode)
        case forbiddenBySystemPolicy:
            // Only the administrator of the Mac can change that: installing
            // FuzeVPN again never helps.
            return TunnelError.stage(
                "extension_blocked_by_policy", "system_extension_activation", osError: error.code
            )
        default:
            return installFailed(error)
        }
    }

    private static func installFailed(_ error: NSError) -> TunnelError {
        TunnelError.stage("extension_install_failed", "system_extension_activation", osError: error.code)
    }

    static func removal(_ result: OSSystemExtensionRequest.Result) -> ExtensionRemoval {
        result == .willCompleteAfterReboot ? .afterRestart : .done
    }

    /// A deactivation that failed because macOS knows no such extension
    /// leaves nothing to remove: it was never approved, or is already gone.
    static func deactivation(_ error: NSError) -> Result<ExtensionRemoval, TunnelError> {
        if error.domain == errorDomain && error.code == extensionNotFound { return .success(.done) }
        return .failure(TunnelError.stage(
            "extension_uninstall_failed", "system_extension_deactivation", osError: error.code
        ))
    }
}

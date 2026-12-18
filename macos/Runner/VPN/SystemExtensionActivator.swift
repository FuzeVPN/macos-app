// SPDX-License-Identifier: MPL-2.0
//
// Activation and deactivation of the packet tunnel system extension
// (com.fuzevpn.mac.tunnel) embedded in Contents/Library/SystemExtensions.
// The application asks for the activation at launch and again before the
// first prepare or connect. An installed extension of another version is
// replaced; the same version is kept, so a running tunnel session is never
// restarted by a relaunch of the application.
//
// All state lives on the main queue (the requests are submitted with the
// main queue as their delegate queue).

import Foundation
import os
import SystemExtensions

final class SystemExtensionActivator: NSObject {
    static let shared = SystemExtensionActivator()

    enum State: Equatable {
        case idle
        case activating
        case awaitingApproval
        case rebootRequired
        case activated
        case failed
    }

    private(set) var state: State = .idle
    private var lastError: TunnelError?
    private var activationWaiters: [(TunnelError?) -> Void] = []
    private var activationRequest: OSSystemExtensionRequest?
    private var deactivationRequest: OSSystemExtensionRequest?
    private var deactivationWaiters: [(TunnelError?) -> Void] = []
    private let log = Logger(subsystem: "com.fuzevpn.mac", category: "system-extension")

    // OSSystemExtensionErrorDomain codes (OSSystemExtensionError.Code).
    private static let errorDomain = "OSSystemExtensionErrorDomain"
    private static let unsupportedParentBundleLocation = 3
    private static let requestCanceled = 11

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

    /// Ensures the extension is activated. Completes on the main queue with
    /// nil once it is, or with:
    ///   * extension_approval_required {stage: system_extension_approval}
    ///     while the user has not allowed it in System Settings (the request
    ///     stays pending and completes by itself after the approval);
    ///   * extension_approval_required {stage: system_extension_reboot} when
    ///     the replacement completes only after a restart;
    ///   * application_location_required when the application is not in
    ///     /Applications;
    ///   * extension_install_failed {stage, os_error} otherwise.
    func activate(completion: @escaping (TunnelError?) -> Void) {
        onMain {
            switch self.state {
            case .activated:
                completion(nil)
            case .awaitingApproval:
                completion(TunnelError.stage("extension_approval_required", "system_extension_approval"))
            case .rebootRequired:
                completion(TunnelError.stage("extension_approval_required", "system_extension_reboot"))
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

    /// Asks for the deactivation of the extension (uninstall path). The
    /// system may ask the user for an administrator authorization.
    func deactivate(completion: @escaping (TunnelError?) -> Void) {
        onMain {
            guard self.isExtensionBundlePresent else {
                completion(nil)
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

    /// Diagnostic state (no identifiers, no paths).
    var diagnosticState: [String: JSONValue] {
        var result: [String: JSONValue] = [
            "state": .string(String(describing: state)),
            "bundlePresent": .bool(isExtensionBundlePresent),
        ]
        if let error = lastError { result["lastError"] = .string(error.code) }
        return result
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

    private func finishDeactivation(_ error: TunnelError?) {
        deactivationRequest = nil
        if error == nil {
            state = .idle
            lastError = nil
        }
        let waiters = deactivationWaiters
        deactivationWaiters = []
        waiters.forEach { $0(error) }
    }

    private static func activationError(_ error: Error) -> TunnelError {
        let nsError = error as NSError
        if nsError.domain == errorDomain && nsError.code == unsupportedParentBundleLocation {
            return TunnelError("application_location_required")
        }
        return TunnelError.stage("extension_install_failed", "system_extension_activation", osError: nsError.code)
    }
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
            finishDeactivation(nil)
            return
        }
        guard request === activationRequest else { return }
        switch result {
        case .completed:
            log.info("network extension activated")
            finishActivation(.activated, error: nil)
        case .willCompleteAfterReboot:
            log.info("network extension activation completes after a restart")
            finishActivation(
                .rebootRequired,
                error: TunnelError.stage("extension_approval_required", "system_extension_reboot")
            )
        @unknown default:
            finishActivation(.activated, error: nil)
        }
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        let nsError = error as NSError
        if request === deactivationRequest {
            log.error("network extension deactivation failed: \(nsError.code, privacy: .public)")
            finishDeactivation(TunnelError.stage(
                "extension_install_failed",
                "system_extension_deactivation",
                osError: nsError.code
            ))
            return
        }
        guard request === activationRequest else { return }
        if nsError.domain == SystemExtensionActivator.errorDomain &&
            nsError.code == SystemExtensionActivator.requestCanceled {
            // Our own `.cancel` above: the installed extension is this build.
            finishActivation(.activated, error: nil)
            return
        }
        log.error("network extension activation failed: \(nsError.code, privacy: .public)")
        finishActivation(.failed, error: SystemExtensionActivator.activationError(error))
    }
}

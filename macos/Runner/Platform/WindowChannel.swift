// SPDX-License-Identifier: MPL-2.0
//
// `fuzevpn/window`: the Windows window channel contract on macOS.
// Methods: isLaunchAtStartupEnabled, setLaunchAtStartup, getDeviceName,
// physicalNetworkId, show, quit, setTrayAvailable, showNotification,
// beginSessionEndCleanup, endSessionEndCleanup, releaseRuntimeAsAdministrator,
// plus the macOS-only networkExtensionError, uninstallNetworkExtension,
// windowPresentation, setMenuTitles, clearNotification,
// notificationAuthorization and requestNotificationAuthorization.
// Native -> Dart: closeRequested, networkAvailable, systemResumed, and the
// macOS-only openSettings and windowPresentation. Never sessionEnding: the
// macOS interface is never a portable copy whose VPN must be stopped before
// logout (the system extension outlives it).

import FlutterMacOS
import Foundation

final class WindowChannel {
    static let name = "fuzevpn/window"
    private(set) static var shared: WindowChannel?

    private let channel: FlutterMethodChannel
    private let networkQueue = DispatchQueue(label: "com.fuzevpn.physical-network")

    static func register(with messenger: FlutterBinaryMessenger) {
        let instance = WindowChannel(messenger: messenger)
        shared = instance
        ConnectivityMonitor.shared.onNetworkAvailable = {
            // Expired diagnostics are dropped before Dart reacts, as on Windows.
            DiagnosticsStoreChannel.shared?.purgeExpired()
            instance.notify("networkAvailable")
        }
        ConnectivityMonitor.shared.onSystemResumed = {
            DiagnosticsStoreChannel.shared?.purgeExpired()
            instance.notify("systemResumed")
        }
    }

    private init(messenger: FlutterBinaryMessenger) {
        channel = FlutterMethodChannel(
            name: Self.name, binaryMessenger: messenger,
            codec: FlutterStandardMethodCodec.sharedInstance())
        channel.setMethodCallHandler { [weak self] call, result in
            self?.handle(call, result: result)
        }
    }

    /// Main thread. Fire and forget, like the Windows NotifyDart.
    func notify(_ method: String, arguments: Any? = nil) {
        channel.invokeMethod(method, arguments: arguments)
    }

    private static func invalidArgument(_ result: FlutterResult) {
        result(FlutterError(code: "invalid_argument", message: nil, details: nil))
    }

    /// A text argument as Windows accepts it (Utf16FromUtf8): a non-empty
    /// string of at most 1024 UTF-8 bytes. Longer texts are rejected, never
    /// silently cut.
    private static func boundedText(_ value: Any?) -> String? {
        guard let text = StandardValue.string(value), !text.isEmpty,
              text.utf8.count <= 1024 else { return nil }
        return text
    }

    private func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        let arguments = call.arguments as? [String: Any]
        switch call.method {
        case "isLaunchAtStartupEnabled":
            result(LaunchAtLogin.isEnabled)

        case "setLaunchAtStartup":
            guard let enabled = StandardValue.bool(arguments?["enabled"]) else {
                Self.invalidArgument(result)
                return
            }
            switch LaunchAtLogin.set(enabled) {
            case .applied:
                result(nil)
            case .approvalRequired:
                result(FlutterError(code: "startup_approval_required", message: nil, details: nil))
            case .failed:
                result(FlutterError(code: "startup_update_failed", message: nil, details: nil))
            }

        case "getDeviceName":
            result(DeviceIdentity.deviceName())

        case "physicalNetworkId":
            // Dart waits 1 s; answer null rather than late.
            let reply = OnceResult(result)
            networkQueue.async {
                let identifier = PhysicalNetwork.identifier()
                reply.success(identifier)
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.9) { reply.success(nil) }

        case "show":
            AppLifecycle.shared.show()
            result(nil)

        case "quit":
            // Reply first, then terminate (Windows posts a message).
            result(nil)
            if StandardValue.bool(arguments?["finishingDisconnect"]) == true {
                AppLifecycle.shared.quitAfterDisconnect()
            } else {
                AppLifecycle.shared.quit()
            }

        case "setTrayAvailable":
            guard let available = StandardValue.bool(arguments?["available"]) else {
                Self.invalidArgument(result)
                return
            }
            AppLifecycle.shared.setTrayAvailable(available)
            result(nil)

        case "showNotification":
            guard let title = Self.boundedText(arguments?["title"]),
                  let message = Self.boundedText(arguments?["message"]) else {
                Self.invalidArgument(result)
                return
            }
            NotificationPresenter.shared.show(title: title, message: message) { posted in
                result(posted)
            }

        case "beginSessionEndCleanup":
            // Never needed on macOS (no portable copy); accepted so Dart's
            // cleanup path stays identical.
            guard Self.boundedText(arguments?["reason"]) != nil else {
                Self.invalidArgument(result)
                return
            }
            result(nil)

        case "endSessionEndCleanup":
            result(nil)

        case "releaseRuntimeAsAdministrator":
            // One user per tunnel configuration: there is no runtime owned by
            // another account to release.
            result(["status": "unsupported"])

        case "networkExtensionError":
            SystemExtensionActivator.shared.settledError { code in result(code) }

        case "windowPresentation":
            result(AppLifecycle.shared.followPresentation())

        case "setMenuTitles":
            guard let titles = call.arguments as? [String: String],
                  titles.values.allSatisfy({ Self.boundedText($0) != nil }) else {
                Self.invalidArgument(result)
                return
            }
            AppLifecycle.shared.setMenuTitles(titles)
            result(nil)

        case "uninstallNetworkExtension":
            let reply = OnceResult(result)
            TunnelController.shared.uninstall { outcome in
                switch outcome {
                case .success(.done): reply.success(nil)
                case .success(.afterRestart): reply.success("restart_required")
                case .failure(let error): reply.failure(error)
                }
            }

        case "clearNotification":
            NotificationPresenter.shared.clear()
            result(nil)

        case "notificationAuthorization":
            NotificationPresenter.shared.authorization { status in result(status) }

        case "requestNotificationAuthorization":
            NotificationPresenter.shared.requestAuthorization { status in result(status) }

        default:
            result(FlutterMethodNotImplemented)
        }
    }
}

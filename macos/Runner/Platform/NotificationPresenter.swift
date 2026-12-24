// SPDX-License-Identifier: MPL-2.0
//
// VPN status notifications (`showNotification`) through the user
// notification center. One request identifier, so each status replaces the
// previous one; no sound. Authorization is requested when the user turns the
// notifications on, else on the first notification. A click on a notification
// shows the window.

import AppKit
import Foundation
import UserNotifications

final class NotificationPresenter: NSObject, UNUserNotificationCenterDelegate {
    static let shared = NotificationPresenter()

    static let requestIdentifier = "vpn-status"

    private override init() {
        super.init()
    }

    /// Before the app finishes launching, so a click that launched the app
    /// is delivered here.
    func install() {
        UNUserNotificationCenter.current().delegate = self
    }

    /// Completes on the main queue with true when the notification was handed
    /// to the system.
    func show(title: String, message: String, completion: @escaping (Bool) -> Void) {
        let center = UNUserNotificationCenter.current()
        let finish: (Bool) -> Void = { posted in DispatchQueue.main.async { completion(posted) } }
        center.getNotificationSettings { settings in
            switch settings.authorizationStatus {
            case .authorized, .provisional:
                Self.post(center, title: title, message: message, completion: finish)
            case .notDetermined:
                center.requestAuthorization(options: [.alert]) { granted, _ in
                    if granted {
                        Self.post(center, title: title, message: message, completion: finish)
                    } else {
                        finish(false)
                    }
                }
            default:
                finish(false)
            }
        }
    }

    private static func post(_ center: UNUserNotificationCenter, title: String, message: String,
                             completion: @escaping (Bool) -> Void) {
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = message
        content.sound = nil
        content.interruptionLevel = .active
        let request = UNNotificationRequest(identifier: requestIdentifier, content: content, trigger: nil)
        center.add(request) { error in completion(error == nil) }
    }

    /// `clearNotification`: what the last one said is over.
    func clear() {
        UNUserNotificationCenter.current().removeDeliveredNotifications(withIdentifiers: [Self.requestIdentifier])
    }

    /// `granted`, `denied` or `not_determined`.
    func authorization(completion: @escaping (String) -> Void) {
        UNUserNotificationCenter.current().getNotificationSettings { settings in
            let value = Self.name(settings.authorizationStatus)
            DispatchQueue.main.async { completion(value) }
        }
    }

    /// macOS asks the user once. After a refusal, only System Settings can
    /// allow the notifications: their pane opens instead.
    func requestAuthorization(completion: @escaping (String) -> Void) {
        let center = UNUserNotificationCenter.current()
        center.getNotificationSettings { settings in
            let status = settings.authorizationStatus
            guard status == .notDetermined else {
                DispatchQueue.main.async {
                    if status == .denied { Self.openSystemSettings() }
                    completion(Self.name(status))
                }
                return
            }
            center.requestAuthorization(options: [.alert]) { _, _ in
                self.authorization(completion: completion)
            }
        }
    }

    /// System Settings > Notifications, on the entry of FuzeVPN where macOS
    /// reads the identifier.
    private static func openSystemSettings() {
        let pane = "x-apple.systempreferences:com.apple.Notifications-Settings.extension"
        let identifier = Bundle.main.bundleIdentifier ?? "com.fuzevpn.mac"
        guard let url = URL(string: "\(pane)?id=\(identifier)") else { return }
        _ = NSWorkspace.shared.open(url)
    }

    private static func name(_ status: UNAuthorizationStatus) -> String {
        switch status {
        case .authorized, .provisional: return "granted"
        case .notDetermined: return "not_determined"
        default: return "denied"
        }
    }

    // MARK: UNUserNotificationCenterDelegate

    /// Shown even while FuzeVPN is in front, like the Windows balloons.
    func userNotificationCenter(_ center: UNUserNotificationCenter,
                                willPresent notification: UNNotification,
                                withCompletionHandler completionHandler:
                                @escaping (UNNotificationPresentationOptions) -> Void) {
        completionHandler([.banner, .list])
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter,
                                didReceive response: UNNotificationResponse,
                                withCompletionHandler completionHandler: @escaping () -> Void) {
        DispatchQueue.main.async {
            AppLifecycle.shared.show()
            completionHandler()
        }
    }
}

// SPDX-License-Identifier: MPL-2.0
//
// VPN status notifications (`showNotification`) through the user
// notification center. One request identifier, so each status replaces the
// previous one; no sound. Authorization is requested lazily on the first
// notification. A click on a notification shows the window.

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

    /// `granted`, `denied` or `not_determined`.
    func authorization(completion: @escaping (String) -> Void) {
        UNUserNotificationCenter.current().getNotificationSettings { settings in
            let value = Self.name(settings.authorizationStatus)
            DispatchQueue.main.async { completion(value) }
        }
    }

    func requestAuthorization(completion: @escaping (String) -> Void) {
        let center = UNUserNotificationCenter.current()
        center.requestAuthorization(options: [.alert]) { _, _ in
            center.getNotificationSettings { settings in
                let value = Self.name(settings.authorizationStatus)
                DispatchQueue.main.async { completion(value) }
            }
        }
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

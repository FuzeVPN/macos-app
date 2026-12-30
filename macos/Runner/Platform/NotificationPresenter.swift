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

/// Main queue, including the authorization and posting callbacks. The system
/// can answer two permissions out of order. An add already handed to it
/// cannot be cancelled, so hold the next add until that one can be removed.
final class StatusNotificationQueue {
    typealias Completion = (Bool) -> Void
    typealias Operation = (@escaping Completion) -> Void

    private let remove: () -> Void
    private(set) var generation: UInt64 = 0
    private var posting = false
    private var waiting: (post: Operation, completion: Completion)?

    init(remove: @escaping () -> Void) {
        self.remove = remove
    }

    func show(authorize: Operation, post: @escaping Operation, completion: @escaping Completion) {
        let ticket = invalidate()
        authorize { granted in
            guard granted, ticket == self.generation else {
                completion(false)
                return
            }
            self.waiting = (post, completion)
            self.postNext()
        }
    }

    func clear() {
        _ = invalidate()
        remove()
    }

    private func invalidate() -> UInt64 {
        generation &+= 1
        let ticket = generation
        let previous = waiting
        waiting = nil
        previous?.completion(false)
        return ticket
    }

    private func postNext() {
        guard !posting, let next = waiting else { return }
        waiting = nil
        posting = true
        let ticket = generation
        next.post { posted in
            let current = ticket == self.generation
            // A clear may have reached the system before this add. Repeat
            // it before submitting a newer status with the same identifier.
            if !current { self.remove() }
            self.posting = false
            next.completion(current && posted)
            self.postNext()
        }
    }
}

final class NotificationPresenter: NSObject, UNUserNotificationCenterDelegate {
    static let shared = NotificationPresenter()

    static let requestIdentifier = "vpn-status"

    private let notifications = StatusNotificationQueue {
        let center = UNUserNotificationCenter.current()
        let identifiers = [NotificationPresenter.requestIdentifier]
        center.removePendingNotificationRequests(withIdentifiers: identifiers)
        center.removeDeliveredNotifications(withIdentifiers: identifiers)
    }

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
        notifications.show(authorize: { reply in
            center.getNotificationSettings { settings in
                switch settings.authorizationStatus {
                case .authorized, .provisional:
                    DispatchQueue.main.async { reply(true) }
                case .notDetermined:
                    center.requestAuthorization(options: [.alert]) { granted, _ in
                        DispatchQueue.main.async { reply(granted) }
                    }
                default:
                    DispatchQueue.main.async { reply(false) }
                }
            }
        }, post: { reply in
            Self.post(center, title: title, message: message, generation: self.notifications.generation) { posted in
                DispatchQueue.main.async { reply(posted) }
            }
        }, completion: completion)
    }

    private static func post(_ center: UNUserNotificationCenter, title: String, message: String, generation: UInt64,
                             completion: @escaping (Bool) -> Void) {
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = message
        content.sound = nil
        content.interruptionLevel = .active
        content.userInfo = ["statusGeneration": NSNumber(value: generation)]
        let request = UNNotificationRequest(identifier: requestIdentifier, content: content, trigger: nil)
        center.add(request) { error in completion(error == nil) }
    }

    /// `clearNotification`: what the last one said is over.
    func clear() {
        notifications.clear()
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
        let identifier = Bundle.main.bundleIdentifier ?? "com.fuzevpn.app"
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
        // The system can ask to present an in-flight request after clear.
        let generation = (notification.request.content.userInfo["statusGeneration"] as? NSNumber)?.uint64Value
        DispatchQueue.main.async {
            completionHandler(generation == self.notifications.generation ? [.banner, .list] : [])
        }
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

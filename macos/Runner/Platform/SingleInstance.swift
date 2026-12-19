// SPDX-License-Identifier: MPL-2.0
//
// One interface per user session. LaunchServices already refuses a second
// instance for Finder, Dock, Spotlight, `open` and login launches and sends a
// reopen event to the running one instead. A direct execution of the binary
// or `open -n` is caught here: an exclusive `flock` on
// `~/Library/Application Support/<bundle id>/ui.lock` (application
// container), held for the life of the process. The second process hands
// over to the running one (unless it was started hidden) and exits; when no
// running instance can be found, it shows the localized startup failure,
// as the Windows `single_instance.h` does.

import AppKit
import Darwin
import Foundation

/// flock(2). The bare name also denotes the C `struct flock` of fcntl locks,
/// whose initializer Swift picks for `flock(fd, operation)`: the function
/// type of the local reference selects the function.
private func posixFlock(_ descriptor: Int32, _ operation: Int32) -> Int32 {
    let call: (Int32, Int32) -> Int32 = Darwin.flock
    return call(descriptor, operation)
}

final class SingleInstance {
    static let shared = SingleInstance()

    enum State {
        case unknown
        case acquired
        case held
        case failed
    }

    private(set) var state: State = .unknown
    private var descriptor: Int32 = -1

    private init() {}

    /// Takes the lock once; later calls return the first outcome.
    @discardableResult
    func acquire() -> State {
        guard state == .unknown else { return state }
        guard let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else {
            state = .failed
            return state
        }
        let directory = support.appendingPathComponent(Bundle.main.bundleIdentifier ?? "com.fuzevpn.mac",
                                                       isDirectory: true)
        do {
            try FileManager.default.createDirectory(
                at: directory, withIntermediateDirectories: true,
                attributes: [.posixPermissions: NSNumber(value: Int16(0o700))])
        } catch {
            state = .failed
            return state
        }
        let path = directory.appendingPathComponent("ui.lock").path
        let file = open(path, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0o600)
        if file < 0 {
            state = .failed
            return state
        }
        if posixFlock(file, LOCK_EX | LOCK_NB) == 0 {
            // Kept open (and locked) until the process exits.
            descriptor = file
            state = .acquired
        } else {
            let error = errno
            close(file)
            state = error == EAGAIN ? .held : .failed
        }
        return state
    }

    /// Called instead of a normal launch when the lock was not acquired.
    func handOverAndExit(startedHidden: Bool) -> Never {
        if state == .held {
            // The holder may still be registering with LaunchServices:
            // 100 x 50 ms, like the Windows window lookup.
            for _ in 0..<100 {
                if let other = otherInstance() {
                    if !startedHidden { reopen(other) }
                    exit(0)
                }
                usleep(50_000)
            }
        }
        StartupFailureDialog.show()
        exit(1)
    }

    private func otherInstance() -> NSRunningApplication? {
        guard let identifier = Bundle.main.bundleIdentifier else { return nil }
        let current = ProcessInfo.processInfo.processIdentifier
        return NSRunningApplication.runningApplications(withBundleIdentifier: identifier).first {
            $0.processIdentifier != current && !$0.isTerminated
        }
    }

    /// Opening the running application through LaunchServices activates it
    /// and delivers a reopen event, which shows its window.
    private func reopen(_ other: NSRunningApplication) {
        guard let url = other.bundleURL else {
            _ = other.activate(options: [])
            return
        }
        let configuration = NSWorkspace.OpenConfiguration()
        configuration.activates = true
        let done = DispatchSemaphore(value: 0)
        NSWorkspace.shared.openApplication(at: url, configuration: configuration) { _, _ in
            done.signal()
        }
        _ = done.wait(timeout: .now() + 2)
    }
}

/// Language selection of the native dialogs, ported from the Windows
/// `native_dialog_localization.h`: the language saved by the application
/// first, then the system's preferred language, French otherwise.
enum NativeLocalization {
    typealias Entry = StartupFailureCatalog.Entry

    static func find(_ code: String) -> Entry? {
        StartupFailureCatalog.entries.first { $0.code == code }
    }

    /// `NativeStoredCatalog`.
    static func stored(_ value: String) -> Entry? {
        guard value.utf16.count <= 64 else { return nil }
        let code = value.replacingOccurrences(of: "-", with: "_")
        if let entry = find(code) { return entry }
        let aliases: [String: String] = [
            "pt": "pt_BR", "no": "nb", "nn": "nb", "tl": "fil", "iw": "he",
            "pa_Guru": "pa", "az_Latn": "az", "uz_Latn": "uz", "sr_Cyrl": "sr", "ha_Latn": "ha",
            "zh": "zh_Hans", "zh_CN": "zh_Hans", "zh_SG": "zh_Hans",
            "zh_TW": "zh_Hant", "zh_HK": "zh_Hant", "zh_MO": "zh_Hant",
        ]
        return aliases[code].flatMap(find)
    }

    /// `NormalizeNativeLocale`: lowercase ASCII, `-` -> `_`, anything else
    /// rejects the name.
    private static func normalize(_ value: String) -> String {
        var normalized = ""
        for scalar in value.unicodeScalars {
            switch scalar {
            case "A"..."Z": normalized.unicodeScalars.append(Unicode.Scalar(scalar.value + 32)!)
            case "a"..."z", "0"..."9", "_": normalized.unicodeScalars.append(scalar)
            case "-": normalized.append("_")
            default: return ""
            }
        }
        return normalized
    }

    /// `NativeSystemCatalog`.
    static func system(_ locale: String) -> Entry {
        let fallback = find("fr") ?? StartupFailureCatalog.entries[0]
        let parts = normalize(locale).split(separator: "_", omittingEmptySubsequences: false).map(String.init)
        let language = parts.first ?? ""
        var script = ""
        var region = ""
        if parts.count > 1 {
            if parts[1].count == 4 { script = parts[1] } else { region = parts[1] }
            if parts.count > 2 { region = parts[2...].joined(separator: "_") }
        }
        if language == "zh" {
            let traditional = script == "hant" ||
                (script != "hans" && (region == "tw" || region == "hk" || region == "mo"))
            return find(traditional ? "zh_Hant" : "zh_Hans") ?? fallback
        }
        guard let selected = stored(language) else { return fallback }
        var requiredScript: String?
        switch selected.code {
        case "pa": requiredScript = "guru"
        case "az", "uz", "ha": requiredScript = "latn"
        case "sr": requiredScript = "cyrl"
        default: requiredScript = nil
        }
        if let required = requiredScript, !script.isEmpty, script != required { return fallback }
        if script.isEmpty && ((selected.code == "pa" && region == "pk") ||
                              (selected.code == "az" && region == "ir") ||
                              (selected.code == "uz" && region == "af")) {
            return fallback
        }
        return selected
    }

    static func resolve() -> Entry {
        if case .value(let saved) = SecureStore.read("app_language"), let entry = stored(saved) {
            return entry
        }
        return system(Locale.preferredLanguages.first ?? "fr")
    }
}

enum StartupFailureDialog {
    static func show() {
        let entry = NativeLocalization.resolve()
        let alert = NSAlert()
        alert.alertStyle = .critical
        alert.messageText = "FuzeVPN"
        alert.informativeText = entry.startupFailure
        alert.addButton(withTitle: entry.close)
        if #available(macOS 14.0, *) {
            NSApp.activate()
        } else {
            NSApp.activate(ignoringOtherApps: true)
        }
        _ = alert.runModal()
    }
}

// SPDX-License-Identifier: MPL-2.0
//
// Window, menu bar and process lifecycle of the interface, the macOS
// counterpart of the Windows `flutter_window.cpp` / `window_close_policy.h`:
// - closing the window (red button, Cmd+W) hides it to the menu bar while
//   the status item exists (no Dock icon while hidden); without a status
//   item the window stays and Dart is asked to confirm (`closeRequested`);
// - Cmd+Q, the app menu and the Dock's Quit also go to Dart's confirmation,
//   which calls `quit`; logout, restart and shutdown are never held up;
// - a launch at login (or `--minimized`) starts hidden in the menu bar and
//   shows the window if no status item appears within 10 s;
// - a reopen (Dock click, Finder, Spotlight, a second launch) shows it.

import AppKit
import FlutterMacOS
import Foundation

final class AppLifecycle: NSObject, NSWindowDelegate {
    static let shared = AppLifecycle()

    private(set) var window: NSWindow?
    private(set) var startedHidden = false
    private(set) var trayAvailable = false
    private var quitConfirmed = false
    private var sessionEnding = false
    private var hiddenStartTimer: DispatchWorkItem?
    private var saveTimer: DispatchWorkItem?
    private var observers: [NSObjectProtocol] = []

    private override init() {
        super.init()
    }

    // MARK: Setup

    /// From MainFlutterWindow.awakeFromNib, before anything is shown.
    func attach(_ window: NSWindow) {
        self.window = window
        window.delegate = self
        window.isReleasedWhenClosed = false
        window.backgroundColor = .windowBackgroundColor
        WindowGeometry.configure(window)
        observers.append(NotificationCenter.default.addObserver(
            forName: NSApplication.didChangeScreenParametersNotification, object: nil, queue: .main
        ) { [weak self] _ in
            guard let window = self?.window else { return }
            WindowGeometry.refit(window)
        })
    }

    func willFinishLaunching() {
        detectHiddenStart()
        // Logout must always reach applicationShouldTerminate, and a hidden
        // menu-bar app must never be terminated behind the user's back.
        ProcessInfo.processInfo.disableSuddenTermination()
        ProcessInfo.processInfo.disableAutomaticTermination("FuzeVPN status item")
        NotificationPresenter.shared.install()
        observers.append(NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.willPowerOffNotification, object: nil, queue: .main
        ) { [weak self] _ in
            self?.sessionEnding = true
        })
    }

    /// `--minimized`, or a launch at login. Called from will- and
    /// did-finish-launching: the launch Apple event is normally only current
    /// while applicationDidFinishLaunching runs.
    func detectHiddenStart() {
        guard !startedHidden else { return }
        if CommandLine.arguments.contains("--minimized") || Self.launchedAsLoginItem() {
            startedHidden = true
            NSApp.setActivationPolicy(.accessory)
        }
    }

    /// applicationDidFinishLaunching, once the single-instance lock is held.
    func didFinishLaunching() {
        if startedHidden {
            // The status item normally appears within a second. Without it
            // the window is the only way in.
            let timer = DispatchWorkItem { [weak self] in
                guard let self = self, !self.trayAvailable else { return }
                self.show()
            }
            hiddenStartTimer = timer
            DispatchQueue.main.asyncAfter(deadline: .now() + 10, execute: timer)
        } else {
            show()
        }
    }

    private static func fourCharCode(_ text: String) -> UInt32 {
        text.utf8.reduce(0) { ($0 << 8) | UInt32($1) }
    }

    /// The `oapp` event of a login launch carries keyAEPropData =
    /// keyAELaunchedAsLogInItem.
    private static func launchedAsLoginItem() -> Bool {
        guard let event = NSAppleEventManager.shared().currentAppleEvent,
              event.eventClass == fourCharCode("aevt"),
              event.eventID == fourCharCode("oapp"),
              let property = event.paramDescriptor(forKeyword: fourCharCode("prdt")) else { return false }
        return property.enumCodeValue == fourCharCode("lgit")
    }

    /// A quit event sent for logout, restart or shutdown (keyAEQuitReason).
    private static func quitForSessionEnd() -> Bool {
        guard let event = NSAppleEventManager.shared().currentAppleEvent,
              event.eventClass == fourCharCode("aevt"),
              event.eventID == fourCharCode("quit") else { return false }
        let keyword = fourCharCode("why?")
        guard let reason = event.attributeDescriptor(forKeyword: keyword)
                ?? event.paramDescriptor(forKeyword: keyword) else { return false }
        let reasons: Set<UInt32> = [
            fourCharCode("logo"),  // kAELogOut
            fourCharCode("rlgo"),  // kAEReallyLogOut
            fourCharCode("rrst"),  // kAEShowRestartDialog
            fourCharCode("rsdn"),  // kAEShowShutdownDialog
            fourCharCode("rest"),  // kAERestart
            fourCharCode("shut"),  // kAEShutDown
        ]
        return reasons.contains(reason.typeCodeValue) || reasons.contains(reason.enumCodeValue)
    }

    // MARK: Window

    func show() {
        cancelHiddenStart()
        guard let window = window else { return }
        if NSApp.activationPolicy() != .regular { NSApp.setActivationPolicy(.regular) }
        if window.isMiniaturized { window.deminiaturize(nil) }
        window.makeKeyAndOrderFront(nil)
        if #available(macOS 14.0, *) {
            NSApp.activate()
        } else {
            NSApp.activate(ignoringOtherApps: true)
        }
        // Activation is cooperative: when the system refuses it (another app
        // in front), ask for attention instead, like FlashWindowEx.
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) {
            if !NSApp.isActive { _ = NSApp.requestUserAttention(.informationalRequest) }
        }
    }

    private func hideToMenuBar() {
        guard let window = window else { return }
        WindowGeometry.save(window)
        window.orderOut(nil)
        NSApp.setActivationPolicy(.accessory)
    }

    private func cancelHiddenStart() {
        hiddenStartTimer?.cancel()
        hiddenStartTimer = nil
    }

    func setTrayAvailable(_ available: Bool) {
        trayAvailable = available
        if available {
            cancelHiddenStart()
        } else {
            show()
        }
    }

    // MARK: Quit

    /// `quit`: the user confirmed in Dart.
    func quit() {
        quitConfirmed = true
        DispatchQueue.main.async { NSApp.terminate(nil) }
    }

    func shouldTerminate() -> NSApplication.TerminateReply {
        if quitConfirmed || sessionEnding || Self.quitForSessionEnd() || window == nil ||
            WindowChannel.shared == nil {
            return .terminateNow
        }
        // Cmd+Q, Dock Quit: the same confirmation as closing without a
        // status item. Dart calls `quit` once the user agrees.
        show()
        WindowChannel.shared?.notify("closeRequested")
        return .terminateCancel
    }

    func willTerminate() {
        if let window = window, window.isVisible { WindowGeometry.save(window) }
    }

    // MARK: NSWindowDelegate

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        if trayAvailable {
            hideToMenuBar()
        } else {
            // No status item: the window is the only way back in and the only
            // place left to quit from. Dart opens its Quit confirmation; the
            // request itself changes nothing in the VPN.
            show()
            WindowChannel.shared?.notify("closeRequested")
        }
        return false
    }

    func windowDidMove(_ notification: Notification) {
        scheduleSave()
    }

    func windowDidResize(_ notification: Notification) {
        scheduleSave()
    }

    private func scheduleSave() {
        saveTimer?.cancel()
        let work = DispatchWorkItem { [weak self] in
            guard let window = self?.window, window.isVisible else { return }
            WindowGeometry.save(window)
        }
        saveTimer = work
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.5, execute: work)
    }
}

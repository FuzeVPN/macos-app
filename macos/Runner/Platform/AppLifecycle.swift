// SPDX-License-Identifier: MPL-2.0
//
// Window, menu bar and process lifecycle of the interface, the macOS
// counterpart of the Windows `flutter_window.cpp` / `window_close_policy.h`:
// - closing the window (red button, Cmd+W) hides it to the menu bar while
//   the status item exists (no Dock icon while hidden), after leaving full
//   screen; without a status item, or when FuzeVPN has to be quit and opened
//   again from the Applications folder, the window stays and Dart is asked
//   to confirm (`closeRequested`);
// - Cmd+Q, the app menu and the Dock's Quit also go to Dart's confirmation,
//   which calls `quit`, or hides the window until the Disconnect in progress
//   ends; logout, restart and shutdown are never held up (TunnelController
//   finishes an interrupted Disconnect at the next launch);
// - a launch at login (or `--minimized`) starts hidden in the menu bar, runs
//   the Flutter engine without its window and shows the window if no status
//   item appears within 10 s;
// - a reopen (Dock click, Finder, Spotlight, a second launch) shows it;
// - Dart follows whether the window can be seen and the display options of
//   the accessibility settings (`windowPresentation`), the Settings item of
//   the application menu opens its settings page (`openSettings`), and the
//   menu bar takes the language of the interface (`setMenuTitles`).

import AppKit
import FlutterMacOS
import Foundation

final class AppLifecycle: NSObject, NSWindowDelegate {
    static let shared = AppLifecycle()

    /// Longest wait of a Quit for the Disconnect in progress: the call that
    /// this Disconnect interrupts, the provider message and the session stop
    /// normally take a few seconds.
    private static let disconnectDeadline: TimeInterval = 60
    /// Longest wait of a Quit for the on-demand rule of a session that
    /// starts: TunnelController.Timeout.sessionStart, then one save.
    private static let ruleDeadline: TimeInterval = 25

    private(set) var window: NSWindow?
    private(set) var startedHidden = false
    private(set) var trayAvailable = false
    private(set) var presentation = WindowPresentation()
    private var presentationFollowed = false
    private var quitConfirmed = false
    /// System uptime of the last willPowerOffNotification.
    private var sessionEndingSince: TimeInterval?
    /// The user session is switched out (fast user switch).
    private var sessionSwitchedOut = false
    /// System uptime when the user session was last switched back in.
    private var sessionSwitchedInSince: TimeInterval?
    private var hiddenStartTimer: DispatchWorkItem?
    /// The window is entering or leaving full screen.
    private var fullScreenTransition = false
    /// The window closes to the menu bar once it has left full screen.
    private var hidesAfterFullScreen = false
    private var saveTimer: DispatchWorkItem?
    private var observers: [NSObjectProtocol] = []

    private override init() {
        super.init()
    }

    /// Logout, restart or shutdown under way (NSWorkspace
    /// willPowerOffNotification within SessionEndWindow). Main queue.
    var isSessionEnding: Bool {
        SessionEndWindow.contains(since: sessionEndingSince, now: ProcessInfo.processInfo.systemUptime)
    }

    /// The user session is switched out by a fast user switch, or was
    /// switched back in within UserSwitchWindow. Main queue.
    var isUserSessionInactive: Bool {
        UserSwitchWindow.contains(
            switchedOut: sessionSwitchedOut, switchedInSince: sessionSwitchedInSince,
            now: ProcessInfo.processInfo.systemUptime
        )
    }

    /// Whether the user session has stayed at the screen since `uptime`
    /// (system uptime): no other account had its desktop there. Main queue.
    func hasStayedActive(since uptime: TimeInterval) -> Bool {
        UserSwitchWindow.stayedActive(
            since: uptime, switchedOut: sessionSwitchedOut, switchedInSince: sessionSwitchedInSince)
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
        observers.append(NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.accessibilityDisplayOptionsDidChangeNotification, object: nil, queue: .main
        ) { [weak self] _ in
            self?.updatePresentation()
        })
    }

    func willFinishLaunching() {
        detectHiddenStart()
        // Logout must always reach applicationShouldTerminate, and a hidden
        // menu-bar app must never be terminated behind the user's back.
        ProcessInfo.processInfo.disableSuddenTermination()
        ProcessInfo.processInfo.disableAutomaticTermination("FuzeVPN status item")
        NotificationPresenter.shared.install()
        let workspaceCenter = NSWorkspace.shared.notificationCenter
        observers.append(workspaceCenter.addObserver(
            forName: NSWorkspace.willPowerOffNotification, object: nil, queue: .main
        ) { [weak self] _ in
            self?.sessionEndingSince = ProcessInfo.processInfo.systemUptime
        })
        // Posted before the user session is switched out, and when it is
        // switched back in; the application keeps running meanwhile.
        observers.append(workspaceCenter.addObserver(
            forName: NSWorkspace.sessionDidResignActiveNotification, object: nil, queue: .main
        ) { [weak self] _ in
            self?.sessionSwitchedOut = true
        })
        observers.append(workspaceCenter.addObserver(
            forName: NSWorkspace.sessionDidBecomeActiveNotification, object: nil, queue: .main
        ) { [weak self] _ in
            self?.sessionSwitchedOut = false
            self?.sessionSwitchedInSince = ProcessInfo.processInfo.systemUptime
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
            // FlutterViewController runs its engine when its view appears,
            // which a window that stays hidden never does: without this, no
            // Dart code runs (no status item, no launch connection). The
            // view does not run it again when the window shows later.
            guard runEngine() else {
                show()
                return
            }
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

    private func runEngine() -> Bool {
        guard let controller = window?.contentViewController as? FlutterViewController else { return false }
        return controller.engine.run(withEntrypoint: nil)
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
        hidesAfterFullScreen = false
        guard let window = window else { return }
        if NSApp.activationPolicy() != .regular { NSApp.setActivationPolicy(.regular) }
        if window.isMiniaturized { window.deminiaturize(nil) }
        window.makeKeyAndOrderFront(nil)
        updatePresentation(visible: true)
        // Also on macOS 14 and later, although deprecated: activate() may leave
        // the window of a menu bar application behind the active one.
        NSApp.activate(ignoringOtherApps: true)
        // Activation is cooperative: when the system refuses it (another app
        // in front), ask for attention instead, like FlashWindowEx.
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) {
            if !NSApp.isActive { _ = NSApp.requestUserAttention(.informationalRequest) }
        }
    }

    private func hideToMenuBar() {
        guard let window = window else { return }
        switch WindowHiding.step(
            fullScreen: window.styleMask.contains(.fullScreen), inTransition: fullScreenTransition
        ) {
        case .hide:
            hideNow(window)
        case .leaveFullScreen:
            hidesAfterFullScreen = true
            window.toggleFullScreen(nil)
        case .waitForTransition:
            hidesAfterFullScreen = true
        }
    }

    private func hideNow(_ window: NSWindow) {
        hidesAfterFullScreen = false
        WindowGeometry.save(window)
        window.orderOut(nil)
        updatePresentation(visible: false)
        NSApp.setActivationPolicy(.accessory)
    }

    /// "Settings…" in the application menu (Cmd+, reaches it when Flutter
    /// leaves the key unused).
    func openSettings() {
        show()
        WindowChannel.shared?.notify("openSettings")
    }

    /// `setMenuTitles`: the interface may use another language than macOS.
    func setMenuTitles(_ titles: [String: String]) {
        guard let menu = NSApp.mainMenu else { return }
        MenuTitles.apply(titles, to: menu, services: NSApp.servicesMenu, help: NSApp.helpMenu)
    }

    // MARK: Presentation

    /// `windowPresentation`: the current state. Every later change is then
    /// sent to Dart, never one from before it listened.
    func followPresentation() -> [String: Any] {
        updatePresentation()
        presentationFollowed = true
        return presentation.channelValue
    }

    /// Reads the display options again; `visible` is nil when unchanged.
    private func updatePresentation(visible: Bool? = nil) {
        let workspace = NSWorkspace.shared
        let next = WindowPresentation(
            visible: visible ?? presentation.visible,
            increaseContrast: workspace.accessibilityDisplayShouldIncreaseContrast,
            reduceMotion: workspace.accessibilityDisplayShouldReduceMotion
        )
        guard next != presentation else { return }
        presentation = next
        if presentationFollowed {
            WindowChannel.shared?.notify("windowPresentation", arguments: next.channelValue)
        }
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

    /// `quit`: the user confirmed in Dart. A kill switch that is being set
    /// up is finished first, behind a hidden window; quitting again ends the
    /// application at once.
    func quit() {
        quitConfirmed = true
        if TunnelController.shared.isArmingRule { hideToMenuBar() }
        TunnelController.shared.whenRuleIsArmed(timeout: AppLifecycle.ruleDeadline) {
            DispatchQueue.main.async { NSApp.terminate(nil) }
        }
    }

    /// `quit` with `finishingDisconnect`: the user confirmed while Dart
    /// disconnects. The window goes at once, Dart calls `quit` when the
    /// Disconnect ends, and the deadline quits without it. Not
    /// `.terminateLater`: AppKit then waits in a nested run loop, and the
    /// main queue that the Disconnect needs would not run inside the block
    /// that asked to terminate.
    func quitAfterDisconnect() {
        quitConfirmed = true
        hideToMenuBar()
        DispatchQueue.main.asyncAfter(deadline: .now() + AppLifecycle.disconnectDeadline) { NSApp.terminate(nil) }
    }

    func shouldTerminate() -> NSApplication.TerminateReply {
        SessionEndWindow.shouldTerminate(
            since: sessionEndingSince, now: ProcessInfo.processInfo.systemUptime,
            confirmed: quitConfirmed, systemQuit: Self.quitForSessionEnd(),
            canAsk: window != nil && WindowChannel.shared != nil
        ) {
            // Cmd+Q, Dock Quit: the same confirmation as closing without a
            // status item. Dart calls `quit` once the user agrees.
            show()
            WindowChannel.shared?.notify("closeRequested")
        }
    }

    func willTerminate() {
        if let window = window, window.isVisible { WindowGeometry.save(window) }
    }

    // MARK: NSWindowDelegate

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        if trayAvailable && !SystemExtensionActivator.shared.requiresApplicationsFolder {
            hideToMenuBar()
        } else {
            // No status item: the window is the only way back in and the only
            // place left to quit from. Dart opens its Quit confirmation; the
            // request itself changes nothing in the VPN. The same outside the
            // Applications folder: this copy can never connect, and hidden it
            // would answer for the one copied there (SingleInstance).
            show()
            WindowChannel.shared?.notify("closeRequested")
        }
        return false
    }

    // Full screen: a window closed there leaves full screen first
    // (hideToMenuBar), then hides, unless it was shown again meanwhile.
    // AppKit ignores another change made from inside these calls.

    func windowWillEnterFullScreen(_ notification: Notification) {
        fullScreenTransition = true
    }

    func windowDidEnterFullScreen(_ notification: Notification) {
        fullScreenTransitionEnded()
    }

    func windowDidFailToEnterFullScreen(_ window: NSWindow) {
        fullScreenTransitionEnded()
    }

    func windowWillExitFullScreen(_ notification: Notification) {
        fullScreenTransition = true
    }

    func windowDidExitFullScreen(_ notification: Notification) {
        fullScreenTransitionEnded()
    }

    func windowDidFailToExitFullScreen(_ window: NSWindow) {
        fullScreenTransition = false
        // Closing is still what the user asked for.
        guard hidesAfterFullScreen else { return }
        DispatchQueue.main.async {
            if self.hidesAfterFullScreen { self.hideNow(window) }
        }
    }

    private func fullScreenTransitionEnded() {
        fullScreenTransition = false
        guard hidesAfterFullScreen else { return }
        DispatchQueue.main.async {
            if self.hidesAfterFullScreen { self.hideToMenuBar() }
        }
    }

    func windowDidMove(_ notification: Notification) {
        scheduleSave()
    }

    func windowDidResize(_ notification: Notification) {
        scheduleSave()
    }

    /// Covered, minimized, on another space, the display asleep, or back.
    func windowDidChangeOcclusionState(_ notification: Notification) {
        guard let window = window else { return }
        updatePresentation(visible: window.isVisible && window.occlusionState.contains(.visible))
    }

    /// The occlusion state can stay "not visible" when a covered window comes
    /// back: the window in use is always taken for visible.
    func windowDidBecomeKey(_ notification: Notification) {
        updatePresentation(visible: true)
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

/// How a window closed to the menu bar goes away. Ordered out in full screen,
/// it would leave its Space behind, black and empty.
enum WindowHiding {
    enum Step: Equatable {
        case hide
        case leaveFullScreen
        /// It enters or leaves full screen: decided again once it is done,
        /// AppKit ignores a change asked for meanwhile.
        case waitForTransition
    }

    static func step(fullScreen: Bool, inTransition: Bool) -> Step {
        if inTransition { return .waitForTransition }
        return fullScreen ? .leaveFullScreen : .hide
    }
}

/// What Dart follows of the window and of the display options that Flutter
/// does not read on macOS.
struct WindowPresentation: Equatable {
    /// False while nobody can see the window: hidden in the menu bar,
    /// minimized, covered, or not shown yet.
    var visible = false
    var increaseContrast = false
    var reduceMotion = false

    var channelValue: [String: Any] {
        ["visible": visible, "increaseContrast": increaseContrast, "reduceMotion": reduceMotion]
    }
}

/// The titles of MainMenu.xib, found by what the items do. The name of the
/// application has none, and AppKit names the full screen item itself, for it
/// changes with the state of the window.
enum MenuTitles {
    static let items: [String: String] = [
        "orderFrontStandardAboutPanel:": "about",
        "openSettings:": "settings",
        "hide:": "hide",
        "hideOtherApplications:": "hideOthers",
        "unhideAllApplications:": "showAll",
        "terminate:": "quit",
        "undo:": "undo",
        "redo:": "redo",
        "cut:": "cut",
        "copy:": "copy",
        "paste:": "paste",
        "delete:": "delete",
        "selectAll:": "selectAll",
        "performClose:": "close",
        "performMiniaturize:": "minimize",
        "performZoom:": "zoom",
        "arrangeInFront:": "bringAllToFront",
    ]

    /// A menu is known by one of its items.
    static let menus: [String: String] = [
        "copy:": "edit",
        "toggleFullScreen:": "view",
        "performMiniaturize:": "window",
    ]

    static func apply(_ titles: [String: String], to menu: NSMenu, services: NSMenu?, help: NSMenu?) {
        for item in menu.items {
            guard let submenu = item.submenu else {
                if let action = item.action, let key = items[NSStringFromSelector(action)],
                   let title = titles[key] {
                    item.title = title
                }
                continue
            }
            let key: String?
            if submenu === services {
                key = "services"
            } else if submenu === help {
                key = "help"
            } else {
                key = submenu.items.compactMap { child in
                    child.action.flatMap { menus[NSStringFromSelector($0)] }
                }.first
            }
            if let key = key, let title = titles[key] {
                item.title = title
                submenu.title = title
            }
            // macOS fills it with the actions of other applications.
            if submenu !== services {
                apply(titles, to: submenu, services: services, help: help)
            }
        }
    }
}

/// How long the user session counts as ending after
/// willPowerOffNotification: nothing tells that a logout, a restart or a
/// shutdown was cancelled (an application refused to quit).
enum SessionEndWindow {
    static let duration: TimeInterval = 120

    /// Whether the user session still counts as ending at `now`, for a
    /// willPowerOffNotification at `since` (system uptime, nil: none).
    static func contains(since: TimeInterval?, now: TimeInterval) -> Bool {
        guard let since = since else { return false }
        return now >= since && now - since < duration
    }

    /// After a cancelled logout a later Quit needs Dart's confirmation
    /// again, including its wait for a Disconnect that is still in progress.
    static func shouldTerminate(
        since: TimeInterval?, now: TimeInterval, confirmed: Bool, systemQuit: Bool,
        canAsk: Bool, requestConfirmation: () -> Void
    ) -> NSApplication.TerminateReply {
        if confirmed || systemQuit || !canAsk || contains(since: since, now: now) {
            return .terminateNow
        }
        requestConfirmation()
        return .terminateCancel
    }
}

/// A fast user switch: while the user session is switched out, and for a
/// short while after it is switched back in, so that the stop of the switch
/// is not taken for a stop made outside the application even when it is
/// handled late.
enum UserSwitchWindow {
    static let grace: TimeInterval = 10

    /// Whether a user switch still counts at `now`: `switchedOut`, or
    /// switched back in at `switchedInSince` (system uptime, nil: never).
    static func contains(switchedOut: Bool, switchedInSince: TimeInterval?, now: TimeInterval) -> Bool {
        if switchedOut { return true }
        guard let since = switchedInSince else { return false }
        return now >= since && now - since < grace
    }

    /// Whether no user switch happened since `uptime`.
    static func stayedActive(since uptime: TimeInterval, switchedOut: Bool, switchedInSince: TimeInterval?) -> Bool {
        if switchedOut { return false }
        guard let back = switchedInSince else { return true }
        return back <= uptime
    }
}

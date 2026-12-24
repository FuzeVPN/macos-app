// SPDX-License-Identifier: MPL-2.0
//
// Application delegate: launch, reopen and termination go through
// AppLifecycle (window, menu bar and quit policy).

import Cocoa
import FlutterMacOS

@main
class AppDelegate: FlutterAppDelegate {
    /// FlutterAppDelegate adopts NSApplicationDelegate, so every optional
    /// delegate method is visible on it; only those it implements may be
    /// forwarded to super.
    private static func superImplements(_ selector: Selector) -> Bool {
        FlutterAppDelegate.instancesRespond(to: selector)
    }

    override func applicationWillFinishLaunching(_ notification: Notification) {
        // Flutter replaces APP_NAME in the menu and window titles here.
        if Self.superImplements(#selector(NSApplicationDelegate.applicationWillFinishLaunching(_:))) {
            super.applicationWillFinishLaunching(notification)
        }
        AppLifecycle.shared.willFinishLaunching()
    }

    override func applicationDidFinishLaunching(_ notification: Notification) {
        if Self.superImplements(#selector(NSApplicationDelegate.applicationDidFinishLaunching(_:))) {
            super.applicationDidFinishLaunching(notification)
        }
        AppLifecycle.shared.detectHiddenStart()
        guard SingleInstance.shared.acquire() == .acquired else {
            SingleInstance.shared.handOverAndExit(startedHidden: AppLifecycle.shared.startedHidden)
        }
        ConnectivityMonitor.shared.start()
        VpnActivityObserver.shared.start()
        AppLifecycle.shared.didFinishLaunching()
    }

    override func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        // Not forwarded: the quit confirmation is FuzeVPN's own
        // (`closeRequested`, then `quit`).
        AppLifecycle.shared.shouldTerminate()
    }

    override func applicationWillTerminate(_ notification: Notification) {
        AppLifecycle.shared.willTerminate()
        if Self.superImplements(#selector(NSApplicationDelegate.applicationWillTerminate(_:))) {
            super.applicationWillTerminate(notification)
        }
    }

    /// The VPN and the menu bar item outlive the window.
    override func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }

    /// Dock click, Finder or Spotlight launch of the running app, or a second
    /// launch handed over by SingleInstance.
    override func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        AppLifecycle.shared.show()
        return true
    }

    /// "Settings…" of the application menu (MainMenu.xib).
    @IBAction func openSettings(_ sender: Any?) {
        AppLifecycle.shared.openSettings()
    }

    override func applicationSupportsSecureRestorableState(_ app: NSApplication) -> Bool {
        true
    }
}

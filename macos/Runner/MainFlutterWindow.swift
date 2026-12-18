// SPDX-License-Identifier: MPL-2.0
//
// The FuzeVPN window. It starts hidden (`visibleAtLaunch = NO` in
// MainMenu.xib); AppLifecycle decides when to show it.

import Cocoa
import FlutterMacOS

class MainFlutterWindow: NSWindow {
    override func awakeFromNib() {
        // A second interface process never starts a Flutter engine: once
        // launched it hands over to the running instance (AppDelegate).
        if SingleInstance.shared.acquire() == .acquired {
            let flutterViewController = FlutterViewController()
            contentViewController = flutterViewController
            RegisterGeneratedPlugins(registry: flutterViewController)
            let messenger = flutterViewController.engine.binaryMessenger
            PlatformChannels.register(with: messenger)
            WireGuardChannel.register(with: messenger)
            OpenVpnChannel.register(with: messenger)
            AppLifecycle.shared.attach(self)
        }
        super.awakeFromNib()
    }
}

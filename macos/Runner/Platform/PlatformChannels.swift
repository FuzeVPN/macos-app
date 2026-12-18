// SPDX-License-Identifier: MPL-2.0
//
// Registration of the runner's platform channels (window, secure store,
// diagnostics store, diagnostics, update). The VPN channels register
// themselves next to these in MainFlutterWindow.

import FlutterMacOS

enum PlatformChannels {
    static func register(with messenger: FlutterBinaryMessenger) {
        SecureStoreChannel.register(with: messenger)
        DiagnosticsStoreChannel.register(with: messenger)
        DiagnosticsChannel.register(with: messenger)
        UpdateChannel.register(with: messenger)
        WindowChannel.register(with: messenger)
    }
}

// SPDX-License-Identifier: MPL-2.0
//
// `fuzevpn/update`: there is no in-app updater on macOS in this version
// (updates are published on the releases page). `getEnvironment` describes
// this copy with `supported: false`; every other method of the Windows
// contract (prepareUpdate, installUpdate, discardUpdate, waitForPortableExit)
// answers `update_unsupported`, so nothing can look like a started update.

import FlutterMacOS
import Foundation

final class UpdateChannel {
    static let name = "fuzevpn/update"
    private static var instance: UpdateChannel?

    private let channel: FlutterMethodChannel

    static func register(with messenger: FlutterBinaryMessenger) {
        instance = UpdateChannel(messenger: messenger)
    }

    private init(messenger: FlutterBinaryMessenger) {
        channel = FlutterMethodChannel(
            name: Self.name, binaryMessenger: messenger,
            codec: FlutterStandardMethodCodec.sharedInstance())
        channel.setMethodCallHandler { call, result in
            if call.method == "getEnvironment" {
                result(Self.environment())
            } else {
                result(FlutterError(code: "update_unsupported",
                                    message: "In-app updates are not available on macOS.", details: nil))
            }
        }
    }

    /// Architecture of the running slice of the universal binary.
    static var architecture: String {
        #if arch(arm64)
        return "arm64"
        #else
        return "x64"
        #endif
    }

    static func environment() -> [String: Any] {
        let os = ProcessInfo.processInfo.operatingSystemVersion
        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
        return [
            "supported": false,
            "mode": "installed",
            "installation_mode": "installed",
            "version": version,
            "os_version": "\(os.majorVersion).\(os.minorVersion).\(os.patchVersion)",
            "os_major": NSNumber(value: Int64(os.majorVersion)),
            "arch": architecture,
        ]
    }
}

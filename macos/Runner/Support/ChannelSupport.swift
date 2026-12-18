// SPDX-License-Identifier: MPL-2.0
//
// Helpers shared by the Flutter method channel handlers of the runner.

import FlutterMacOS
import Foundation

extension TunnelError {
    /// PlatformException(code, message, details) on the Dart side.
    var flutterError: FlutterError {
        FlutterError(code: code, message: message, details: details?.anyValue)
    }
}

/// Arguments of a FlutterMethodCall, decoded once.
struct ChannelArguments {
    let value: JSONValue

    /// nil when the call carries a value the standard codec cannot express
    /// as JSON (typed data); callers answer `invalid_argument`.
    init?(_ call: FlutterMethodCall) {
        guard let value = JSONValue(any: call.arguments) else { return nil }
        self.value = value
    }

    var object: [String: JSONValue]? { value.objectValue }

    func string(_ key: String) -> String? { value[key]?.stringValue }
    func bool(_ key: String) -> Bool? { value[key]?.boolValue }
    func int(_ key: String) -> Int64? { value[key]?.intValue }
    func has(_ key: String) -> Bool { value[key] != nil }
}

/// Completes a FlutterResult on the main queue exactly once.
final class OnceResult {
    private let lock = NSLock()
    private var result: FlutterResult?

    init(_ result: @escaping FlutterResult) {
        self.result = result
    }

    func success(_ value: Any?) {
        complete(value ?? NSNull())
    }

    func failure(_ error: TunnelError) {
        complete(error.flutterError)
    }

    func complete(_ value: Any?) {
        lock.lock()
        let pending = result
        result = nil
        lock.unlock()
        guard let pending = pending else { return }
        if Thread.isMainThread {
            pending(value)
        } else {
            DispatchQueue.main.async { pending(value) }
        }
    }
}

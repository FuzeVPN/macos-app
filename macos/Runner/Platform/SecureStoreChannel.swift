// SPDX-License-Identifier: MPL-2.0
//
// `com.fuzevpn/secure_store`: the Dart secure store, one data-protection
// Keychain item per key (service `com.fuzevpn.app.secure-store`, account =
// key). Same contract as the Windows `secure_store_channel.cpp`: fixed key
// list, String values, `null` for an absent value, the same error codes and
// messages. Keychain calls run in FIFO order on one serial queue, which Dart
// relies on (a write followed by a read of the same key).

import FlutterMacOS
import Foundation
import Security

enum SecureStore {
    /// Keys the Dart side may use (`IsAllowedKey` on Windows).
    static let allowedKeys: Set<String> = [
        "access_token", "renewable_session", "pending_session_revocations",
        "pending_session_revocations_recovery",
        "selected_location", "theme_mode", "vpn_protocol", "automatic_network_memory",
        "app_language", "kill_switch", "dns_protection", "ipv6_protection",
        "automatic_reconnect", "security_settings", "ipv4_only", "split_tunnel_settings",
        "auto_connect_on_launch", "windows_notifications", "favorite_locations",
        "recent_locations", "current_device_id", "stealth_cache", "device_removed",
        "location_migration_id", "location_migration_device_id",
        "location_migration_target_location_id", "location_migration_user_id",
        "location_migration_state", "menu_bar_icon",
    ]

    /// Stored blobs are 1 B..1 MiB; values are at most 512 KiB of UTF-8.
    static let maximumStoredBytes = 1024 * 1024
    static let maximumValueBytes = maximumStoredBytes / 2

    /// Every stored value starts with this format byte, so that an empty
    /// String (Dart stores them, for example an empty favourites list) is a
    /// non-empty item, as the encrypted Windows blob of "" is.
    static let formatVersion: UInt8 = 0x01

    /// Retry delays of the Windows store (10..160 ms, 6 attempts in total).
    static let retryDelaysMs: [UInt32] = [10, 20, 40, 80, 160]

    static func isValidKey(_ key: String) -> Bool {
        guard !key.isEmpty, key.utf8.count <= 80 else { return false }
        for byte in key.utf8 {
            let lower = byte >= 0x61 && byte <= 0x7a
            let digit = byte >= 0x30 && byte <= 0x39
            if !(lower || digit || byte == 0x5f) { return false }
        }
        return allowedKeys.contains(key)
    }

    static func item(_ key: String) -> KeychainItem {
        KeychainItem(service: KeychainService.secureStore, account: key)
    }

    enum ReadOutcome {
        case value(String)
        case absent
        case failed(code: String, status: OSStatus)
    }

    static func read(_ key: String) -> ReadOutcome {
        switch item(key).read() {
        case .notFound:
            return .absent
        case .failure(let status):
            if status == errSecDecode {
                return .failed(code: "storage_decryption_failed", status: status)
            }
            if KeychainItem.isAccessDenied(status) {
                return .failed(code: "storage_access_denied", status: status)
            }
            return .failed(code: "storage_io_error", status: status)
        case .found(let data):
            guard !data.isEmpty, data.count <= maximumStoredBytes,
                  data.first == formatVersion,
                  let text = UTF8Text.decode(data.dropFirst()) else {
                return .failed(code: "storage_corrupt", status: errSecSuccess)
            }
            return .value(text)
        }
    }

    struct Failure {
        let stage: String
        let status: OSStatus
        let attempts: Int
    }

    /// Upsert with the Windows retry budget. A concurrent add (duplicate) and
    /// a locked keychain (interaction not allowed) are retried.
    static func write(_ key: String, _ value: String) -> Failure? {
        var data = Data([formatVersion])
        data.append(contentsOf: Array(value.utf8))
        defer { data.resetBytes(in: 0..<data.count) }
        let target = item(key)
        var status = errSecSuccess
        for attempt in 1...(retryDelaysMs.count + 1) {
            status = target.update(data)
            if status == errSecItemNotFound {
                status = target.add(data, label: "FuzeVPN")
            }
            if status == errSecSuccess { return nil }
            let transient = status == errSecDuplicateItem || status == errSecInteractionNotAllowed
            if !transient || attempt > retryDelaysMs.count {
                return Failure(stage: "secure_store_write", status: status, attempts: attempt)
            }
            usleep(retryDelaysMs[attempt - 1] * 1000)
        }
        return Failure(stage: "secure_store_write", status: status, attempts: retryDelaysMs.count + 1)
    }

    static func delete(_ key: String) -> Failure? {
        let target = item(key)
        var status = errSecSuccess
        for attempt in 1...(retryDelaysMs.count + 1) {
            status = target.delete()
            if status == errSecSuccess || status == errSecItemNotFound { return nil }
            let transient = status == errSecDuplicateItem || status == errSecInteractionNotAllowed
            if !transient || attempt > retryDelaysMs.count {
                return Failure(stage: "secure_store_delete", status: status, attempts: attempt)
            }
            usleep(retryDelaysMs[attempt - 1] * 1000)
        }
        return Failure(stage: "secure_store_delete", status: status, attempts: retryDelaysMs.count + 1)
    }
}

/// Strict UTF-8 decoding (no replacement characters, no overlong forms, no
/// surrogates), the equivalent of MB_ERR_INVALID_CHARS on Windows.
enum UTF8Text {
    static func isValid<C: Collection>(_ bytes: C) -> Bool where C.Element == UInt8 {
        var iterator = bytes.makeIterator()
        while let lead = iterator.next() {
            if lead < 0x80 { continue }
            let count: Int
            let minimum: UInt32
            var scalar: UInt32
            switch lead {
            case 0xc2...0xdf: count = 1; minimum = 0x80; scalar = UInt32(lead & 0x1f)
            case 0xe0...0xef: count = 2; minimum = 0x800; scalar = UInt32(lead & 0x0f)
            case 0xf0...0xf4: count = 3; minimum = 0x10000; scalar = UInt32(lead & 0x07)
            default: return false
            }
            for _ in 0..<count {
                guard let next = iterator.next(), next & 0xc0 == 0x80 else { return false }
                scalar = (scalar << 6) | UInt32(next & 0x3f)
            }
            if scalar < minimum || scalar > 0x10ffff || (scalar >= 0xd800 && scalar <= 0xdfff) {
                return false
            }
        }
        return true
    }

    static func decode<C: Collection>(_ bytes: C) -> String? where C.Element == UInt8 {
        guard isValid(bytes) else { return nil }
        return String(decoding: Array(bytes), as: UTF8.self)
    }
}

final class SecureStoreChannel {
    static let name = "com.fuzevpn/secure_store"
    private static var instance: SecureStoreChannel?

    private let channel: FlutterMethodChannel
    private let queue = DispatchQueue(label: "com.fuzevpn.secure-store")

    static func register(with messenger: FlutterBinaryMessenger) {
        instance = SecureStoreChannel(messenger: messenger)
    }

    private init(messenger: FlutterBinaryMessenger) {
        channel = FlutterMethodChannel(
            name: Self.name, binaryMessenger: messenger,
            codec: FlutterStandardMethodCodec.sharedInstance())
        channel.setMethodCallHandler { [weak self] call, result in
            self?.handle(call, result: result)
        }
    }

    private func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        let arguments = call.arguments as? [String: Any]
        guard let key = arguments?["key"] as? String, SecureStore.isValidKey(key) else {
            result(FlutterError(code: "invalid_argument", message: "Invalid secure-store key.", details: nil))
            return
        }
        let reply = OnceResult(result)
        switch call.method {
        case "read":
            queue.async {
                switch SecureStore.read(key) {
                case .value(let value):
                    reply.success(value)
                case .absent:
                    reply.success(nil)
                case .failed(let code, let status):
                    // Never delete on a read failure: the value is preserved.
                    reply.complete(FlutterError(
                        code: code,
                        message: "The protected value could not be read; it has been preserved.",
                        details: ["os_status": NSNumber(value: status)]))
                }
            }
        case "write":
            guard let value = arguments?["value"] as? String,
                  value.utf8.count <= SecureStore.maximumValueBytes else {
                result(FlutterError(
                    code: "storage_error", message: "Unable to protect the value.",
                    details: ["stage": "secure_store_protect", "attempts": NSNumber(value: Int32(0))] as [String: Any]))
                return
            }
            queue.async {
                if let failure = SecureStore.write(key, value) {
                    reply.complete(Self.failureError("Unable to protect the value.", failure))
                } else {
                    reply.success(nil)
                }
            }
        case "delete":
            queue.async {
                if let failure = SecureStore.delete(key) {
                    reply.complete(Self.failureError("Unable to remove the protected value.", failure))
                } else {
                    reply.success(nil)
                }
            }
        default:
            result(FlutterMethodNotImplemented)
        }
    }

    /// Only the fixed stage, the numeric status and the attempt count leave
    /// the process: never a value or a system message.
    private static func failureError(_ message: String, _ failure: SecureStore.Failure) -> FlutterError {
        FlutterError(code: "storage_error", message: message, details: [
            "stage": failure.stage,
            "os_status": NSNumber(value: failure.status),
            "attempts": NSNumber(value: Int32(clamping: failure.attempts)),
        ] as [String: Any])
    }
}

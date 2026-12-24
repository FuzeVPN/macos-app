// SPDX-License-Identifier: MPL-2.0
//
// Key and identity checks of the provider (Windows IsWireGuardKey,
// IsAccountID, IsAmneziaWgKey) and the account binding carried in the
// request secret. The application owns the identities (Keychain); the
// provider only verifies that the private key it receives matches the bound
// public key before handing it to the engine. It then wipes its copies in
// bytes; the strings of the request and the engine's own copy remain.

import CryptoKit
import Foundation

enum KeyMaterial {
    /// Base64 of 32 zero bytes: never a usable AmneziaWG key.
    static let zeroKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

    /// Standard padded base64 of exactly 32 bytes (44 characters).
    static func isWireGuardKey(_ value: String) -> Bool {
        let bytes = Array(value.utf8)
        guard bytes.count == 44, bytes.last == UInt8(ascii: "=") else { return false }
        for byte in bytes.dropLast() {
            let allowed = (byte >= UInt8(ascii: "A") && byte <= UInt8(ascii: "Z")) ||
                (byte >= UInt8(ascii: "a") && byte <= UInt8(ascii: "z")) ||
                (byte >= UInt8(ascii: "0") && byte <= UInt8(ascii: "9")) ||
                byte == UInt8(ascii: "+") || byte == UInt8(ascii: "/")
            if !allowed { return false }
        }
        guard var decoded = Data(base64Encoded: value) else { return false }
        defer { SecureMemory.wipe(&decoded) }
        return decoded.count == 32
    }

    static func isAmneziaWgKey(_ value: String) -> Bool {
        isWireGuardKey(value) && value != zeroKey
    }

    /// 1 to 128 characters of [A-Za-z0-9_-].
    static func isAccountId(_ value: String) -> Bool {
        let bytes = Array(value.utf8)
        guard !bytes.isEmpty, bytes.count <= 128 else { return false }
        return bytes.allSatisfy { byte in
            (byte >= UInt8(ascii: "a") && byte <= UInt8(ascii: "z")) ||
                (byte >= UInt8(ascii: "A") && byte <= UInt8(ascii: "Z")) ||
                (byte >= UInt8(ascii: "0") && byte <= UInt8(ascii: "9")) ||
                byte == UInt8(ascii: "-") || byte == UInt8(ascii: "_")
        }
    }

    /// X25519 public key of a base64 private key, or nil.
    static func publicKey(forPrivateKey privateKey: String) -> String? {
        guard isWireGuardKey(privateKey), var raw = Data(base64Encoded: privateKey) else { return nil }
        defer { SecureMemory.wipe(&raw) }
        guard let key = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: raw) else { return nil }
        return key.publicKey.rawRepresentation.base64EncodedString()
    }
}

/// `{user, account, publicKey}` of the identity a key belongs to (Windows
/// VpnReconnectBinding: every field non-empty and equal).
struct IdentityBinding: Equatable {
    var user: String
    var account: String
    var publicKey: String

    init(user: String, account: String, publicKey: String) {
        self.user = user
        self.account = account
        self.publicKey = publicKey
    }

    init?(_ value: JSONValue?) {
        guard let map = value?.objectValue,
              let user = map["user"]?.stringValue, !user.isEmpty, user.utf8.count <= 256,
              let account = map["account"]?.stringValue, KeyMaterial.isAccountId(account),
              let publicKey = map["publicKey"]?.stringValue, KeyMaterial.isWireGuardKey(publicKey) else {
            return nil
        }
        self.init(user: user, account: account, publicKey: publicKey)
    }

    func matches(_ other: IdentityBinding) -> Bool {
        !user.isEmpty && !account.isEmpty && !publicKey.isEmpty && self == other
    }
}

/// Private key and binding from a request secret. This copy of the private
/// key is held as bytes so that it can be wiped; the string it comes from
/// cannot.
struct SecretKey {
    private(set) var privateKey: [UInt8]
    var binding: IdentityBinding?

    init(privateKey text: String, binding: IdentityBinding?) {
        privateKey = Array(text.utf8)
        self.binding = binding
    }

    var text: String { String(decoding: privateKey, as: UTF8.self) }

    mutating func wipe() {
        SecureMemory.wipe(&privateKey)
    }

    /// WireGuard and Stealth: `{"privateKey", "binding"}`; the key must be
    /// valid and derive the bound public key.
    static func wireGuard(_ secret: JSONValue?) -> SecretKey? {
        guard let map = secret?.objectValue,
              let key = map["privateKey"]?.stringValue,
              let binding = IdentityBinding(map["binding"]),
              KeyMaterial.isWireGuardKey(key),
              KeyMaterial.publicKey(forPrivateKey: key) == binding.publicKey else { return nil }
        return SecretKey(privateKey: key, binding: binding)
    }

    /// AmneziaWG: the bare key string, or `{"privateKey", "binding"?}`. The
    /// binding of an AmneziaWG key is rebuilt from the account of the
    /// arguments and the public key derived here; only the `user` of a
    /// supplied binding is used.
    static func amneziaWg(_ secret: JSONValue?, account: String) -> SecretKey? {
        var key: String?
        var user = ""
        if let text = secret?.stringValue {
            key = text
        } else if let map = secret?.objectValue {
            key = map["privateKey"]?.stringValue
            if let bound = map["binding"]?.objectValue?["user"]?.stringValue, bound.utf8.count <= 256 {
                user = bound
            }
        }
        guard let privateKey = key, KeyMaterial.isAmneziaWgKey(privateKey),
              let publicKey = KeyMaterial.publicKey(forPrivateKey: privateKey) else { return nil }
        return SecretKey(privateKey: privateKey,
                         binding: IdentityBinding(user: user, account: account, publicKey: publicKey))
    }
}

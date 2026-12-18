// SPDX-License-Identifier: MPL-2.0
//
// Generic-password items of the application in the data-protection Keychain.
// Items are bound to this Mac (AfterFirstUnlockThisDeviceOnly), never
// synchronized, and live in the application's default access group (the
// `keychain-access-groups` entitlement). Builds signed without that
// entitlement get errSecMissingEntitlement, which callers report as an
// access failure: there is deliberately no fallback to the file-based login
// keychain, whose accessibility classes are ignored.

import Foundation
import Security

enum KeychainService {
    /// Dart secure store (`com.fuzevpn/secure_store`).
    static let secureStore = "com.fuzevpn.mac.secure-store"
    /// AES-GCM key of the pending diagnostics queue.
    static let diagnosticsStore = "com.fuzevpn.mac.diagnostics-store"
}

struct KeychainItem {
    enum ReadResult {
        case found(Data)
        case notFound
        case failure(OSStatus)
    }

    let service: String
    let account: String

    private var query: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrSynchronizable as String: false,
        ]
    }

    func read() -> ReadResult {
        var search = query
        search[kSecReturnData as String] = true
        search[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(search as CFDictionary, &item)
        switch status {
        case errSecSuccess:
            guard let data = item as? Data else { return .failure(errSecDecode) }
            return .found(data)
        case errSecItemNotFound:
            return .notFound
        default:
            return .failure(status)
        }
    }

    /// Replaces the value of an existing item (errSecItemNotFound otherwise).
    func update(_ data: Data) -> OSStatus {
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        return SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
    }

    /// Creates the item (errSecDuplicateItem when it already exists).
    func add(_ data: Data, label: String) -> OSStatus {
        var attributes = query
        attributes[kSecValueData as String] = data
        attributes[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        attributes[kSecAttrLabel as String] = label
        return SecItemAdd(attributes as CFDictionary, nil)
    }

    func delete() -> OSStatus {
        SecItemDelete(query as CFDictionary)
    }

    /// Statuses that mean "not allowed now or never", as opposed to an I/O or
    /// format problem.
    static func isAccessDenied(_ status: OSStatus) -> Bool {
        status == errSecAuthFailed || status == errSecInteractionNotAllowed ||
            status == errSecMissingEntitlement || status == errSecNoAccessForItem
    }
}

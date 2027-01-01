// SPDX-License-Identifier: MPL-2.0
//
// Engine identities of the current macOS user, in the data-protection
// Keychain (service com.fuzevpn.app.identity, this device only, never
// synchronized). Windows keeps the same values in DPAPI CurrentUser files
// (wireguard_tunnel.cpp, openvpn_core_module.cpp); the record semantics are
// the same:
//
//   wireguard_identity          {"v":1,"account","privateKey","publicKey"}
//   amneziawg_native_identity   {"v":1,"account","privateKey"}
//   amneziawg_native_profile    {"v":1,"user","publicKey","args"} (<= 4 KiB)
//   openvpn_identity_v1         OVI1 record (openvpn_identity_record.h)
//   openvpn_pending_identity_v1 OVI1 record of a renewal in progress
//
// These items hold the records of the account signed in last. Unlike
// Windows, the keys of the other accounts that signed in on this Mac are
// kept, each in "<item>.<account>" (switchAccount).
//
// Private keys leave the application only inside the `secret` of a
// connect-class request to the packet tunnel extension. Nothing here logs.

import CryptoKit
import Foundation
import Security

// MARK: - Keychain

enum IdentityKeychain {
    static let service = "com.fuzevpn.app.identity"

    enum ReadResult {
        case found(Data)
        case missing
        case failure(OSStatus)
    }

    private static func baseQuery(_ account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    static func read(_ account: String) -> ReadResult {
        var query = baseQuery(account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        switch status {
        case errSecSuccess:
            guard let data = item as? Data else { return .failure(errSecInternalError) }
            return .found(data)
        case errSecItemNotFound:
            return .missing
        default:
            return .failure(status)
        }
    }

    /// Replaces or adds the item in one Keychain operation.
    static func write(_ account: String, _ data: Data) -> OSStatus {
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let status = SecItemUpdate(baseQuery(account) as CFDictionary, attributes as CFDictionary)
        guard status == errSecItemNotFound else { return status }
        var item = baseQuery(account)
        item.merge(attributes) { _, new in new }
        item[kSecAttrSynchronizable as String] = false
        return SecItemAdd(item as CFDictionary, nil)
    }

    /// Overwrites the bytes of a buffer that held key material.
    static func wipe(_ data: inout Data) {
        data.resetBytes(in: 0..<data.count)
        data.removeAll()
    }

    /// The binding "user" of the Windows runner (ProtectedStoreUserId): the
    /// macOS account that owns the identities, as a decimal uid.
    static var userBinding: String { String(getuid()) }

    /// Deletes the item; a missing item counts as deleted.
    static func delete(_ account: String) -> OSStatus {
        let status = SecItemDelete(baseQuery(account) as CFDictionary)
        return status == errSecItemNotFound ? errSecSuccess : status
    }
}

/// The Keychain operations of a change of account, replaced in the tests.
struct IdentityItems {
    var read: (String) -> IdentityKeychain.ReadResult = { IdentityKeychain.read($0) }
    var write: (String, Data) -> OSStatus = { IdentityKeychain.write($0, $1) }
    var delete: (String) -> OSStatus = { IdentityKeychain.delete($0) }
}

// MARK: - WireGuard identity

struct WireGuardIdentity {
    var account: String
    var privateKey: String
    var publicKey: String

    /// `secret` part of a connect request: {"privateKey","binding":{...}}.
    var secret: [String: JSONValue] {
        [
            "privateKey": .string(privateKey),
            "binding": .object([
                "user": .string(IdentityKeychain.userBinding),
                "account": .string(account),
                "publicKey": .string(publicKey),
            ]),
        ]
    }
}

enum WireGuardKeys {
    /// 32 random bytes, clamped, and the X25519 base-point product, both in
    /// standard base64 (the Windows GenerateWireGuardKeypair).
    static func generate() -> (privateKey: String, publicKey: String)? {
        var scalar = [UInt8](repeating: 0, count: 32)
        defer { for index in scalar.indices { scalar[index] = 0 } }
        guard SecRandomCopyBytes(kSecRandomDefault, scalar.count, &scalar) == errSecSuccess else {
            return nil
        }
        scalar[0] &= 248
        scalar[31] = (scalar[31] & 127) | 64
        guard let key = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: scalar) else {
            return nil
        }
        return (Data(scalar).base64EncodedString(), key.publicKey.rawRepresentation.base64EncodedString())
    }

    /// Public key of a base64 private key, or nil when it is not a key.
    static func publicKey(of privateKey: String) -> String? {
        guard FuzeValidation.isWireGuardKey(privateKey),
              var raw = Data(base64Encoded: privateKey) else { return nil }
        defer { IdentityKeychain.wipe(&raw) }
        guard let key = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: raw) else {
            return nil
        }
        return key.publicKey.rawRepresentation.base64EncodedString()
    }
}

// MARK: - OpenVPN identity record

/// OVI1 record: magic, then key PEM, CSR PEM, account and device, each a
/// little-endian uint32 length and its bytes (openvpn_identity_record.h).
struct OpenVpnIdentity: Equatable {
    var keyPem: String
    var csrPem: String
    var account: String
    var device: String

    private static let magic = Array("OVI1".utf8)

    func encoded() -> Data {
        var output = Data(OpenVpnIdentity.magic)
        for field in [keyPem, csrPem, account, device] {
            let bytes = Array(field.utf8)
            let length = UInt32(truncatingIfNeeded: bytes.count)
            output.append(contentsOf: [
                UInt8(length & 0xff), UInt8((length >> 8) & 0xff),
                UInt8((length >> 16) & 0xff), UInt8((length >> 24) & 0xff),
            ])
            output.append(contentsOf: bytes)
        }
        return output
    }

    static func decode(_ data: Data) -> OpenVpnIdentity? {
        let bytes = [UInt8](data)
        guard bytes.count >= 4, Array(bytes[0..<4]) == magic else { return nil }
        var offset = 4
        var fields: [String] = []
        for index in 0..<4 {
            guard bytes.count - offset >= 4 else { return nil }
            let size = Int(bytes[offset]) | Int(bytes[offset + 1]) << 8 |
                Int(bytes[offset + 2]) << 16 | Int(bytes[offset + 3]) << 24
            offset += 4
            let limit = index < 2 ? 65536 : 128
            guard size > 0, size <= limit, size <= bytes.count - offset,
                  let field = String(bytes: bytes[offset..<(offset + size)], encoding: .utf8) else {
                return nil
            }
            fields.append(field)
            offset += size
        }
        guard offset == bytes.count else { return nil }
        return OpenVpnIdentity(keyPem: fields[0], csrPem: fields[1], account: fields[2], device: fields[3])
    }

    /// IsPem of openvpn_core_module.cpp.
    static func isPem(_ value: String) -> Bool {
        let count = value.utf8.count
        return count >= 32 && count <= 65536 && value.hasPrefix("-----BEGIN ") &&
            !value.utf8.contains(0)
    }

    /// ReadIdentity's validation of a decoded record.
    var isValid: Bool {
        OpenVpnIdentity.isPem(keyPem) && OpenVpnIdentity.isPem(csrPem) &&
            FuzeValidation.isAccountID(account) && FuzeValidation.isAccountID(device)
    }

    /// `secret` part of an importAndConnect/reconnect request.
    var secret: [String: JSONValue] {
        [
            "privateKeyPem": .string(keyPem),
            "binding": .object([
                "user": .string(IdentityKeychain.userBinding),
                "account": .string(account),
                "csr": .string(csrPem),
                "device": .string(device),
            ]),
        ]
    }
}

// MARK: - Store

enum IdentityStore {
    static let wireGuardItem = "wireguard_identity"
    static let amneziaWgIdentityItem = "amneziawg_native_identity"
    static let amneziaWgProfileItem = "amneziawg_native_profile"
    static let openVpnActiveItem = "openvpn_identity_v1"
    static let openVpnPendingItem = "openvpn_pending_identity_v1"
    static let maximumProfileBytes = 4096

    static func keychainFailure(_ status: OSStatus) -> TunnelError {
        TunnelError.stage("storage_failure", "keychain", osError: Int(status))
    }

    private static func jsonObject(_ data: Data) -> [String: Any]? {
        (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    }

    private static func isVersionOne(_ object: [String: Any]) -> Bool {
        guard let number = object["v"] as? NSNumber,
              CFGetTypeID(number) != CFBooleanGetTypeID() else { return false }
        return number.intValue == 1 && number.doubleValue == 1
    }

    private static func encode(_ object: [String: Any]) -> Data? {
        try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
    }

    // MARK: Change of account

    static func keptItem(_ item: String, of account: String) -> String { "\(item).\(account)" }

    /// The account of a record of `item` that can be used, else nil.
    private static func recordAccount(_ data: Data, in item: String) -> String? {
        switch item {
        case wireGuardItem:
            return decodeWireGuard(data)?.account
        case amneziaWgIdentityItem:
            guard let object = jsonObject(data), isVersionOne(object),
                  let account = object["account"] as? String, FuzeValidation.isAccountID(account),
                  let privateKey = object["privateKey"] as? String,
                  WireGuardKeys.publicKey(of: privateKey) != nil else { return nil }
            return account
        default:
            guard let identity = OpenVpnIdentity.decode(data), identity.isValid else { return nil }
            return identity.account
        }
    }

    /// Puts the keys that `account` left on this Mac back in use, and keeps
    /// those of the account it replaces for its return: each one finds its
    /// own device again, and never uses a key of the other. A damaged record
    /// stays in place for its reader to report. A failure loses no key. The
    /// WireGuard item, which names the account in use, comes last: until
    /// then the items may be those of both accounts, and the next call does
    /// what is left, whichever of the two signs in.
    static func switchAccount(to account: String, items: IdentityItems = IdentityItems()) -> TunnelError? {
        for item in [amneziaWgIdentityItem, openVpnActiveItem, openVpnPendingItem, wireGuardItem] {
            if let error = switchItem(item, to: account, items: items) { return error }
        }
        return nil
    }

    /// switchAccount for one item: afterwards it holds the record of
    /// `account`, none, or a damaged one. Comes before every new key, which
    /// then never replaces the only copy of another account's.
    static func switchItem(
        _ item: String,
        to account: String,
        items: IdentityItems = IdentityItems()
    ) -> TunnelError? {
        let kept = keptItem(item, of: account)
        var replaced = false
        switch items.read(item) {
        case .failure(let status):
            return keychainFailure(status)
        case .missing:
            break
        case .found(var data):
            defer { IdentityKeychain.wipe(&data) }
            guard let previous = recordAccount(data, in: item) else { return nil }
            if previous == account {
                // Never newer than the record in use, and it must not come
                // back once the account has erased that one.
                let status = items.delete(kept)
                return status == errSecSuccess ? nil : keychainFailure(status)
            }
            let status = items.write(keptItem(item, of: previous), data)
            guard status == errSecSuccess else { return keychainFailure(status) }
            replaced = true
        }
        if replaced, item == amneziaWgIdentityItem {
            let status = items.delete(amneziaWgProfileItem)
            guard status == errSecSuccess else { return keychainFailure(status) }
        }
        var restored = false
        switch items.read(kept) {
        case .failure(let status):
            return keychainFailure(status)
        case .missing:
            break
        case .found(var data):
            defer { IdentityKeychain.wipe(&data) }
            if recordAccount(data, in: item) == account {
                let status = items.write(item, data)
                guard status == errSecSuccess else { return keychainFailure(status) }
                restored = true
            }
        }
        if replaced, !restored {
            let status = items.delete(item)
            guard status == errSecSuccess else { return keychainFailure(status) }
        }
        // A failed cleanup leaves the active record in place. The next
        // switch to this account retries it in the branch above.
        let status = items.delete(kept)
        return status == errSecSuccess ? nil : keychainFailure(status)
    }

    /// Forget the account-specific copy first. A failed deletion must keep
    /// the item that identifies the account, so the cleanup can be retried
    /// after a restart. Never touch the copies of any other account.
    private static func eraseIdentity(
        _ item: String, items: IdentityItems, account: String? = nil
    ) -> OSStatus {
        var owner = account
        switch items.read(item) {
        case .failure(let status):
            return status
        case .missing:
            break
        case .found(var data):
            defer { IdentityKeychain.wipe(&data) }
            if let stored = recordAccount(data, in: item) {
                if let account = account, stored != account { return errSecSuccess }
                owner = stored
            }
        }
        if let owner = owner {
            let status = items.delete(keptItem(item, of: owner))
            guard status == errSecSuccess else { return status }
        }
        return items.delete(item)
    }

    // MARK: WireGuard

    /// The stored identity, nil when there is none. A Keychain error is
    /// `storage_failure`. A damaged item (bad account, key, or a public key
    /// that does not match the private key) is `key_unavailable`: only a new
    /// identity helps, which the window then offers.
    static func readWireGuard(items: IdentityItems = IdentityItems()) -> Result<WireGuardIdentity?, TunnelError> {
        switch items.read(wireGuardItem) {
        case .missing:
            return .success(nil)
        case .failure(let status):
            return .failure(keychainFailure(status))
        case .found(var data):
            defer { IdentityKeychain.wipe(&data) }
            guard let identity = decodeWireGuard(data) else {
                return .failure(TunnelError.stage("key_unavailable", "keychain_item"))
            }
            return .success(identity)
        }
    }

    private static func decodeWireGuard(_ data: Data) -> WireGuardIdentity? {
        guard let object = jsonObject(data), isVersionOne(object),
              let account = object["account"] as? String, FuzeValidation.isAccountID(account),
              let privateKey = object["privateKey"] as? String,
              let publicKey = object["publicKey"] as? String,
              FuzeValidation.isWireGuardKey(publicKey),
              WireGuardKeys.publicKey(of: privateKey) == publicKey else { return nil }
        return WireGuardIdentity(account: account, privateKey: privateKey, publicKey: publicKey)
    }

    /// The pair of `account` in use, created when there is none.
    static func wireGuard(for account: String) -> Result<WireGuardIdentity, TunnelError> {
        switch readWireGuard() {
        case .failure(let error):
            return .failure(error)
        case .success(let identity?) where identity.account == account:
            return .success(identity)
        case .success:
            return createWireGuard(account: account)
        }
    }

    /// CreateIdentityForAccount: a new key pair bound to `account`, written
    /// in one item. Key generation failure is `runtime_unavailable`; a write
    /// failure removes the item and is `storage_failure`.
    static func createWireGuard(account: String) -> Result<WireGuardIdentity, TunnelError> {
        guard let keys = WireGuardKeys.generate() else {
            return .failure(TunnelError("runtime_unavailable"))
        }
        let identity = WireGuardIdentity(account: account, privateKey: keys.privateKey, publicKey: keys.publicKey)
        guard var data = encode([
            "v": 1,
            "account": account,
            "privateKey": keys.privateKey,
            "publicKey": keys.publicKey,
        ]) else {
            return .failure(TunnelError.stage("storage_failure", "keychain_item"))
        }
        defer { IdentityKeychain.wipe(&data) }
        let status = IdentityKeychain.write(wireGuardItem, data)
        guard status == errSecSuccess else {
            _ = IdentityKeychain.delete(wireGuardItem)
            return .failure(keychainFailure(status))
        }
        return .success(identity)
    }

    static func deleteWireGuard(items: IdentityItems = IdentityItems()) -> TunnelError? {
        let status = eraseIdentity(wireGuardItem, items: items)
        return status == errSecSuccess ? nil : keychainFailure(status)
    }

    // MARK: AmneziaWG

    private enum AmneziaWgRecord {
        case missing
        /// Its key may still be whole: the Keychain refused the read, or a
        /// later version of the application wrote it.
        case unreadable
        /// No account can use it any more.
        case damaged
        case found(account: String, privateKey: String?)
    }

    private static func readAmneziaWgRecord(items: IdentityItems = IdentityItems()) -> AmneziaWgRecord {
        switch items.read(amneziaWgIdentityItem) {
        case .missing:
            return .missing
        case .failure:
            return .unreadable
        case .found(var data):
            defer { IdentityKeychain.wipe(&data) }
            guard let object = jsonObject(data) else { return .damaged }
            guard isVersionOne(object) else { return .unreadable }
            guard let account = recordAccount(data, in: amneziaWgIdentityItem) else { return .damaged }
            return .found(account: account, privateKey: object["privateKey"] as? String)
        }
    }

    /// AmneziaWgIdentity of wireguard_tunnel.cpp. Returns the private and
    /// public keys for `account`; with `create`, and only while no AmneziaWG
    /// engine runs, replaces a missing or damaged identity or another
    /// account's identity, which is kept for its return (deleting the saved
    /// profile first). nil means `key_unavailable`.
    static func amneziaWgIdentity(
        account: String,
        create: Bool,
        engineRunning: Bool,
        items: IdentityItems = IdentityItems()
    ) -> (privateKey: String, publicKey: String)? {
        if create, !engineRunning {
            // Out of the way, so that the key kept for `account` comes back.
            if case .damaged = readAmneziaWgRecord(items: items),
               items.delete(amneziaWgIdentityItem) != errSecSuccess { return nil }
            if switchItem(amneziaWgIdentityItem, to: account, items: items) != nil { return nil }
        }
        let record = readAmneziaWgRecord(items: items)
        switch record {
        case .unreadable, .damaged:
            return nil
        case .found(let stored, let privateKey):
            guard FuzeValidation.isAccountID(stored) else { return nil }
            if stored == account {
                guard let privateKey = privateKey,
                      let publicKey = WireGuardKeys.publicKey(of: privateKey) else { return nil }
                return (privateKey, publicKey)
            }
        case .missing:
            break
        }
        guard create, !engineRunning, let keys = WireGuardKeys.generate(),
              items.delete(amneziaWgProfileItem) == errSecSuccess,
              var data = encode(["v": 1, "account": account, "privateKey": keys.privateKey]) else {
            return nil
        }
        defer { IdentityKeychain.wipe(&data) }
        guard items.write(amneziaWgIdentityItem, data) == errSecSuccess else { return nil }
        return (keys.privateKey, keys.publicKey)
    }

    /// ResetAmneziaWgIdentity: with an account, another account's identity is
    /// left unchanged (success), and so is one that may still be whole
    /// (failure). Deletes the profile and the identity.
    static func resetAmneziaWg(account: String?, items: IdentityItems = IdentityItems()) -> Bool {
        if let account = account {
            switch readAmneziaWgRecord(items: items) {
            case .unreadable:
                return false
            case .found(let stored, _):
                if stored != account { return true }
            case .missing, .damaged:
                break
            }
        }
        let profile = items.delete(amneziaWgProfileItem)
        let identity = eraseIdentity(amneziaWgIdentityItem, items: items, account: account)
        return profile == errSecSuccess && identity == errSecSuccess
    }

    /// RememberAmneziaWgProfile: the arguments of a successful
    /// connectAmneziaWg, bound to this user and the identity's public key.
    static func saveAmneziaWgProfile(arguments: JSONValue, publicKey: String) -> Bool {
        guard let argumentsObject = arguments.anyValue as? [String: Any] else { return false }
        let object: [String: Any] = [
            "v": 1,
            "user": IdentityKeychain.userBinding,
            "publicKey": publicKey,
            "args": argumentsObject,
        ]
        guard JSONSerialization.isValidJSONObject(object), var data = encode(object) else { return false }
        defer { IdentityKeychain.wipe(&data) }
        guard data.count <= maximumProfileBytes else { return false }
        return IdentityKeychain.write(amneziaWgProfileItem, data) == errSecSuccess
    }

    /// The `amneziaWgProfile` part of a reconnect secret: the saved
    /// arguments with the identity's private key and binding, only when the
    /// profile belongs to this user and the account's identity still has the
    /// profile's public key (ReadAmneziaWgReconnectProfile).
    static func amneziaWgReconnectProfile() -> JSONValue? {
        guard case .found(var data) = IdentityKeychain.read(amneziaWgProfileItem) else { return nil }
        defer { IdentityKeychain.wipe(&data) }
        guard data.count <= maximumProfileBytes,
              let object = jsonObject(data), isVersionOne(object),
              object["user"] as? String == IdentityKeychain.userBinding,
              let publicKey = object["publicKey"] as? String,
              FuzeValidation.isWireGuardKey(publicKey),
              let argumentsObject = object["args"] as? [String: Any],
              let arguments = JSONValue(any: argumentsObject),
              let account = arguments["accountId"]?.stringValue,
              FuzeValidation.isAccountID(account),
              let keys = amneziaWgIdentity(account: account, create: false, engineRunning: true),
              keys.publicKey == publicKey else { return nil }
        return .object([
            "args": arguments,
            "privateKey": .string(keys.privateKey),
            "binding": .object([
                "user": .string(IdentityKeychain.userBinding),
                "account": .string(account),
                "publicKey": .string(publicKey),
            ]),
        ])
    }

    // MARK: OpenVPN

    /// ReadIdentity: nil when the slot is empty; a Keychain error or a
    /// damaged record is a failure (never silently regenerated).
    static func readOpenVpn(
        pending: Bool, items: IdentityItems = IdentityItems()
    ) -> Result<OpenVpnIdentity?, TunnelError> {
        switch items.read(pending ? openVpnPendingItem : openVpnActiveItem) {
        case .missing:
            return .success(nil)
        case .failure(let status):
            return .failure(keychainFailure(status))
        case .found(var data):
            defer { IdentityKeychain.wipe(&data) }
            guard let identity = OpenVpnIdentity.decode(data), identity.isValid else {
                return .failure(TunnelError.stage("storage_failure", "keychain_item"))
            }
            return .success(identity)
        }
    }

    static func saveOpenVpn(
        _ identity: OpenVpnIdentity, pending: Bool, items: IdentityItems = IdentityItems()
    ) -> Bool {
        var data = identity.encoded()
        defer { IdentityKeychain.wipe(&data) }
        return items.write(pending ? openVpnPendingItem : openVpnActiveItem, data) == errSecSuccess
    }

    static func deleteOpenVpn(pending: Bool, items: IdentityItems = IdentityItems()) -> Bool {
        eraseIdentity(pending ? openVpnPendingItem : openVpnActiveItem, items: items) == errSecSuccess
    }

    /// A promotion interrupted after the active write has already consumed
    /// the pending CSR. Finish its cleanup before offering a CSR for renewal.
    static func openVpnForCsr(
        renew: Bool, items: IdentityItems = IdentityItems()
    ) -> Result<OpenVpnIdentity?, TunnelError> {
        let selected = readOpenVpn(pending: renew, items: items)
        guard renew, case .success(let pending?) = selected else { return selected }
        switch readOpenVpn(pending: false, items: items) {
        case .failure(let error):
            return .failure(error)
        case .success(let active) where active == pending:
            let status = eraseIdentity(openVpnPendingItem, items: items)
            return status == errSecSuccess ? .success(nil) : .failure(keychainFailure(status))
        default:
            return selected
        }
    }

    /// A retry after the active write need only remove the matching pending
    /// record. A late retry must never erase the next renewal's key.
    static func promoteOpenVpn(_ identity: OpenVpnIdentity, items: IdentityItems = IdentityItems()) -> Bool {
        guard case .success(let pending) = readOpenVpn(pending: true, items: items),
              case .success(let active) = readOpenVpn(pending: false, items: items) else { return false }
        guard pending == identity else { return active == identity }
        guard active == identity || saveOpenVpn(identity, pending: false, items: items) else { return false }
        return deleteOpenVpn(pending: true, items: items)
    }
}

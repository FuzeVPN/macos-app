// SPDX-License-Identifier: MPL-2.0
//
// Restore record (DESIGN.md 2.6): the last successful connect request,
// secret included, kept in the extension's own container so that a session
// restarted without the application (on demand after a crash, a restart, a
// logout or a user switch), or whose engine stopped by itself, can reconnect
// without it. Written only while the kill switch is on, replaced by the next
// connection that succeeds: a failed attempt keeps it, whatever its
// protocol. Deleted on an explicit Disconnect, a stop made outside the
// application (once it cannot be that of a restart of the Mac, see
// RestorePolicy), a disabled or removed configuration, an identity reset, a
// profile deletion, a connection of another account, and a prepare or a
// connection without the kill switch. What the application ends while no
// session runs is deleted by the next start, before anything uses it
// (RestorePolicy.isCurrent). Its companion session-end.json
// (SessionLedger) records how the last session ended, without any secret.
//
// Both files are created 0600 in a 0700 directory of a root-only system
// extension container, with O_NOFOLLOW, replaced atomically and excluded
// from backups. Once the session stops, a request that ends afterwards
// neither saves the record nor marks the session running (seal); a
// Disconnect still deletes the record and records the release.

import CryptoKit
import Darwin
import Foundation
import os

enum ExtensionStorage {
    /// Application Support/FuzeVPN of the extension container (0700).
    static func directory() -> URL? {
        guard let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else {
            return nil
        }
        let directory = base.appendingPathComponent("FuzeVPN", isDirectory: true)
        let path = directory.path
        if mkdir(path, 0o700) != 0 && errno != EEXIST {
            // The parent may be missing on a fresh container.
            do {
                try FileManager.default.createDirectory(
                    at: directory, withIntermediateDirectories: true,
                    attributes: [.posixPermissions: NSNumber(value: Int16(0o700))])
            } catch {
                return nil
            }
        }
        var info = stat()
        guard lstat(path, &info) == 0, (info.st_mode & S_IFMT) == S_IFDIR else { return nil }
        _ = chmod(path, 0o700)
        excludeFromBackup(path, isDirectory: true)
        return directory
    }

    /// Keeps a key at rest out of Time Machine and other backups.
    static func excludeFromBackup(_ path: String, isDirectory: Bool = false) {
        var url = URL(fileURLWithPath: path, isDirectory: isDirectory)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? url.setResourceValues(values)
    }

    /// Replaces the file at `path` with `data`: a new 0600 file (O_EXCL,
    /// O_NOFOLLOW) written in full, synced and excluded from backups, then
    /// renamed over the old one.
    static func writeAtomically(_ data: Data, toPath path: String) -> Bool {
        let temporary = path + ".tmp"
        _ = unlink(temporary)
        let fd = open(temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return false }
        var written = 0
        let complete: Bool = data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return false }
            while written < raw.count {
                let result = write(fd, base.advanced(by: written), raw.count - written)
                if result < 0 && errno == EINTR { continue }
                if result <= 0 { return false }
                written += result
            }
            return true
        }
        let synced = complete && fsync(fd) == 0
        close(fd)
        guard synced else {
            _ = unlink(temporary)
            return false
        }
        excludeFromBackup(temporary)
        guard rename(temporary, path) == 0 else {
            _ = unlink(temporary)
            return false
        }
        return true
    }

    enum ReadError: Error { case missing, invalid, unavailable }
    typealias Reader = (String, Int) throws -> [UInt8]

    /// Only confirmed corruption may remove a file. Short reads and
    /// interrupted system calls are not evidence of corruption.
    static func readRegularFile(_ path: String, maximumBytes: Int) throws -> [UInt8] {
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard fd >= 0 else {
            if errno == ENOENT { throw ReadError.missing }
            if errno == ELOOP { throw ReadError.invalid }
            throw ReadError.unavailable
        }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0 else { throw ReadError.unavailable }
        guard (info.st_mode & S_IFMT) == S_IFREG,
              info.st_size > 0, info.st_size <= off_t(maximumBytes) else {
            _ = unlink(path)
            throw ReadError.invalid
        }
        return try readFully(count: Int(info.st_size)) { read(fd, $0, $1) }
    }

    static func readFully(count: Int, using next: (UnsafeMutableRawPointer, Int) -> Int) throws -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: count)
        let complete = bytes.withUnsafeMutableBytes { raw -> Bool in
            guard let base = raw.baseAddress else { return false }
            var offset = 0
            while offset < raw.count {
                let size = next(base.advanced(by: offset), raw.count - offset)
                if size < 0 && errno == EINTR { continue }
                guard size > 0, size <= raw.count - offset else { return false }
                offset += size
            }
            return true
        }
        guard complete else {
            SecureMemory.wipe(&bytes)
            throw ReadError.unavailable
        }
        return bytes
    }
}

/// One lease per provider, shared by its ledger and record. The exclusive
/// descriptor covers both validation and use, including temporary files.
/// A later provider can take ownership even while a stopped provider is
/// finishing queued work. The lock file contains only a random session ID.
final class RestoreSession {
    static let lock = NSRecursiveLock()
    /// The session opened last in this process, until its ID is written.
    private static var unwritten: UUID?
    private let ownerPath: String?
    private var identifier = UUID()
    private var inside = false
    private var superseded = false

    init(directory: URL? = nil) {
        ownerPath = directory?.appendingPathComponent("session-owner").path
    }

    var sessionID: UUID {
        Self.lock.lock()
        defer { Self.lock.unlock() }
        return identifier
    }

    /// A missing container keeps a session usable without persistence.
    /// A confirmed change of owner invalidates the old provider's commands.
    var isSuperseded: Bool {
        Self.lock.lock()
        defer { Self.lock.unlock() }
        _ = access(or: false) { true }
        return superseded
    }

    func begin() {
        Self.lock.lock()
        defer { Self.lock.unlock() }
        identifier = UUID()
        superseded = false
        Self.unwritten = identifier
        guard let ownerPath = ownerPath else { return }
        let fd = open(ownerPath, O_CREAT | O_RDWR | O_EXLOCK | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return }
        defer { close(fd) }
        writeIdentifier(to: fd)
    }

    /// For a connection that the application asks for, when begin() could
    /// not write the ID (disk full): without it, every connection of the
    /// session is refused. An ID in the file is that of another session and
    /// stays. Nothing else claims the files later: how the previous session
    /// ended, perhaps by a stop of the user, could not be read at the start,
    /// so nothing may be restored without the application.
    func claimIfUnwritten() {
        Self.lock.lock()
        defer { Self.lock.unlock() }
        guard Self.unwritten == identifier, !superseded, let ownerPath = ownerPath else { return }
        let fd = open(ownerPath, O_CREAT | O_RDWR | O_EXLOCK | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_size < off_t(identifier.uuidString.utf8.count) else { return }
        writeIdentifier(to: fd)
    }

    private func writeIdentifier(to fd: Int32) {
        // A failed handover must not leave the previous ID valid.
        guard ftruncate(fd, 0) == 0 else { return }
        let bytes = Array(identifier.uuidString.utf8)
        let complete = bytes.withUnsafeBytes { raw -> Bool in
            guard let base = raw.baseAddress else { return false }
            var offset = 0
            while offset < raw.count {
                let count = write(fd, base.advanced(by: offset), raw.count - offset)
                if count < 0 && errno == EINTR { continue }
                guard count > 0 else { return false }
                offset += count
            }
            return true
        }
        if complete {
            Self.unwritten = nil
        } else {
            TunnelLog.provider.error("provider session_owner_write_failed")
        }
    }

    func access<T>(or fallback: T, _ work: () -> T) -> T {
        Self.lock.lock()
        defer { Self.lock.unlock() }
        guard !superseded else { return fallback }
        // Nested access (confirmRelease -> record.delete) already holds it.
        guard !inside, let ownerPath = ownerPath else { return work() }
        let fd = open(ownerPath, O_RDONLY | O_EXLOCK | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { return fallback }
        defer { close(fd) }
        let expected = Array(identifier.uuidString.utf8)
        guard let bytes = try? ExtensionStorage.readFully(count: expected.count, using: { read(fd, $0, $1) })
        else { return fallback }
        guard bytes == expected else {
            superseded = true
            return fallback
        }
        inside = true
        defer { inside = false }
        return work()
    }
}

private extension OpenVpnActivationArguments {
    /// The fields compared by sameProfile, without keeping the TLS material
    /// around while the restore file is temporarily unreadable. Prefix each
    /// list and each field with its length to preserve all boundaries.
    var profileFingerprint: SHA256.Digest {
        var digest = SHA256()
        func appendCount(_ count: Int) {
            var value = UInt64(count).bigEndian
            withUnsafeBytes(of: &value) { digest.update(bufferPointer: $0) }
        }
        let fields = [certificatePem, caCertificatePem, tlsCryptV2ClientKey, endpoint, address, serverName]
        for values in [fields, addresses, allowedIps, ciphers, dns] {
            appendCount(values.count)
            for value in values {
                var bytes = Data(value.utf8)
                defer { SecureMemory.wipe(&bytes) }
                appendCount(bytes.count)
                digest.update(data: bytes)
            }
        }
        let flags: [UInt8] = [ipv6Enabled ? 1 : 0, remoteCertTlsServer ? 1 : 0]
        digest.update(data: Data(flags))
        return digest.finalize()
    }
}

/// When the file contents are temporarily unreadable, the filesystem may
/// still accept metadata. Bind the refusal to this file, under the same
/// restore lease. An atomic replacement gets a fresh inode without markers,
/// even if it saves the same profile or reuses the same request ID.
private enum OpenVpnRefusalMarker {
    private static let name = "com.fuzevpn.app.openvpn-refusals"
    private static let digestBytes = 32
    private static let maximumBytes = 65_536

    /// Only SHA-256 digests, no account, request ID, error or key material.
    /// nil means the marker could not be checked. Never treat a temporary
    /// metadata read failure as authorization to replay an OpenVPN record.
    static func read(at path: String) -> Set<Data>? {
        let length = getxattr(path, name, nil, 0, 0, XATTR_NOFOLLOW)
        if length < 0 {
            // A filesystem without extended attributes cannot have a marker.
            if errno == ENOATTR || errno == ENOTSUP { return [] }
            return nil
        }
        guard length > 0, length <= maximumBytes, length % digestBytes == 0 else { return nil }
        var data = Data(count: length)
        let count = data.withUnsafeMutableBytes { buffer in
            getxattr(path, name, buffer.baseAddress, buffer.count, 0, XATTR_NOFOLLOW)
        }
        guard count == length else { return nil }
        var digests = Set<Data>()
        for offset in stride(from: 0, to: length, by: digestBytes) {
            digests.insert(data.subdata(in: offset..<(offset + digestBytes)))
        }
        return digests
    }

    static func add(_ refused: Set<SHA256.Digest>, at path: String) {
        let existing = read(at: path)
        var digests = existing ?? []
        for fingerprint in refused { digests.insert(Data(fingerprint)) }
        if digests == existing { return }
        // Even when metadata cannot be read, try creating a new marker.
        // Never overwrite an unreadable refusal from a previous provider.
        let flags = XATTR_NOFOLLOW | (existing == nil ? XATTR_CREATE : 0)
        var data = Data()
        for digest in digests { data.append(digest) }
        let stored = data.count <= maximumBytes && data.withUnsafeBytes { buffer in
            setxattr(path, name, buffer.baseAddress, buffer.count, 0, flags) == 0
        }
        if !stored { TunnelLog.provider.error("provider openvpn_refusal_marker_write_failed") }
    }

    static func clear(at path: String) {
        _ = removexattr(path, name, XATTR_NOFOLLOW)
    }
}

final class RestoreRecord {
    private static let fileName = "restore.json"
    private static let maximumBytes = TunnelIPC.maximumMessageBytes
    private let lock = RestoreSession.lock
    private let directory: URL?
    let session: RestoreSession
    private let read: ExtensionStorage.Reader
    var sessionID: UUID { session.sessionID }
    /// Set when the session stops: no request that ends afterwards writes.
    private var sealed = false
    /// Never on disk until the corresponding Keychain operation succeeds.
    private var pending: (token: String, request: TunnelRequest, expiresMs: UInt64)?
    /// Even a failed account change must prevent the old account from
    /// resuming if the filesystem could not remove its profile.
    private var requestedOwner: (user: String, account: String)?
    /// The Core worker publishes a refusal while holding the cache lock.
    /// Never make it wait for the storage lease or any disk operation.
    private let openVpnLock = NSLock()
    private var rejectedOpenVpnProfiles = Set<SHA256.Digest>()

    init(directory: URL?, session: RestoreSession = RestoreSession(),
         read: @escaping ExtensionStorage.Reader = ExtensionStorage.readRegularFile) {
        self.directory = directory
        self.session = session
        self.read = read
    }

    private var path: String? {
        directory?.appendingPathComponent(RestoreRecord.fileName).path
    }

    var exists: Bool {
        guard let path = path else { return false }
        var info = stat()
        // A temporary failure goes through the retrying read path.
        return lstat(path, &info) == 0 || errno != ENOENT
    }

    /// AmneziaWG profiles and renewed OpenVPN identities need a second
    /// local commit. Keep the last working activation across a failed write
    /// or an application crash. A stale acknowledgement cannot promote it.
    func stage(_ request: TunnelRequest, nowMs: () -> UInt64 = MonotonicClock.nowMs) -> Bool {
        guard var secret = request.secret?.objectValue,
              let token = secret.removeValue(forKey: TunnelIPC.restoreTransaction)?.stringValue,
              UUID(uuidString: token) != nil else { return false }
        lock.lock()
        defer { lock.unlock() }
        guard !sealed else { return true }
        var candidate = request
        candidate.secret = .object(secret)
        // The worker can reject a connection between its initial success
        // and the provider staging that success for a Keychain write.
        if isRejectedOpenVpn(candidate) { return true }
        // A fast AmneziaWG success can reach the caller only when it asks
        // for its receipt at the IPC deadline. Keep time for that read, the
        // Keychain write and commit. Never trust an unbounded client deadline.
        let now = nowMs()
        var lifetime: UInt64 = 60_000
        if request.method == TunnelMethod.wireguard("connectAmneziaWg"),
           let deadline = request.wireGuardDeadlineMs, deadline > now {
            lifetime = max(lifetime, min(deadline - now, TunnelIPC.wireGuardReplyMs) + 30_000)
        }
        let expires = now + lifetime
        pending = (token, candidate, expires)
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + .milliseconds(Int(lifetime))) { [weak self] in
            self?.discardPending(token: token, expiresMs: expires)
        }
        return true
    }

    func discardPending(token: String? = nil, expiresMs: UInt64? = nil) {
        lock.lock()
        defer { lock.unlock() }
        if let expiresMs = expiresMs, pending?.expiresMs != expiresMs { return }
        if token == nil || pending?.token == token { pending = nil }
    }

    func commit(token: String, epoch: String?, nowMs: () -> UInt64 = MonotonicClock.nowMs) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard !sealed, let candidate = pending, token == candidate.token,
              RestorePolicy.isCurrent(candidate.request, epoch: epoch) else { return false }
        pending = nil
        guard nowMs() < candidate.expiresMs, !isRejectedOpenVpn(candidate.request) else { return false }
        return save(candidate.request) && !isRejectedOpenVpn(candidate.request)
    }

    /// Persists an eligible successful connection. A later OpenVPN refusal
    /// makes this a successful no-op so the caller keeps the previous file.
    /// False once sealed or when persistence fails.
    @discardableResult
    func save(_ request: TunnelRequest) -> Bool {
        // A later restore has its own generation and budget, including
        // after a reboot. Only the durable user binding and epoch survive.
        var saved = request
        saved.mutation = nil
        saved.wireGuardDeadlineMs = nil
        guard let path = path, var data = try? JSONEncoder().encode(saved) else { return false }
        defer { SecureMemory.wipe(&data) }
        guard data.count <= RestoreRecord.maximumBytes else { return false }
        lock.lock()
        defer { lock.unlock() }
        guard !sealed else { return false }
        return session.access(or: false) {
            if isRejectedOpenVpn(saved) { return true }
            return ExtensionStorage.writeAtomically(data, toPath: path)
        }
    }

    enum Lookup {
        case found(TunnelRequest)
        case unavailable
        case missing
        case invalid

        var request: TunnelRequest? {
            if case .found(let value) = self { return value }
            return nil
        }
    }

    /// A read for cleanup only. Every replay uses current(epoch:) instead.
    func load() -> TunnelRequest? {
        session.access(or: Lookup.unavailable) { readLocked() }.request
    }

    /// Check the exact bytes that are going to be replayed. A previous read
    /// (at startup, for example) is never enough.
    func current(epoch: String?, user: String? = nil) -> Lookup {
        session.access(or: .unavailable) {
            let result = readLocked()
            guard case .found(let record) = result else { return result }
            if let path = path {
                let markers = OpenVpnRefusalMarker.read(at: path)
                if record.method == TunnelMethod.openvpn("importAndConnect") {
                    let refused = openVpnRefusals()
                    if !refused.isEmpty || markers?.isEmpty == false {
                        guard let fingerprint = openVpnFingerprint(record) else { return .unavailable }
                        if refused.contains(fingerprint) || markers?.contains(Data(fingerprint)) == true {
                            if !eraseStored() { OpenVpnRefusalMarker.add([fingerprint], at: path) }
                            return .invalid
                        }
                    }
                    guard markers != nil else { return .unavailable }
                }
                if let markers = markers, !markers.isEmpty { OpenVpnRefusalMarker.clear(at: path) }
            }
            if !RestorePolicy.isCurrent(record, epoch: epoch) ||
                (user != nil && RestorePolicy.user(of: record) != user) || belongsToAnotherAccount(record) {
                TunnelLog.provider.info("provider restore_record_abandoned")
                delete()
                return .invalid
            }
            return result
        }
    }

    private func belongsToAnotherAccount(_ record: TunnelRequest) -> Bool {
        guard let requested = requestedOwner else { return false }
        return RestorePolicy.user(of: record) != requested.user ||
            RestorePolicy.account(of: record) != requested.account
    }

    /// An application's connection attempt establishes which user and
    /// account may be restored, even if the new connection fails. A record
    /// still unreadable after a retry cannot prove it belongs to that pair.
    func retainOnlyAccount(of request: TunnelRequest) -> Bool {
        guard let user = RestorePolicy.user(of: request), !user.isEmpty,
              let account = RestorePolicy.account(of: request), !account.isEmpty else { return true }
        lock.lock()
        defer { lock.unlock() }
        requestedOwner = (user, account)
        guard directory != nil else { return true }
        session.claimIfUnwritten()
        return deleteIfMatching(eraseIfUnavailable: true, belongsToAnotherAccount)
    }

    private func readLocked() -> Lookup {
        guard let path = path else { return .missing }
        var bytes: [UInt8]
        do {
            bytes = try read(path, RestoreRecord.maximumBytes)
        } catch ExtensionStorage.ReadError.missing {
            return .missing
        } catch ExtensionStorage.ReadError.invalid {
            return .invalid
        } catch {
            return .unavailable
        }
        defer { SecureMemory.wipe(&bytes) }
        var data = Data(bytes)
        defer { SecureMemory.wipe(&data) }
        guard let request = try? TunnelRequest.decode(data) else {
            _ = unlink(path)
            return .invalid
        }
        return .found(request)
    }

    private func openVpnFingerprint(_ request: TunnelRequest) -> SHA256.Digest? {
        guard request.method == TunnelMethod.openvpn("importAndConnect"),
              let map = ArgumentMap(request.args) else { return nil }
        return OpenVpnActivationArguments.decode(map)?.profileFingerprint
    }

    private func openVpnRefusals() -> Set<SHA256.Digest> {
        openVpnLock.lock()
        defer { openVpnLock.unlock() }
        return rejectedOpenVpnProfiles
    }

    private func isRejectedOpenVpn(_ request: TunnelRequest) -> Bool {
        guard !openVpnRefusals().isEmpty, let fingerprint = openVpnFingerprint(request) else { return false }
        return openVpnRefusals().contains(fingerprint)
    }

    /// A replay may have read the file before the outgoing worker refused
    /// this profile. Recheck the in-memory refusal after joining that worker.
    func isRejectedOpenVpn(_ profile: OpenVpnActivationArguments) -> Bool {
        let refused = openVpnRefusals()
        return !refused.isEmpty && refused.contains(profile.profileFingerprint)
    }

    /// Only a new successful activation can authorize the same profile.
    /// A file write from an earlier success cannot clear a later refusal.
    func acceptOpenVpn(_ profile: OpenVpnActivationArguments) {
        guard !openVpnRefusals().isEmpty else { return }
        let fingerprint = profile.profileFingerprint
        openVpnLock.lock()
        rejectedOpenVpnProfiles.remove(fingerprint)
        openVpnLock.unlock()
    }

    /// Publish this before the controller unlocks its reconnect cache.
    func rejectOpenVpn(_ profile: OpenVpnActivationArguments) {
        let fingerprint = profile.profileFingerprint
        openVpnLock.lock()
        rejectedOpenVpnProfiles.insert(fingerprint)
        openVpnLock.unlock()
    }

    /// On the provider's serial queue or during final shutdown after seal.
    /// Inspect the current refusals, never reinsert one captured by a
    /// delayed callback. A new success of the same profile may already have
    /// taken place. The pending and saved profiles can be different.
    func discardRejectedOpenVpn() {
        lock.lock()
        defer { lock.unlock() }
        let refused = openVpnRefusals()
        guard !refused.isEmpty else { return }
        if let candidate = pending, let fingerprint = openVpnFingerprint(candidate.request),
           refused.contains(fingerprint) { pending = nil }
        session.access(or: ()) {
            var lookup = readLocked()
            if case .unavailable = lookup { lookup = readLocked() }
            // Until the file is readable, retain even consecutive refusals.
            if case .unavailable = lookup {
                if let path = path { OpenVpnRefusalMarker.add(refused, at: path) }
                return
            }
            var completed = refused
            if case .found(let record) = lookup, let fingerprint = openVpnFingerprint(record),
               refused.contains(fingerprint) {
                completed.remove(fingerprint)
                if !eraseStored(), let path = path { OpenVpnRefusalMarker.add([fingerprint], at: path) }
            }
            // A refusal published during this read has its own queued work.
            openVpnLock.lock()
            rejectedOpenVpnProfiles.subtract(completed)
            openVpnLock.unlock()
        }
    }

    /// An identity removal must distinguish a missing file from a file
    /// whose protocol is temporarily unknown. In the latter case the caller
    /// cannot acknowledge removal. Hold the lease across the check and unlink.
    func deleteIfMatching(eraseIfUnavailable: Bool = false, _ matches: (TunnelRequest) -> Bool) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        pending = nil
        guard let path = path else { return false }
        return session.access(or: false) {
            let clearedTemporary = erase(path + ".tmp")
            var lookup = readLocked()
            if case .unavailable = lookup { lookup = readLocked() }
            switch lookup {
            case .unavailable:
                return eraseIfUnavailable && erase(path) && clearedTemporary
            case .missing:
                return clearedTemporary
            case .invalid:
                return erase(path) && clearedTemporary
            case .found(let record):
                return (!matches(record) || erase(path)) && clearedTemporary
            }
        }
    }

    /// Deletes the record (idempotent). The content is overwritten first.
    @discardableResult
    func delete() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        pending = nil
        return session.access(or: false) { eraseStored() }
    }

    private func eraseStored() -> Bool {
        guard let path = path else { return false }
        let clearedTemporary = erase(path + ".tmp")
        return erase(path) && clearedTemporary
    }

    private func erase(_ path: String) -> Bool {
        let fd = open(path, O_WRONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        if fd >= 0 {
            var info = stat()
            if fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_size > 0,
               info.st_size <= off_t(RestoreRecord.maximumBytes) {
                var zeros = [UInt8](repeating: 0, count: Int(info.st_size))
                _ = zeros.withUnsafeMutableBytes { write(fd, $0.baseAddress, $0.count) }
                _ = fsync(fd)
            }
            close(fd)
        }
        while unlink(path) != 0 {
            if errno == EINTR { continue }
            return errno == ENOENT
        }
        return true
    }

    /// The session stops: a save that has not started yet is refused, one
    /// in progress completes first.
    func seal() {
        lock.lock()
        pending = nil
        sealed = true
        lock.unlock()
    }

    /// After waiting for the engines, including a bounded wait that expired.
    /// A refusal can arrive on either side of seal(). Do not wait for the
    /// serial queue, which may outlive this provider's ownership of the file.
    func finishStop(released: Bool) {
        lock.lock()
        defer { lock.unlock() }
        guard sealed else { return }
        if released {
            delete()
        } else {
            discardRejectedOpenVpn()
        }
    }

    /// A new session starts.
    func reopen() {
        lock.lock()
        pending = nil
        requestedOwner = nil
        // A provider object reused after another owner may see a newer
        // success of the same profile. Trust the file's own markers then.
        if !openVpnRefusals().isEmpty && session.isSuperseded {
            openVpnLock.lock()
            rejectedOpenVpnProfiles.removeAll()
            openVpnLock.unlock()
        }
        session.begin()
        if let path = path { session.access(or: ()) { _ = erase(path + ".tmp") } }
        sealed = false
        lock.unlock()
    }
}

/// session-end.json: how the last session ended, read by the next start
/// without a request (RestorePolicy). No secret. A stop seals it, so a start
/// that completes afterwards never marks the session running again.
final class SessionLedger {
    private static let fileName = "session-end.json"
    private static let maximumBytes = 1024
    private let lock = RestoreSession.lock
    private let session: RestoreSession
    private let path: String?
    private var sealed = false
    /// This provider wrote `running` last.
    private var running = false
    /// A Disconnect released the session, which the application has not
    /// used since.
    private var released = false

    init(directory: URL?, session: RestoreSession = RestoreSession()) {
        self.session = session
        path = directory?.appendingPathComponent(SessionLedger.fileName).path
    }

    func load() -> SessionEnd? {
        session.access(or: nil) { loadLocked() }
    }

    /// A session runs (first request served, standby applied on demand, or
    /// the application uses the session again after a Disconnect that did
    /// not stop it). Ignored once the session stops.
    func markRunning() {
        lock.lock()
        defer { lock.unlock() }
        guard !sealed, !running else { return }
        released = false
        session.access(or: ()) {
            running = writeLocked(SessionEnd(state: .running, stop: nil, boot: BootSession.current()))
            // No ledger restores at the next start. The release of an earlier
            // session, left in place, would refuse it.
            if !running, let path = path { _ = unlink(path) }
        }
    }

    /// Released: only the application starts a session again.
    func markReleased() {
        lock.lock()
        defer { lock.unlock() }
        running = false
        released = true
        session.access(or: ()) {
            _ = writeLocked(SessionEnd(state: .released, stop: nil, boot: BootSession.current()))
        }
    }

    /// Makes a stop of the user, or the application's release marker
    /// (`marked`), a release that outlives a restart and deletes `record`,
    /// unless that stop may still be that of a restart
    /// (RestorePolicy.isFinalRelease) or a session runs again.
    func confirmRelease(marked: Bool, deleting record: RestoreRecord, nowMs: UInt64 = MonotonicClock.nowMs()) {
        session.access(or: ()) {
            let boot = BootSession.current()
            guard RestorePolicy.isFinalRelease(loadLocked(), boot: boot, released: marked, nowMs: nowMs) else { return }
            record.delete()
            _ = writeLocked(SessionEnd(state: .released, stop: nil, boot: boot))
        }
    }

    /// Whether the last Disconnect still holds (markReleased, and nothing
    /// used the session since).
    var isReleased: Bool {
        lock.lock()
        defer { lock.unlock() }
        return released
    }

    /// The session stops with `kind`; never undoes a release.
    func seal(_ kind: StopKind, released: Bool) {
        lock.lock()
        defer { lock.unlock() }
        sealed = true
        running = false
        session.access(or: ()) {
            _ = writeLocked(RestorePolicy.sessionEnd(
                stoppedBy: kind, released: released, previous: loadLocked(), boot: BootSession.current(),
                nowMs: MonotonicClock.nowMs()))
        }
    }

    /// A new session starts.
    func reopen() {
        lock.lock()
        sealed = false
        running = false
        released = false
        lock.unlock()
    }

    /// A malformed ledger is deleted: the next start restores.
    private func loadLocked() -> SessionEnd? {
        guard let path = path,
              let bytes = try? ExtensionStorage.readRegularFile(path, maximumBytes: SessionLedger.maximumBytes) else {
            return nil
        }
        guard let end = try? JSONDecoder().decode(SessionEnd.self, from: Data(bytes)) else {
            _ = unlink(path)
            return nil
        }
        return end
    }

    @discardableResult
    private func writeLocked(_ end: SessionEnd) -> Bool {
        guard let path = path, let data = try? JSONEncoder().encode(end) else { return false }
        guard ExtensionStorage.writeAtomically(data, toPath: path) else {
            TunnelLog.provider.error("provider ledger_write_failed")
            return false
        }
        return true
    }
}

/// Identifies the boot session: kern.bootsessionuuid, else kern.boottime.
/// nil, an unknown boot, restores at the next start (fails closed). A clock
/// change can move kern.boottime, which only makes a stop look older.
enum BootSession {
    static func current() -> String? {
        var size = 0
        if sysctlbyname("kern.bootsessionuuid", nil, &size, nil, 0) == 0, size > 1, size <= 64 {
            var buffer = [UInt8](repeating: 0, count: size)
            if sysctlbyname("kern.bootsessionuuid", &buffer, &size, nil, 0) == 0 {
                let value = String(decoding: buffer.prefix(while: { $0 != 0 }), as: UTF8.self)
                if !value.isEmpty { return value }
            }
        }
        var boottime = timeval()
        var length = MemoryLayout<timeval>.size
        guard sysctlbyname("kern.boottime", &boottime, &length, nil, 0) == 0, boottime.tv_sec > 0 else {
            return nil
        }
        return "boottime:\(boottime.tv_sec)"
    }
}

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

    /// Reads a regular file of 1 to `maximumBytes` bytes without following
    /// a link. A file of another type or size is deleted. The caller wipes
    /// the bytes of a secret.
    static func readRegularFile(_ path: String, maximumBytes: Int) -> [UInt8]? {
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        var info = stat()
        guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG,
              info.st_size > 0, info.st_size <= off_t(maximumBytes) else {
            close(fd)
            _ = unlink(path)
            return nil
        }
        var bytes = [UInt8](repeating: 0, count: Int(info.st_size))
        let count = bytes.withUnsafeMutableBytes { read(fd, $0.baseAddress, $0.count) }
        close(fd)
        guard count == bytes.count else {
            SecureMemory.wipe(&bytes)
            return nil
        }
        return bytes
    }
}

final class RestoreRecord {
    private static let fileName = "restore.json"
    private static let maximumBytes = TunnelIPC.maximumMessageBytes
    private let lock = NSLock()
    private let directory: URL?
    /// Set when the session stops: no request that ends afterwards writes.
    private var sealed = false

    init(directory: URL?) {
        self.directory = directory
    }

    private var path: String? {
        directory?.appendingPathComponent(RestoreRecord.fileName).path
    }

    var exists: Bool {
        guard let path = path else { return false }
        var info = stat()
        return lstat(path, &info) == 0
    }

    /// Replaces the record with `request` (a successful connect request).
    /// False once sealed.
    @discardableResult
    func save(_ request: TunnelRequest) -> Bool {
        guard let path = path, var data = try? JSONEncoder().encode(request) else { return false }
        defer { SecureMemory.wipe(&data) }
        guard data.count <= RestoreRecord.maximumBytes else { return false }
        lock.lock()
        defer { lock.unlock() }
        guard !sealed else { return false }
        return ExtensionStorage.writeAtomically(data, toPath: path)
    }

    /// Reads the record; a malformed record is deleted.
    func load() -> TunnelRequest? {
        guard let path = path else { return nil }
        lock.lock()
        defer { lock.unlock() }
        guard var bytes = ExtensionStorage.readRegularFile(path, maximumBytes: RestoreRecord.maximumBytes) else {
            return nil
        }
        defer { SecureMemory.wipe(&bytes) }
        var data = Data(bytes)
        defer { SecureMemory.wipe(&data) }
        guard let request = try? TunnelRequest.decode(data) else {
            _ = unlink(path)
            return nil
        }
        return request
    }

    /// Deletes the record (idempotent). The content is overwritten first.
    func delete() {
        guard let path = path else { return }
        lock.lock()
        defer { lock.unlock() }
        let fd = open(path, O_WRONLY | O_NOFOLLOW | O_CLOEXEC)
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
        _ = unlink(path)
    }

    /// The session stops: a save that has not started yet is refused, one
    /// in progress completes first.
    func seal() {
        lock.lock()
        sealed = true
        lock.unlock()
    }

    /// A new session starts.
    func reopen() {
        lock.lock()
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
    /// One for the process: a stop confirmed late (confirmRelease) never
    /// crosses the start of the next session, which has its own ledger.
    private static let processLock = NSLock()
    private let lock = SessionLedger.processLock
    private let path: String?
    private var sealed = false
    /// This provider wrote `running` last.
    private var running = false
    /// A Disconnect released the session, which the application has not
    /// used since.
    private var released = false

    init(directory: URL?) {
        path = directory?.appendingPathComponent(SessionLedger.fileName).path
    }

    func load() -> SessionEnd? {
        lock.lock()
        defer { lock.unlock() }
        return loadLocked()
    }

    /// A session runs (first request served, standby applied on demand, or
    /// the application uses the session again after a Disconnect that did
    /// not stop it). Ignored once the session stops.
    func markRunning() {
        lock.lock()
        defer { lock.unlock() }
        released = false
        guard !sealed, !running else { return }
        running = writeLocked(SessionEnd(state: .running, stop: nil, boot: BootSession.current()))
        // No ledger restores at the next start. The release of an earlier
        // session, left in place, would refuse it.
        if !running, let path = path { _ = unlink(path) }
    }

    /// Released: only the application starts a session again.
    func markReleased() {
        lock.lock()
        defer { lock.unlock() }
        running = false
        released = true
        writeLocked(SessionEnd(state: .released, stop: nil, boot: BootSession.current()))
    }

    /// Makes a stop of the user, or the application's release marker
    /// (`marked`), a release that outlives a restart and deletes `record`,
    /// unless that stop may still be that of a restart
    /// (RestorePolicy.isFinalRelease) or a session runs again.
    func confirmRelease(marked: Bool, deleting record: RestoreRecord, nowMs: UInt64 = MonotonicClock.nowMs()) {
        lock.lock()
        defer { lock.unlock() }
        let boot = BootSession.current()
        guard RestorePolicy.isFinalRelease(loadLocked(), boot: boot, released: marked, nowMs: nowMs) else { return }
        record.delete()
        writeLocked(SessionEnd(state: .released, stop: nil, boot: boot))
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
        writeLocked(RestorePolicy.sessionEnd(
            stoppedBy: kind, released: released, previous: loadLocked(), boot: BootSession.current(),
            nowMs: MonotonicClock.nowMs()))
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
              let bytes = ExtensionStorage.readRegularFile(path, maximumBytes: SessionLedger.maximumBytes) else {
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

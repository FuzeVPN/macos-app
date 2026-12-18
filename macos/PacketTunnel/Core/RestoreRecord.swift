// SPDX-License-Identifier: MPL-2.0
//
// Restore record (DESIGN.md 2.6): the last successful connect request,
// secret included, kept in the extension's own container so that a session
// restarted on demand after a crash or a reboot can reconnect by itself.
// Written only while the kill switch is on; deleted on explicit disconnect,
// identity reset, profile deletion and owner change. The file is created
// 0600 in a 0700 directory of a root-only system extension container, with
// O_NOFOLLOW, and replaced atomically.

import Darwin
import Foundation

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
        return directory
    }
}

final class RestoreRecord {
    private static let fileName = "restore.json"
    private static let maximumBytes = TunnelIPC.maximumMessageBytes
    private let lock = NSLock()
    private let directory: URL?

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
    @discardableResult
    func save(_ request: TunnelRequest) -> Bool {
        guard let path = path, var data = try? JSONEncoder().encode(request) else { return false }
        defer { SecureMemory.wipe(&data) }
        guard data.count <= RestoreRecord.maximumBytes else { return false }
        lock.lock()
        defer { lock.unlock() }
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
        guard synced, rename(temporary, path) == 0 else {
            _ = unlink(temporary)
            return false
        }
        return true
    }

    /// Reads the record; a malformed record is deleted.
    func load() -> TunnelRequest? {
        guard let path = path else { return nil }
        lock.lock()
        defer { lock.unlock() }
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        var info = stat()
        guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG,
              info.st_size > 0, info.st_size <= off_t(RestoreRecord.maximumBytes) else {
            close(fd)
            _ = unlink(path)
            return nil
        }
        var bytes = [UInt8](repeating: 0, count: Int(info.st_size))
        let count = bytes.withUnsafeMutableBytes { read(fd, $0.baseAddress, $0.count) }
        close(fd)
        defer { SecureMemory.wipe(&bytes) }
        guard count == bytes.count else { return nil }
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
}

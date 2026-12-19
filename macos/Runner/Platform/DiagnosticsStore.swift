// SPDX-License-Identifier: MPL-2.0
//
// Pending diagnostic reports, persisted for the `fuzevpn/diagnostics_store`
// channel. The state model, its rules and its binary encoding are a direct
// port of the Windows `diagnostics_store.{h,cpp}`: the plaintext of the file is
// byte for byte the Windows encoding. Only the protection differs: the
// encoding is sealed with AES-256-GCM (CryptoKit) under a random key kept in
// the data-protection Keychain, instead of DPAPI, and the file lives in a
// private directory of the application container.

import CryptoKit
import Darwin
import Foundation
import Security

/// flock(2). The bare name also denotes the C `struct flock` of fcntl locks,
/// whose initializer Swift picks for `flock(fd, operation)`: the function
/// type of the local reference selects the function.
private func posixFlock(_ descriptor: Int32, _ operation: Int32) -> Int32 {
    let call: (Int32, Int32) -> Int32 = Darwin.flock
    return call(descriptor, operation)
}

enum DiagnosticsLimits {
    static let maximumReportBytes = 2 * 1024 * 1024
    static let maximumQueueBytes = 20 * 1024 * 1024
    static let maximumCipherBytes = maximumQueueBytes + 64 * 1024
    static let maximumReports = 10
    static let maximumRateAttempts = 20
    static let retentionMs: Int64 = 24 * 60 * 60 * 1000
    static let hourMs: Int64 = 60 * 60 * 1000
    static let clockToleranceMs: Int64 = 5 * 60 * 1000
    static let minimumDate: Int64 = 946_684_800_000
    static let maximumDate: Int64 = 4_133_980_800_000
    static let magic: UInt64 = 0x3147_4149_4445_5a46
}

struct DiagnosticReport {
    var id = ""
    var body: [UInt8] = []
    var createdAt: Int64 = 0
    var expiresAt: Int64 = 0
    var manual = true
    var attempts: UInt64 = 0
    var automaticAttempts: UInt64 = 0
    var nextAttemptAt: Int64 = 0
    var pausedForAuth = false
    var terminalCode = ""
}

struct DiagnosticRateAttempt {
    var at: Int64 = 0
    var automatic = false
}

struct DiagnosticState {
    /// UTF-8 bytes of the account id; compared byte for byte, as on Windows.
    var account: [UInt8] = []
    var automaticConsent = false
    var noticeVersion: UInt64 = 1
    var lastSeen: Int64 = 0
    var retryAfterUntil: Int64 = 0
    var reports: [DiagnosticReport] = []
    var rateAttempts: [DiagnosticRateAttempt] = []
}

enum DiagnosticsModel {
    static func nowMs() -> Int64 {
        Int64((Date().timeIntervalSince1970 * 1000).rounded(.down))
    }

    static func isDate(_ value: Int64) -> Bool {
        value >= DiagnosticsLimits.minimumDate && value <= DiagnosticsLimits.maximumDate
    }

    /// Non-empty, no NUL, strictly valid UTF-8 (`Utf8` on Windows).
    static func isText<C: Collection>(_ bytes: C) -> Bool where C.Element == UInt8 {
        !bytes.isEmpty && !bytes.contains(0) && UTF8Text.isValid(bytes)
    }

    /// Best effort: Swift may hold other copies of a buffer.
    static func clear(_ bytes: inout [UInt8]) {
        bytes.withUnsafeMutableBytes { raw in
            if let base = raw.baseAddress { memset(base, 0, raw.count) }
        }
        bytes.removeAll()
    }

    static func wipe(_ state: inout DiagnosticState) {
        for index in state.reports.indices { clear(&state.reports[index].body) }
        clear(&state.account)
        state = DiagnosticState()
    }

    static func isValidAccount(_ bytes: [UInt8]) -> Bool {
        bytes.count <= 128 && isText(bytes)
    }

    static func isValidReportId(_ id: String) -> Bool {
        let bytes = Array(id.utf8)
        guard bytes.count == 36, id != "00000000-0000-0000-0000-000000000000" else { return false }
        for (index, byte) in bytes.enumerated() {
            if index == 8 || index == 13 || index == 18 || index == 23 {
                if byte != 0x2d { return false }
            } else if !((byte >= 0x30 && byte <= 0x39) || (byte >= 0x61 && byte <= 0x66)) {
                return false
            }
        }
        return true
    }

    /// `[a-z0-9_]{0,128}`.
    static func isValidCode(_ value: String) -> Bool {
        let bytes = Array(value.utf8)
        return bytes.count <= 128 && bytes.allSatisfy {
            ($0 >= 0x61 && $0 <= 0x7a) || ($0 >= 0x30 && $0 <= 0x39) || $0 == 0x5f
        }
    }

    static func isValidReport(_ report: DiagnosticReport) -> Bool {
        isValidReportId(report.id) && !report.body.isEmpty &&
            report.body.count <= DiagnosticsLimits.maximumReportBytes && isText(report.body) &&
            isDate(report.createdAt) && isDate(report.expiresAt) &&
            report.expiresAt > report.createdAt &&
            report.expiresAt - report.createdAt <= DiagnosticsLimits.retentionMs &&
            report.attempts <= 100 && report.automaticAttempts <= 5 &&
            report.automaticAttempts <= report.attempts &&
            (report.nextAttemptAt == 0 || isDate(report.nextAttemptAt)) &&
            isValidCode(report.terminalCode)
    }

    static func isValidState(_ state: DiagnosticState) -> Bool {
        if (!state.account.isEmpty && !isValidAccount(state.account)) || state.noticeVersion != 1 ||
            state.reports.count > DiagnosticsLimits.maximumReports ||
            state.rateAttempts.count > DiagnosticsLimits.maximumRateAttempts ||
            (state.lastSeen != 0 && !isDate(state.lastSeen)) ||
            (state.retryAfterUntil != 0 && !isDate(state.retryAfterUntil)) ||
            (state.account.isEmpty &&
                (state.automaticConsent || !state.reports.isEmpty || !state.rateAttempts.isEmpty)) {
            return false
        }
        var identifiers = Set<String>()
        var bytes = 0
        for report in state.reports {
            if !isValidReport(report) || !identifiers.insert(report.id).inserted ||
                report.body.count > DiagnosticsLimits.maximumQueueBytes - bytes {
                return false
            }
            bytes += report.body.count
        }
        return state.rateAttempts.allSatisfy { isDate($0.at) }
    }

    // MARK: Rules

    /// Clock rollback discards pending payloads and revokes automatic consent.
    @discardableResult
    static func purge(_ state: inout DiagnosticState, now: Int64) -> Bool {
        var changed = false
        let rollback = !isDate(now) || now + DiagnosticsLimits.clockToleranceMs < state.lastSeen
        if rollback {
            changed = !state.reports.isEmpty || state.automaticConsent
            for index in state.reports.indices { clear(&state.reports[index].body) }
            state.reports.removeAll()
            state.automaticConsent = false
        } else {
            for index in state.reports.indices where now >= state.reports[index].expiresAt {
                clear(&state.reports[index].body)
                changed = true
            }
            state.reports.removeAll { now >= $0.expiresAt }
        }
        let previous = state.rateAttempts.count
        if state.retryAfterUntil != 0 && now >= state.retryAfterUntil {
            state.retryAfterUntil = 0
            changed = true
        }
        state.rateAttempts.removeAll { $0.at <= now - DiagnosticsLimits.hourMs }
        if previous != state.rateAttempts.count { changed = true }
        if isDate(now) && now > state.lastSeen {
            state.lastSeen = now
            // Persist the observation even when nothing expired, otherwise a
            // later clock rollback would be compared with an older write only.
            changed = true
        }
        return changed
    }

    static func enqueue(_ state: inout DiagnosticState, _ report: DiagnosticReport, now: Int64) -> String {
        if !isValidAccount(state.account) || !isValidReport(report) || report.attempts != 0 ||
            report.automaticAttempts != 0 || report.nextAttemptAt != 0 || report.pausedForAuth ||
            !report.terminalCode.isEmpty {
            return "invalid_argument"
        }
        if !isDate(now) || now + DiagnosticsLimits.clockToleranceMs < state.lastSeen {
            return "storage_clock_invalid"
        }
        purge(&state, now: now)
        if report.expiresAt <= now || report.createdAt > now + DiagnosticsLimits.clockToleranceMs ||
            report.expiresAt > now + DiagnosticsLimits.retentionMs {
            return "diagnostic_expired"
        }
        if !report.manual && !state.automaticConsent { return "diagnostic_consent_required" }
        if let existing = state.reports.first(where: { $0.id == report.id }) {
            return existing.body == report.body && existing.createdAt == report.createdAt &&
                existing.manual == report.manual && existing.expiresAt == report.expiresAt
                ? "" : "diagnostic_conflict"
        }
        // Admission and any required evictions form one transaction. A failed
        // encoding or a queue made only of manual reports must not discard
        // previously authorized payloads.
        let manual = report.manual
        var candidate = state
        candidate.reports.append(report)
        while true {
            if var encoded = encode(candidate) {
                clear(&encoded)
                state = candidate
                return ""
            }
            if !manual { return "diagnostic_queue_full" }
            var oldest: Int?
            for (index, item) in candidate.reports.enumerated() where !item.manual {
                if let current = oldest, candidate.reports[current].createdAt <= item.createdAt { continue }
                oldest = index
            }
            guard let evicted = oldest else { return "diagnostic_queue_full" }
            candidate.reports.remove(at: evicted)
        }
    }

    static func markAttempt(_ state: inout DiagnosticState, id: String, automatic: Bool, now: Int64) -> String {
        if !isDate(now) || now + DiagnosticsLimits.clockToleranceMs < state.lastSeen {
            return "storage_clock_invalid"
        }
        purge(&state, now: now)
        if state.retryAfterUntil > now { return "diagnostic_rate_limited" }
        guard let index = state.reports.firstIndex(where: { $0.id == id }) else {
            return "diagnostic_not_found"
        }
        let report = state.reports[index]
        if report.pausedForAuth || !report.terminalCode.isEmpty || report.nextAttemptAt > now {
            return "diagnostic_not_ready"
        }
        if automatic && ((!report.manual && !state.automaticConsent) || report.automaticAttempts >= 5) {
            return "diagnostic_consent_required"
        }
        let automaticCount = state.rateAttempts.filter { $0.automatic }.count
        if state.rateAttempts.count >= DiagnosticsLimits.maximumRateAttempts ||
            (automatic && automaticCount >= 10) || report.attempts >= 100 {
            return "diagnostic_rate_limited"
        }
        state.reports[index].attempts += 1
        if automatic { state.reports[index].automaticAttempts += 1 }
        state.rateAttempts.append(DiagnosticRateAttempt(at: now, automatic: automatic))
        return ""
    }

    static func updateReport(_ state: inout DiagnosticState, id: String, next: Int64, paused: Bool,
                             terminal: String, accountRetryAfter: Int64) -> String {
        if (next != 0 && !isDate(next)) || (accountRetryAfter != 0 && !isDate(accountRetryAfter)) ||
            !isValidCode(terminal) {
            return "invalid_argument"
        }
        guard let index = state.reports.firstIndex(where: { $0.id == id }) else {
            return "diagnostic_not_found"
        }
        state.retryAfterUntil = max(state.retryAfterUntil, accountRetryAfter)
        state.reports[index].nextAttemptAt = next
        state.reports[index].pausedForAuth = paused
        state.reports[index].terminalCode = terminal
        return ""
    }

    // MARK: Encoding (little-endian u64, length-prefixed text and data)

    private struct Writer {
        var bytes: [UInt8] = []

        mutating func number(_ value: UInt64) {
            for shift in 0..<8 { bytes.append(UInt8(truncatingIfNeeded: value >> (UInt64(shift) * 8))) }
        }

        mutating func number(_ value: Int64) { number(UInt64(bitPattern: value)) }
        mutating func number(_ value: Bool) { number(UInt64(value ? 1 : 0)) }

        mutating func data(_ value: [UInt8]) {
            number(UInt64(value.count))
            bytes.append(contentsOf: value)
        }

        mutating func text(_ value: String) { data(Array(value.utf8)) }
    }

    private struct Reader {
        let bytes: [UInt8]
        var position = 0

        init(_ bytes: [UInt8]) { self.bytes = bytes }

        mutating func number() -> UInt64? {
            guard bytes.count - position >= 8 else { return nil }
            var value: UInt64 = 0
            for shift in 0..<8 { value |= UInt64(bytes[position + shift]) << (UInt64(shift) * 8) }
            position += 8
            return value
        }

        mutating func bound(_ maximum: UInt64) -> UInt64? {
            guard let value = number(), value <= maximum else { return nil }
            return value
        }

        mutating func flag() -> Bool? { bound(1).map { $0 != 0 } }

        mutating func time() -> Int64? {
            bound(UInt64(DiagnosticsLimits.maximumDate)).map { Int64($0) }
        }

        mutating func data(_ maximum: Int) -> [UInt8]? {
            guard let length = bound(UInt64(maximum)), length <= UInt64(bytes.count - position) else {
                return nil
            }
            let end = position + Int(length)
            let value = Array(bytes[position..<end])
            position = end
            return value
        }

        mutating func text(_ maximum: Int) -> String? {
            // Identifiers and codes are ASCII once validated; anything else
            // fails isValidState below.
            guard let value = data(maximum) else { return nil }
            return String(decoding: value, as: UTF8.self)
        }
    }

    static func encode(_ state: DiagnosticState) -> [UInt8]? {
        guard isValidState(state) else { return nil }
        var writer = Writer()
        writer.bytes.reserveCapacity(64 + state.reports.reduce(0) { $0 + $1.body.count + 128 })
        writer.number(DiagnosticsLimits.magic)
        writer.data(state.account)
        writer.number(state.automaticConsent)
        writer.number(state.noticeVersion)
        writer.number(state.lastSeen)
        writer.number(state.retryAfterUntil)
        writer.number(UInt64(state.reports.count))
        for report in state.reports {
            writer.text(report.id)
            writer.data(report.body)
            writer.number(report.createdAt)
            writer.number(report.expiresAt)
            writer.number(report.manual)
            writer.number(report.attempts)
            writer.number(report.automaticAttempts)
            writer.number(report.nextAttemptAt)
            writer.number(report.pausedForAuth)
            writer.text(report.terminalCode)
        }
        writer.number(UInt64(state.rateAttempts.count))
        for attempt in state.rateAttempts {
            writer.number(attempt.at)
            writer.number(attempt.automatic)
        }
        if writer.bytes.count > DiagnosticsLimits.maximumQueueBytes {
            clear(&writer.bytes)
            return nil
        }
        return writer.bytes
    }

    static func decode(_ bytes: [UInt8]) -> DiagnosticState? {
        guard !bytes.isEmpty, bytes.count <= DiagnosticsLimits.maximumQueueBytes else { return nil }
        var reader = Reader(bytes)
        var state = DiagnosticState()
        guard reader.number() == DiagnosticsLimits.magic,
              let account = reader.data(128),
              let consent = reader.flag(),
              reader.bound(1) == 1,
              let lastSeen = reader.time(),
              let retryAfterUntil = reader.time(),
              let reportCount = reader.bound(UInt64(DiagnosticsLimits.maximumReports)) else {
            return nil
        }
        state.account = account
        state.automaticConsent = consent
        state.lastSeen = lastSeen
        state.retryAfterUntil = retryAfterUntil
        for _ in 0..<Int(reportCount) {
            var report = DiagnosticReport()
            guard let id = reader.text(36),
                  let body = reader.data(DiagnosticsLimits.maximumReportBytes),
                  let createdAt = reader.time(),
                  let expiresAt = reader.time(),
                  let manual = reader.flag(),
                  let attempts = reader.bound(100),
                  let automaticAttempts = reader.bound(5),
                  let nextAttemptAt = reader.time(),
                  let paused = reader.flag(),
                  let terminal = reader.text(128) else {
                wipe(&state)
                return nil
            }
            report.id = id
            report.body = body
            report.createdAt = createdAt
            report.expiresAt = expiresAt
            report.manual = manual
            report.attempts = attempts
            report.automaticAttempts = automaticAttempts
            report.nextAttemptAt = nextAttemptAt
            report.pausedForAuth = paused
            report.terminalCode = terminal
            state.reports.append(report)
        }
        guard let rateCount = reader.bound(UInt64(DiagnosticsLimits.maximumRateAttempts)) else {
            wipe(&state)
            return nil
        }
        for _ in 0..<Int(rateCount) {
            guard let at = reader.time(), let automatic = reader.flag() else {
                wipe(&state)
                return nil
            }
            state.rateAttempts.append(DiagnosticRateAttempt(at: at, automatic: automatic))
        }
        guard reader.position == bytes.count, isValidState(state) else {
            wipe(&state)
            return nil
        }
        return state
    }
}

// MARK: - Key

/// The AES-256 key of the queue: 32 random bytes in the data-protection
/// Keychain (service `com.fuzevpn.mac.diagnostics-store`, account `v1`).
enum DiagnosticsKey {
    private static let item = KeychainItem(service: KeychainService.diagnosticsStore, account: "v1")

    enum Lookup {
        case key(SymmetricKey)
        case missing
        case failed(String)
    }

    /// For reading: never creates a key.
    static func existing() -> Lookup {
        switch item.read() {
        case .found(let data):
            return data.count == 32 ? .key(SymmetricKey(data: data)) : .missing
        case .notFound:
            return .missing
        case .failure(let status):
            return .failed(KeychainItem.isAccessDenied(status) ? "storage_access_denied" : "storage_io_error")
        }
    }

    /// For writing: the existing key, or a new one. The file is always
    /// rewritten whole, so a replaced key cannot strand a readable queue.
    static func existingOrNew() -> Lookup {
        for _ in 0..<2 {
            var replace = false
            switch item.read() {
            case .found(let data):
                if data.count == 32 { return .key(SymmetricKey(data: data)) }
                replace = true
            case .notFound:
                break
            case .failure(let status):
                return .failed(KeychainItem.isAccessDenied(status)
                    ? "storage_access_denied" : "storage_encryption_failed")
            }
            var bytes = [UInt8](repeating: 0, count: 32)
            guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
                return .failed("storage_encryption_failed")
            }
            let data = Data(bytes)
            DiagnosticsModel.clear(&bytes)
            let status = replace ? item.update(data) : item.add(data, label: "FuzeVPN diagnostics")
            if status == errSecSuccess { return .key(SymmetricKey(data: data)) }
            // Another FuzeVPN process created it first: read that one.
            if status == errSecDuplicateItem { continue }
            return .failed(KeychainItem.isAccessDenied(status)
                ? "storage_access_denied" : "storage_encryption_failed")
        }
        return .failed("storage_encryption_failed")
    }
}

// MARK: - File store

/// `~/Library/Application Support/FuzeVPN/DiagnosticsPending/pending.bin` in
/// the application container: directory 0700, file 0600, both owned by the
/// user and never followed through a symbolic link. No path is accepted from
/// the Flutter channel.
final class DiagnosticsFileStore {
    static let stateFile = "pending.bin"
    static let lockFile = ".lock"
    private static let associatedData = Array("FuzeVPN/diagnostics-store/v1".utf8)

    let parent: URL?
    let directory: URL?

    init() {
        let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
        parent = support?.appendingPathComponent("FuzeVPN", isDirectory: true)
        directory = parent?.appendingPathComponent("DiagnosticsPending", isDirectory: true)
    }

    static func osError(_ code: Int32) -> String {
        code == EACCES || code == EPERM || code == ELOOP ? "storage_access_denied" : "storage_io_error"
    }

    private static let typeMask: mode_t = 0o170000
    private static let directoryType: mode_t = 0o040000
    private static let regularType: mode_t = 0o100000

    private static func isPrivateDirectory(_ info: stat) -> Bool {
        (info.st_mode & typeMask) == directoryType && info.st_uid == getuid() && (info.st_mode & 0o077) == 0
    }

    private static func isPrivateFile(_ info: stat) -> Bool {
        (info.st_mode & typeMask) == regularType && info.st_uid == getuid() &&
            (info.st_mode & 0o077) == 0 && info.st_nlink == 1
    }

    enum DirectoryResult {
        case opened(Int32)
        case absent
        case failed(String)
    }

    /// Opens the private directory. `create` makes the FuzeVPN parent and the
    /// directory itself when missing, never any other ancestor.
    func openDirectory(create: Bool) -> DirectoryResult {
        guard let parent = parent, let directory = directory else { return .failed("storage_io_error") }
        if create {
            if mkdir(parent.path, 0o700) != 0 && errno != EEXIST { return .failed(Self.osError(errno)) }
        }
        var parentInfo = stat()
        if lstat(parent.path, &parentInfo) != 0 {
            return errno == ENOENT && !create ? .absent : .failed(Self.osError(errno))
        }
        if (parentInfo.st_mode & Self.typeMask) != Self.directoryType || parentInfo.st_uid != getuid() {
            return .failed("storage_access_denied")
        }
        if create {
            if mkdir(directory.path, 0o700) != 0 && errno != EEXIST { return .failed(Self.osError(errno)) }
        }
        var info = stat()
        if lstat(directory.path, &info) != 0 {
            return errno == ENOENT && !create ? .absent : .failed(Self.osError(errno))
        }
        if !Self.isPrivateDirectory(info) { return .failed("storage_access_denied") }
        let descriptor = open(directory.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        if descriptor < 0 { return .failed(Self.osError(errno)) }
        var opened = stat()
        if fstat(descriptor, &opened) != 0 || opened.st_dev != info.st_dev || opened.st_ino != info.st_ino ||
            !Self.isPrivateDirectory(opened) {
            close(descriptor)
            return .failed("storage_access_denied")
        }
        return .opened(descriptor)
    }

    /// A writer holds the queue lock until publication, so any recognized
    /// temporary seen while holding it is abandoned. Unknown names, links and
    /// directories are never touched.
    func purgeTemporaries(_ directoryDescriptor: Int32) {
        guard let directory = directory,
              let names = try? FileManager.default.contentsOfDirectory(atPath: directory.path) else { return }
        var examined = 0
        for name in names where name.hasPrefix("pending-") && name.hasSuffix(".tmp") {
            examined += 1
            if examined > 64 { break }
            let bytes = Array(name.utf8)
            guard bytes.count == 44, bytes[8..<40].allSatisfy({
                ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66)
            }) else { continue }
            var info = stat()
            guard fstatat(directoryDescriptor, name, &info, AT_SYMLINK_NOFOLLOW) == 0,
                  (info.st_mode & Self.typeMask) == Self.regularType, info.st_uid == getuid() else { continue }
            _ = unlinkat(directoryDescriptor, name, 0)
        }
    }

    func load(_ state: inout DiagnosticState) -> String {
        DiagnosticsModel.wipe(&state)
        let directoryDescriptor: Int32
        switch openDirectory(create: false) {
        case .absent: return ""
        case .failed(let error): return error
        case .opened(let descriptor): directoryDescriptor = descriptor
        }
        defer { close(directoryDescriptor) }
        purgeTemporaries(directoryDescriptor)
        let file = openat(directoryDescriptor, Self.stateFile, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        if file < 0 { return errno == ENOENT ? "" : Self.osError(errno) }
        defer { close(file) }
        var info = stat()
        guard fstat(file, &info) == 0 else { return Self.osError(errno) }
        if !Self.isPrivateFile(info) { return "storage_access_denied" }
        if info.st_size <= 0 || info.st_size > off_t(DiagnosticsLimits.maximumCipherBytes) { return "storage_corrupt" }
        var cipher = [UInt8](repeating: 0, count: Int(info.st_size))
        var offset = 0
        while offset < cipher.count {
            let count = cipher.withUnsafeMutableBytes { raw in
                read(file, raw.baseAddress!.advanced(by: offset), raw.count - offset)
            }
            if count < 0 && errno == EINTR { continue }
            if count <= 0 { return "storage_io_error" }
            offset += count
        }
        let key: SymmetricKey
        switch DiagnosticsKey.existing() {
        case .key(let value): key = value
        case .missing: return "storage_decryption_failed"
        case .failed(let error): return error
        }
        let plain: Data
        do {
            let box = try AES.GCM.SealedBox(combined: cipher)
            plain = try AES.GCM.open(box, using: key, authenticating: Self.associatedData)
        } catch {
            return "storage_decryption_failed"
        }
        guard plain.count <= DiagnosticsLimits.maximumQueueBytes else { return "storage_corrupt" }
        var decoded = [UInt8](plain)
        defer { DiagnosticsModel.clear(&decoded) }
        guard let value = DiagnosticsModel.decode(decoded) else { return "storage_corrupt" }
        state = value
        return ""
    }

    func save(_ state: DiagnosticState, current: () -> Bool) -> String {
        if !current() { return "operation_cancelled" }
        guard var bytes = DiagnosticsModel.encode(state) else { return "diagnostic_queue_full" }
        let key: SymmetricKey
        switch DiagnosticsKey.existingOrNew() {
        case .key(let value): key = value
        case .missing:
            // Not produced when writing; handled for exhaustiveness.
            DiagnosticsModel.clear(&bytes)
            return "storage_encryption_failed"
        case .failed(let error):
            DiagnosticsModel.clear(&bytes)
            return error
        }
        let sealed = try? AES.GCM.seal(bytes, using: key, authenticating: Self.associatedData)
        DiagnosticsModel.clear(&bytes)
        guard let combined = sealed?.combined else { return "storage_encryption_failed" }
        if combined.count > DiagnosticsLimits.maximumCipherBytes { return "diagnostic_queue_full" }

        let directoryDescriptor: Int32
        switch openDirectory(create: true) {
        case .absent: return "storage_io_error"
        case .failed(let error): return error
        case .opened(let descriptor): directoryDescriptor = descriptor
        }
        defer { close(directoryDescriptor) }
        purgeTemporaries(directoryDescriptor)

        var random = [UInt8](repeating: 0, count: 16)
        guard SecRandomCopyBytes(kSecRandomDefault, random.count, &random) == errSecSuccess else {
            return "storage_io_error"
        }
        let temporary = "pending-" + random.map { String(format: "%02x", $0) }.joined() + ".tmp"
        let file = openat(directoryDescriptor, temporary,
                          O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        if file < 0 { return Self.osError(errno) }
        var published = false
        defer { if !published { _ = unlinkat(directoryDescriptor, temporary, 0) } }

        var info = stat()
        let written: Bool = {
            defer { close(file) }
            guard fchmod(file, 0o600) == 0, fstat(file, &info) == 0, Self.isPrivateFile(info) else { return false }
            var offset = 0
            let total = combined.count
            while offset < total {
                let count = combined.withUnsafeBytes { raw in
                    write(file, raw.baseAddress!.advanced(by: offset), total - offset)
                }
                if count < 0 && errno == EINTR { continue }
                if count <= 0 { return false }
                offset += count
            }
            // F_FULLFSYNC reaches the medium; fall back to fsync where the
            // file system does not support it.
            return fcntl(file, F_FULLFSYNC) == 0 || fsync(file) == 0
        }()
        if !written { return "storage_io_error" }
        if !current() { return "operation_cancelled" }

        var existing = stat()
        if fstatat(directoryDescriptor, Self.stateFile, &existing, AT_SYMLINK_NOFOLLOW) == 0 {
            if !Self.isPrivateFile(existing) { return "storage_access_denied" }
        } else if errno != ENOENT {
            return Self.osError(errno)
        }
        if renameat(directoryDescriptor, temporary, directoryDescriptor, Self.stateFile) != 0 {
            return Self.osError(errno)
        }
        published = true
        _ = fsync(directoryDescriptor)
        return ""
    }

    func erase() -> String {
        let directoryDescriptor: Int32
        switch openDirectory(create: false) {
        case .absent: return ""
        case .failed(let error): return error
        case .opened(let descriptor): directoryDescriptor = descriptor
        }
        defer { close(directoryDescriptor) }
        var info = stat()
        if fstatat(directoryDescriptor, Self.stateFile, &info, AT_SYMLINK_NOFOLLOW) != 0 {
            return errno == ENOENT ? "" : Self.osError(errno)
        }
        if !Self.isPrivateFile(info) { return "storage_access_denied" }
        if unlinkat(directoryDescriptor, Self.stateFile, 0) != 0 && errno != ENOENT {
            return Self.osError(errno)
        }
        return ""
    }

    func purgeExpired(now: Int64) -> String {
        var state = DiagnosticState()
        defer { DiagnosticsModel.wipe(&state) }
        let error = load(&state)
        if !error.isEmpty {
            if error == "storage_corrupt" || error == "storage_decryption_failed" { _ = erase() }
            return error
        }
        let changed = DiagnosticsModel.purge(&state, now: now)
        return changed && !state.account.isEmpty ? save(state, current: { true }) : ""
    }
}

/// Serializes FuzeVPN processes of this user (several GUI sessions or a
/// direct second launch) around one read-modify-write of the queue.
final class DiagnosticsQueueLock {
    private var descriptor: Int32 = -1

    /// nil when held; otherwise the internal error code.
    func acquire(_ store: DiagnosticsFileStore) -> String? {
        let directoryDescriptor: Int32
        switch store.openDirectory(create: true) {
        case .absent: return "storage_io_error"
        case .failed(let error): return error
        case .opened(let value): directoryDescriptor = value
        }
        defer { close(directoryDescriptor) }
        let file = openat(directoryDescriptor, DiagnosticsFileStore.lockFile,
                          O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0o600)
        if file < 0 { return DiagnosticsFileStore.osError(errno) }
        // 5 s, polled every 50 ms.
        for attempt in 0...100 {
            if posixFlock(file, LOCK_EX | LOCK_NB) == 0 {
                descriptor = file
                return nil
            }
            if errno != EAGAIN && errno != EINTR { break }
            if attempt < 100 { usleep(50_000) }
        }
        close(file)
        return "storage_io_error"
    }

    deinit {
        if descriptor >= 0 {
            _ = posixFlock(descriptor, LOCK_UN)
            close(descriptor)
        }
    }
}

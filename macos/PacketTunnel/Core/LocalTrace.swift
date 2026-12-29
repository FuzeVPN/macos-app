// SPDX-License-Identifier: MPL-2.0
//
// Native local trace of the extension, the macOS counterpart of the Windows
// broker files native_diagnostic.log, native_last_error.txt,
// native_last_operation.txt and native_stage.txt. Its words are those of
// NativeTraceVocabulary, which the application's reader shares, and numbers:
// an address, a key, a profile or a system error string can never be written.
//
// Lines use the Windows format so the Dart parser reads them unchanged:
//   YYYY-MM-DDTHH:MM:SS.mmmZ [tick=<private>] area=<id> event=<id>[ code=<id>][ key=value...]\r\n

import Darwin
import Foundation

final class LocalTrace {
    static let maximumReplyBytes = 64 * 1024
    static let maximumEvents = 128
    static let maximumLineBytes = 4096
    static let maximumIdentifier = 80
    private static let rotateBytes: off_t = 256 * 1024

    private let lock = NSLock()
    // The provider updates this under its state lock. Keep it independent
    // of file I/O, including when a previous line is still being flushed.
    private let ownerLock = NSLock()
    private var owner: SessionMutation?
    // Serial requests can nest when a reconnect replays a saved record.
    private var requestOwners = [String?]()
    private var lines: [String] = []
    private var lineBytes = 0
    private var truncated = false
    private var interruptedWrite = false
    private var lastError: String?
    private var lastOperation: String?
    private var lastStage: String?
    private let fileURL: URL?
    private let formatter: DateFormatter

    init(directory: URL?) {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(identifier: "UTC")
        formatter.dateFormat = "yyyy-MM-dd'T'HH:mm:ss.SSS'Z'"
        self.formatter = formatter
        fileURL = directory?.appendingPathComponent("native_diagnostic.log")
        seedFromFile()
    }

    // MARK: Validation

    static func isIdentifier(_ text: String, maximum: Int = maximumIdentifier) -> Bool {
        guard !text.isEmpty, text.utf8.count <= maximum else { return false }
        return text.utf8.allSatisfy(isIdentifierByte)
    }

    /// [A-Za-z0-9_.-].
    private static func isIdentifierByte(_ byte: UInt8) -> Bool {
        switch byte {
        case 0x61...0x7a, 0x41...0x5a, 0x30...0x39, 0x5f, 0x2e, 0x2d:
            return true
        default:
            return false
        }
    }

    // MARK: Recording

    func bind(_ target: SessionMutation?) {
        ownerLock.lock()
        owner = target
        ownerLock.unlock()
    }

    /// A manual takeover may legitimately start while the system still
    /// exposes another desktop's saved configuration. Until a new owner is
    /// established, omit its events if the request cannot be matched.
    func checkStart(_ request: TunnelRequest, user: String?, saved: [String: Any]?) {
        ownerLock.lock()
        defer { ownerLock.unlock() }
        guard let current = owner, user == current.user || (user == nil && request.epoch != nil),
              SessionMutation.matchesStart(request, user: current.user, saved: saved) else {
            owner = nil
            return
        }
    }

    /// A replay carries its original binding. An application mutation
    /// targets the live generation. Only a start prepare precedes that
    /// handshake. Other calls (including a disconnect from any desktop)
    /// may affect this session without establishing who issued them.
    func withRequest<T>(_ request: TunnelRequest, replay: Bool, _ work: () -> T) -> T {
        let binding = RestorePolicy.user(of: request)
        ownerLock.lock()
        let attributable: Bool
        if let owner = owner {
            if replay {
                attributable = binding == owner.user
            } else if let target = request.mutation {
                attributable = target == owner && (binding == nil || binding == owner.user)
            } else {
                attributable = SessionMutation.prepareMethods.contains(request.method)
            }
        } else {
            attributable = false
        }
        requestOwners.append(attributable ? owner?.user : nil)
        ownerLock.unlock()
        defer {
            ownerLock.lock()
            requestOwners.removeLast()
            ownerLock.unlock()
        }
        return work()
    }

    private func attribution() -> (String?, UInt64) {
        ownerLock.lock()
        defer { ownerLock.unlock() }
        let tick = DispatchTime.now().uptimeNanoseconds
        guard let owner = owner, !owner.generation.isEmpty,
              requestOwners.allSatisfy({ $0 == owner.user }) else { return (nil, tick) }
        return (owner.user, tick)
    }

    /// One event, with the code and the step of its failure. `once` does not
    /// repeat the last line: macOS can ask for a session again and again.
    func record(area: String, event: String, code: String? = nil, stage: String? = nil, once: Bool = false) {
        guard NativeTraceVocabulary.isEvent(area: area, event) else { return }
        var text = "area=\(area) event=\(event)"
        if let code = code { text += " code=\(NativeTraceVocabulary.code(code))" }
        if let stage = stage, NativeTraceVocabulary.isStage(stage) { text += " stage=\(stage)" }
        append(text, once: once)
    }

    /// One event with numeric or identifier fields (attempt snapshots).
    func record(area: String, event: String, fields: [(String, String)]) {
        guard NativeTraceVocabulary.isEvent(area: area, event) else { return }
        var text = "area=\(area) event=\(event)"
        for (key, value) in fields {
            guard LocalTrace.isIdentifier(key), LocalTrace.isIdentifier(value) else { return }
            if key == "tx_bytes" || key == "rx_bytes" { continue }
            text += " \(key)=\(value)"
        }
        append(text)
    }

    /// Broker stage (area=broker).
    func stage(_ name: String) {
        guard NativeTraceVocabulary.brokerStages.contains(name) else { return }
        lock.lock()
        lastStage = name
        lock.unlock()
        record(area: "broker", event: name)
    }

    /// Area and name of the methods whose operations are recorded, nil for
    /// the others: session requests, and the status reads that are polled.
    private static func operation(of method: String) -> (area: String, name: String)? {
        guard let dot = method.firstIndex(of: ".") else { return nil }
        let area = String(method[..<dot])
        let name = String(method[method.index(after: dot)...])
        guard area == "wireguard" || area == "openvpn",
              NativeTraceVocabulary.engineOperations.contains(name) else { return nil }
        return (area, name)
    }

    /// Operation state: started, succeeded or failed.
    func operation(_ method: String, state: String) {
        guard let operation = LocalTrace.operation(of: method),
              NativeTraceVocabulary.operationStates.contains(state) else { return }
        lock.lock()
        lastOperation = "\(method)=\(state)"
        lock.unlock()
        record(area: operation.area, event: "\(operation.name)_\(state)")
    }

    /// Failure of an operation, with its code and its step.
    func diagnostic(_ method: String, error: TunnelError) {
        guard let operation = LocalTrace.operation(of: method) else { return }
        lock.lock()
        lastError = "\(method)=\(NativeTraceVocabulary.code(error.code))"
        lock.unlock()
        record(area: operation.area, event: "native_error", code: error.code,
               stage: error.details?["stage"]?.stringValue)
    }

    private func append(_ body: String, once: Bool = false) {
        let (user, tick) = attribution()
        let stamp = NativeTraceClock.stamp(tick, user: user)
        let mark = stamp.map { "\($0) " } ?? ""
        let line = "\(formatter.string(from: Date())) \(mark)\(body)\r\n"
        guard line.utf8.count <= LocalTrace.maximumLineBytes else { return }
        lock.lock()
        defer { lock.unlock() }
        if once, let last = lines.last, last.hasSuffix(" \(body)\r\n") {
            if let user = user, stamp != nil {
                if NativeTraceClock.belongs(Array(last.utf8)[...], to: user, after: 0, through: tick) { return }
            } else if !last.dropFirst(25).hasPrefix("tick=") {
                return
            }
        }
        lines.append(line)
        lineBytes += line.utf8.count
        while lines.count > LocalTrace.maximumEvents || lineBytes > LocalTrace.maximumReplyBytes {
            lineBytes -= lines.removeFirst().utf8.count
            truncated = true
        }
        writeToFile(line)
    }

    // MARK: Persistence (caller holds the lock)

    private func writeToFile(_ line: String) {
        guard let url = fileURL else { return }
        let path = url.path
        var info = stat()
        if lstat(path, &info) == 0 && info.st_size >= LocalTrace.rotateBytes {
            let previous = path + ".previous"
            _ = unlink(previous)
            _ = rename(path, previous)
        }
        let fd = open(path, O_RDWR | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC | O_EXLOCK | O_NONBLOCK, 0o600)
        guard fd >= 0 else { return }
        defer { close(fd) }
        // After a crash the next event must start on its own line. Keep all
        // complete records and never supply a missing terminator to the last.
        if interruptedWrite && !LocalTrace.discardIncompleteTail(fd) { return }
        interruptedWrite = !LocalTrace.writeAll(Array(line.utf8)) { pointer, count in
            write(fd, pointer, count)
        }
        if interruptedWrite { truncated = true }
    }

    static func writeAll(_ bytes: [UInt8], writeChunk: (UnsafeRawPointer, Int) -> Int) -> Bool {
        bytes.withUnsafeBytes { raw in
            var offset = 0
            while offset < raw.count {
                let count = writeChunk(raw.baseAddress!.advanced(by: offset), raw.count - offset)
                if count < 0 && errno == EINTR { continue }
                guard count > 0, count <= raw.count - offset else { return false }
                offset += count
            }
            return true
        }
    }

    private static func discardIncompleteTail(_ fd: Int32) -> Bool {
        var info = stat()
        guard fstat(fd, &info) == 0 else { return false }
        let size = Int(min(info.st_size, off_t(maximumLineBytes + 2)))
        guard size > 0 else { return true }
        let start = info.st_size - off_t(size)
        var bytes = [UInt8](repeating: 0, count: size)
        let count = bytes.withUnsafeMutableBytes { pread(fd, $0.baseAddress, $0.count, start) }
        guard count == size else { return false }
        let end = bytes.indices.last { $0 > 0 && bytes[$0] == 10 && bytes[$0 - 1] == 13 }
        guard end != nil || start == 0 else { return false }
        let keep = start + off_t((end ?? -1) + 1)
        guard keep != info.st_size else { return true }
        var current = stat()
        return fstat(fd, &current) == 0 && current.st_size == info.st_size && ftruncate(fd, keep) == 0
    }

    private func seedFromFile() {
        guard let url = fileURL else { return }
        var previous = stat()
        // The lines before a rotation are not read again.
        truncated = lstat(url.path + ".previous", &previous) == 0
        let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { return }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_size > 0 else { return }
        let size = Int(min(info.st_size, off_t(LocalTrace.maximumReplyBytes)))
        _ = lseek(fd, info.st_size - off_t(size), SEEK_SET)
        var buffer = [UInt8](repeating: 0, count: size)
        let count = buffer.withUnsafeMutableBytes { read(fd, $0.baseAddress, $0.count) }
        guard count > 0 else { return }
        let text = String(decoding: buffer[0..<count], as: UTF8.self)
        var records = text.components(separatedBy: "\r\n")
        // A terminated file has a final empty component. A nonempty one
        // might have lost even just the last byte of a CR LF.
        if !records.removeLast().isEmpty {
            truncated = true
            interruptedWrite = true
        }
        if Int(info.st_size) > size {
            if !records.isEmpty { records.removeFirst() }  // May start in the middle.
            truncated = true
        }
        var restored = records.filter { line in
            // Keep only lines this writer could have produced.
            !line.isEmpty && line.utf8.count <= LocalTrace.maximumLineBytes && line.contains(" area=") &&
                line.utf8.allSatisfy { $0 >= 0x20 && $0 < 0x7f }
        }
        if restored.count > LocalTrace.maximumEvents {
            restored.removeFirst(restored.count - LocalTrace.maximumEvents)
            truncated = true
        }
        lines = restored.map { NativeTraceVocabulary.withoutTrafficCounters($0) + "\r\n" }
        lineBytes = lines.reduce(0) { $0 + $1.utf8.count }
    }

    // MARK: Reading

    /// `session.trace` reply.
    func reply() -> JSONValue {
        lock.lock()
        defer { lock.unlock() }
        return .object([
            "log": .string(lines.joined()),
            "lastError": lastError.map { .string($0) } ?? .null,
            "lastOperation": lastOperation.map { .string($0) } ?? .null,
            "stage": lastStage.map { .string($0) } ?? .null,
            "truncated": .bool(truncated),
        ])
    }
}

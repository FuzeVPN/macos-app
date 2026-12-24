// SPDX-License-Identifier: MPL-2.0
//
// Native local trace of the extension, the macOS counterpart of the Windows
// broker files native_diagnostic.log, native_last_error.txt,
// native_last_operation.txt and native_stage.txt. Its words are those of
// NativeTraceVocabulary, which the application's reader shares, and numbers:
// an address, a key, a profile or a system error string can never be written.
//
// Lines use the Windows format so the Dart parser reads them unchanged:
//   YYYY-MM-DDTHH:MM:SS.mmmZ area=<id> event=<id>[ code=<id>][ key=value...]\r\n

import Darwin
import Foundation

final class LocalTrace {
    static let maximumReplyBytes = 64 * 1024
    static let maximumEvents = 128
    static let maximumLineBytes = 4096
    static let maximumIdentifier = 80
    private static let rotateBytes: off_t = 256 * 1024

    private let lock = NSLock()
    private var lines: [String] = []
    private var lineBytes = 0
    private var truncated = false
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
        let line = "\(formatter.string(from: Date())) \(body)\r\n"
        guard line.utf8.count <= LocalTrace.maximumLineBytes else { return }
        lock.lock()
        defer { lock.unlock() }
        if once, let last = lines.last, last.hasSuffix(" \(body)\r\n") { return }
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
        let fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return }
        defer { close(fd) }
        var bytes = Array(line.utf8)
        _ = bytes.withUnsafeMutableBytes { write(fd, $0.baseAddress, $0.count) }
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
        var restored = text.components(separatedBy: "\r\n").filter { line in
            // Keep only lines this writer could have produced.
            !line.isEmpty && line.utf8.count <= LocalTrace.maximumLineBytes && line.contains(" area=") &&
                line.utf8.allSatisfy { $0 >= 0x20 && $0 < 0x7f }
        }
        if Int(info.st_size) > size, !restored.isEmpty {
            restored.removeFirst()  // Probably cut in the middle.
            truncated = true
        }
        if restored.count > LocalTrace.maximumEvents {
            restored.removeFirst(restored.count - LocalTrace.maximumEvents)
            truncated = true
        }
        lines = restored.map { $0 + "\r\n" }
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

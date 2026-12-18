// SPDX-License-Identifier: MPL-2.0
//
// Native local trace of the extension, the macOS counterpart of the Windows
// broker files native_diagnostic.log, native_last_error.txt,
// native_last_operation.txt and native_stage.txt. Fixed vocabulary only:
// identifiers are restricted to [A-Za-z0-9_.-] and numeric fields, so an
// address, a key, a profile or a system error string can never be written.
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

    /// Broker stages written as area=broker (Windows WriteSafeStage).
    static let stages: Set<String> = [
        "broker_ready", "client_connected", "request_read", "client_authenticated",
        "request_decoded", "wireguard_dispatch", "wireguard_complete", "openvpn_dispatch",
        "openvpn_complete", "response_acknowledged", "shutdown_pending",
        "shutdown_unconfirmed", "shutdown_complete",
    ]

    /// Operations recorded as <op>_started|succeeded|failed (WriteSafeOperation).
    static let tracedOperations: Set<String> = [
        "wireguard.connect", "wireguard.prepareConnection", "wireguard.disconnect",
        "wireguard.prepareIdentityForAccount", "wireguard.recreateIdentityForAccount",
        "wireguard.resetIdentity", "openvpn.importAndConnect", "openvpn.prepareConnection",
        "openvpn.suspendForMigration", "openvpn.disconnect",
    ]

    /// Operations whose failure code is recorded (WriteSafeDiagnostic).
    static let diagnosedOperations: Set<String> = [
        "wireguard.connect", "wireguard.prepareConnection",
        "wireguard.prepareIdentityForAccount", "wireguard.recreateIdentityForAccount",
        "wireguard.resetIdentity", "openvpn.importAndConnect", "openvpn.prepareConnection",
        "openvpn.suspendForMigration",
    ]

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

    /// Broker events of the closed vocabulary (diagnostics_local.cpp Event).
    private static let brokerEvents: Set<String> = stages.union([
        "service_install_failed", "connection_failed", "request_write_failed",
        "response_unavailable", "response_ack_failed",
    ])

    private static let engineOperations = [
        "connect", "prepareConnection", "disconnect", "prepareIdentityForAccount",
        "recreateIdentityForAccount", "resetIdentity", "importAndConnect", "suspendForMigration",
    ]

    /// Whether `event` belongs to the contract's nativeTrace vocabulary for
    /// `area`; anything else is never written.
    static func isContractEvent(area: String, event: String) -> Bool {
        switch area {
        case "broker":
            return brokerEvents.contains(event)
        case "runtime":
            return event == "runtime_detection_failed" || event == "runtime_status_unavailable"
        case "wireguard", "openvpn":
            if event == "native_error" || event == "connection_attempt_snapshot" { return true }
            if area == "openvpn" && event == "cleanup_snapshot" { return true }
            if area == "wireguard" && event == "config_removal_failed" { return true }
            for operation in engineOperations {
                for suffix in ["started", "succeeded", "failed"] where event == "\(operation)_\(suffix)" {
                    return true
                }
            }
            return false
        default:
            return false
        }
    }

    private static func isErrorCode(_ code: String) -> Bool {
        guard !code.isEmpty, code.utf8.count <= maximumIdentifier else { return false }
        return code.utf8.allSatisfy { ($0 >= 0x61 && $0 <= 0x7a) || $0 == 0x5f }
    }

    // MARK: Recording

    /// One event. Invalid identifiers drop the event entirely.
    func record(area: String, event: String, code: String? = nil) {
        guard LocalTrace.isContractEvent(area: area, event: event) else { return }
        if let code = code, !LocalTrace.isIdentifier(code) { return }
        var text = "area=\(area) event=\(event)"
        if let code = code { text += " code=\(code)" }
        append(text)
    }

    /// One event with numeric or identifier fields (attempt snapshots).
    func record(area: String, event: String, fields: [(String, String)]) {
        guard LocalTrace.isContractEvent(area: area, event: event) else { return }
        var text = "area=\(area) event=\(event)"
        for (key, value) in fields {
            guard LocalTrace.isIdentifier(key), LocalTrace.isIdentifier(value) else { return }
            text += " \(key)=\(value)"
        }
        append(text)
    }

    /// Broker stage (area=broker).
    func stage(_ name: String) {
        guard LocalTrace.stages.contains(name) else { return }
        lock.lock()
        lastStage = name
        lock.unlock()
        record(area: "broker", event: name)
    }

    /// Operation state for the traced operations.
    func operation(_ method: String, state: String) {
        guard LocalTrace.tracedOperations.contains(method),
              ["started", "succeeded", "failed"].contains(state),
              let dot = method.firstIndex(of: ".") else { return }
        lock.lock()
        lastOperation = "\(method)=\(state)"
        lock.unlock()
        let area = String(method[method.startIndex..<dot])
        let name = String(method[method.index(after: dot)...])
        record(area: area, event: "\(name)_\(state)")
    }

    /// Failure code of a diagnosed operation.
    func diagnostic(_ method: String, code: String) {
        guard LocalTrace.diagnosedOperations.contains(method), LocalTrace.isErrorCode(code),
              let dot = method.firstIndex(of: ".") else { return }
        lock.lock()
        lastError = "\(method)=\(code)"
        lock.unlock()
        record(area: String(method[method.startIndex..<dot]), event: "native_error", code: code)
    }

    private func append(_ body: String) {
        let line = "\(formatter.string(from: Date())) \(body)\r\n"
        guard line.utf8.count <= LocalTrace.maximumLineBytes else { return }
        lock.lock()
        lines.append(line)
        lineBytes += line.utf8.count
        while lines.count > LocalTrace.maximumEvents || lineBytes > LocalTrace.maximumReplyBytes {
            lineBytes -= lines.removeFirst().utf8.count
            truncated = true
        }
        writeToFile(line)
        lock.unlock()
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

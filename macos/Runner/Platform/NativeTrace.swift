// SPDX-License-Identifier: MPL-2.0
//
// The sanitized native trace of `collectLocalDiagnostics`. The network
// extension writes its trace inside its own (root) container, which this
// process cannot read; the application asks the running session for its tail
// (`session.trace`) and keeps a private mirror,
// `~/Library/Application Support/FuzeVPN/native_diagnostic.log` (file 0600,
// directory 0700) in the application container. Reading the mirror never
// needs the extension, so a diagnostic still works when it is down; the
// application refreshes it before it stops a session (TunnelController).
//
// Parsing is a port of `ParseLine` / `SanitizeNativeDiagnosticTail`
// (Windows `diagnostics_local.cpp`): the closed vocabulary of the extension's
// writer (NativeTraceVocabulary), at most 64 KiB and 128 events, and no path
// for free text, paths or addresses into the export.

import Darwin
import Foundation

enum NativeTrace {
    static let maximumBytes = 64 * 1024
    static let maximumEvents = 128
    static let fileName = "native_diagnostic.log"

    static var directory: URL? {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?
            .appendingPathComponent("FuzeVPN", isDirectory: true)
    }

    // MARK: Fields (areas, events, codes and stages: NativeTraceVocabulary)

    private static let actions: Set<String> = [
        "none", "unknown", "command_other", "command_route_add", "command_route_delete",
        "command_address_set", "command_address_delete", "command_interface", "command_dns_set",
        "command_dns_add", "command_dns_delete", "command_dns_flush", "route_lookup", "route_create",
        "route_remove", "setup_actions", "postcondition_adapter", "postcondition_address",
        "postcondition_route", "postcondition_dns", "postcondition_read_adapter",
        "postcondition_read_routes", "postcondition_read_nrpt", "dns_manager_open", "dns_service_open",
        "dns_notify", "dns_gpo_notify",
    ]
    private static let coreEvents: Set<String> = [
        "none", "RESOLVE", "WAIT", "WAIT_PROXY", "CONNECTING", "GET_CONFIG",
        "ASSIGN_IP", "ADD_ROUTES", "CONNECTED", "RECONNECTING", "AUTH_PENDING", "DISCONNECTED",
        "PAUSE", "RESUME", "TRANSPORT_ERROR", "TUN_ERROR", "AUTH_FAILED", "CERT_VERIFY_FAIL",
        "TLS_ALERT_HANDSHAKE_FAILURE", "TUN_SETUP_FAILED", "TUN_IFACE_CREATE",
        "CONNECTION_TIMEOUT", "CLIENT_SETUP",
    ]
    private static let numericKeys: Set<String> = [
        "peer_ready", "send_attempts", "send_ok", "send_failed", "received",
        "reconnects", "command_failed", "success", "engine_connect_ms", "setup_commands_ms",
        "setup_validation_ms", "first_failed_code", "postcondition_failures", "address_expected",
        "address_matched", "address_tentative", "address_duplicate", "complete", "last_code",
        "failure_count", "pending_groups", "elapsed_ms", "budget_ms", "candidates",
        "candidate_index", "handshake", "service_start_ms", "handshake_wait_ms", "stop_ms",
        "stats_reads",
    ]

    /// Unsigned decimal, at most 10 digits and 0xffffffff.
    private static func number(_ value: Substring) -> Int64? {
        guard !value.isEmpty, value.utf8.count <= 10,
              value.utf8.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }),
              let number = UInt64(value), number <= 0xffff_ffff else { return nil }
        return Int64(number)
    }

    private static func isTimestamp(_ bytes: ArraySlice<UInt8>) -> Bool {
        guard bytes.count == 24 else { return false }
        for (offset, byte) in bytes.enumerated() {
            let separator: UInt8?
            switch offset {
            case 4, 7: separator = 0x2d  // -
            case 10: separator = 0x54  // T
            case 13, 16: separator = 0x3a  // :
            case 19: separator = 0x2e  // .
            case 23: separator = 0x5a  // Z
            default: separator = nil
            }
            if let separator = separator {
                if byte != separator { return false }
            } else if byte < 0x30 || byte > 0x39 {
                return false
            }
        }
        return true
    }

    static func parseLine(_ raw: ArraySlice<UInt8>) -> [String: Any]? {
        var line = raw
        if line.last == 0x0d { line = line.dropLast() }
        guard line.count <= 4096, line.count >= 25,
              isTimestamp(line.prefix(24)), line[line.startIndex + 24] == 0x20 else { return nil }
        var result: [String: Any] = [
            "timestamp": String(decoding: line.prefix(24), as: UTF8.self),
        ]
        let text = String(decoding: line.dropFirst(25), as: UTF8.self)
        var rest = Substring(text)
        while !rest.isEmpty {
            let token: Substring
            if let space = rest.firstIndex(of: " ") {
                token = rest[rest.startIndex..<space]
                rest = rest[rest.index(after: space)...]
            } else {
                token = rest
                rest = ""
            }
            guard let equal = token.firstIndex(of: "="), equal != token.startIndex,
                  token.index(after: equal) != token.endIndex else { return nil }
            let key = String(token[token.startIndex..<equal])
            let value = String(token[token.index(after: equal)...])
            if key.utf8.count > 40 || result[key] != nil { return nil }
            if key == "area" {
                guard NativeTraceVocabulary.areas.contains(value) else { return nil }
                result["area"] = value
            } else if key == "event" {
                // The closed area-specific vocabulary is checked once the
                // whole line is read.
                if value.utf8.count > 80 { return nil }
                result["event"] = value
            } else if key == "code" {
                if let numeric = number(Substring(value)) {
                    result["code"] = NSNumber(value: numeric)
                } else {
                    result["code"] = NativeTraceVocabulary.code(value)
                }
            } else if numericKeys.contains(key) {
                if let numeric = number(Substring(value)) { result[key] = NSNumber(value: numeric) }
            } else if key == "stage" {
                if NativeTraceVocabulary.isStage(value) { result["stage"] = value }
            } else if key == "first_error" || key == "last_error" || key == "failure_before_stop" {
                result[key] = NativeTraceVocabulary.code(value)
            } else if key == "first_failed_action" || key == "last_action" {
                result[key] = actions.contains(value) ? value : "unknown"
            } else if key == "last_event" {
                result["last_event"] = coreEvents.contains(value) ? value : "unknown"
            }
            // Unknown fields have no path into the export.
        }
        guard let area = result["area"] as? String, let event = result["event"] as? String,
              NativeTraceVocabulary.isEvent(area: area, event) else { return nil }
        return result
    }

    static func sanitizeTail(_ input: [UInt8], startsMidline: Bool,
                             after start: UInt64? = nil) -> [String: Any] {
        let end = DispatchTime.now().uptimeNanoseconds
        let user = String(getuid())
        var truncated = startsMidline
        var midline = startsMidline
        var discarded: Int64 = 0
        var events: [[String: Any]] = []
        var bytes = input[...]
        if !startsMidline, bytes.starts(with: truncationMark) {
            bytes = bytes.dropFirst(truncationMark.count)
            truncated = true
        }
        if bytes.count > maximumBytes {
            bytes = bytes.suffix(maximumBytes)
            midline = true
            truncated = true
        }
        if midline {
            if let newline = bytes.firstIndex(of: 0x0a) {
                bytes = bytes[bytes.index(after: newline)...]
            } else {
                bytes = bytes[bytes.endIndex...]
            }
            discarded += 1
        }
        while !bytes.isEmpty {
            // A partially written final record is never complete evidence.
            guard let newline = bytes.firstIndex(of: 0x0a) else {
                discarded += 1
                truncated = true
                break
            }
            let line = bytes[bytes.startIndex..<newline]
            bytes = bytes[bytes.index(after: newline)...]
            if let start = start, !NativeTraceClock.belongs(line, to: user, after: start, through: end) {
                discarded += 1
                continue
            }
            guard let event = parseLine(line) else {
                discarded += 1
                continue
            }
            if events.count == maximumEvents {
                events.removeFirst()
                truncated = true
                discarded += 1
            }
            events.append(event)
        }
        return [
            "status": "ok",
            "truncated": truncated,
            "discarded_lines": NSNumber(value: discarded),
            "events": events,
        ]
    }

    private static func failure(_ status: String) -> [String: Any] {
        ["status": status, "truncated": false, "discarded_lines": NSNumber(value: Int64(0)), "events": [Any]()]
    }

    private static let typeMask: mode_t = 0o170000
    private static let directoryType: mode_t = 0o040000
    private static let regularType: mode_t = 0o100000

    /// The `native_log` fragment, read from the mirror.
    static func readMirror(in directory: URL? = NativeTrace.directory, now: Date = Date(),
                           after start: UInt64? = nil) -> [String: Any] {
        guard let directory = directory else { return failure("unavailable") }
        var directoryInfo = stat()
        if lstat(directory.path, &directoryInfo) != 0 {
            return failure(errno == ENOENT ? "absent" : "read_failed")
        }
        // Never follow a redirection to another file.
        if (directoryInfo.st_mode & typeMask) != directoryType { return failure("rejected") }
        let path = directory.appendingPathComponent(fileName).path
        let file = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        if file < 0 {
            if errno == ENOENT { return failure("absent") }
            return failure(errno == ELOOP ? "rejected" : "read_failed")
        }
        defer { close(file) }
        var info = stat()
        guard fstat(file, &info) == 0 else { return failure("read_failed") }
        if (info.st_mode & typeMask) != regularType || info.st_uid != getuid() { return failure("rejected") }
        let length = Int64(info.st_size)
        let count = Int(min(length, Int64(maximumBytes)))
        var bytes = [UInt8](repeating: 0, count: count)
        var offset = 0
        while offset < count {
            let received = bytes.withUnsafeMutableBytes { raw in
                pread(file, raw.baseAddress!.advanced(by: offset), count - offset,
                      off_t(length - Int64(count) + Int64(offset)))
            }
            if received < 0 && errno == EINTR { continue }
            if received < 0 { return failure("read_failed") }
            if received == 0 { break }
            offset += received
        }
        bytes.removeSubrange(offset..<bytes.count)
        defer { DiagnosticsModel.clear(&bytes) }
        var log = sanitizeTail(bytes, startsMidline: length > Int64(count), after: start)
        // The descriptor's timestamp belongs to the bytes just read, even
        // when a concurrent refresh has already replaced their path.
        let modified = TimeInterval(info.st_mtimespec.tv_sec) +
            TimeInterval(info.st_mtimespec.tv_nsec) / 1_000_000_000
        let age = (now.timeIntervalSince1970 - modified) * 1000
        if age >= 0, age <= 9_007_199_254_740_991 {
            log["age_ms"] = NSNumber(value: Int64(age))
        }
        return log
    }

    // MARK: Mirror

    enum Refresh: String {
        case updated
        case noSession = "no_session"
        case timeout
        case requestFailed = "request_failed"
        case invalidReply = "invalid_reply"
        case writeFailed = "write_failed"
    }

    /// Keep a readable older mirror on a failed refresh, explicitly marked
    /// as cached. The state's two parts distinguish IPC from file failures.
    static func observation(_ mirror: [String: Any], after refresh: Refresh) -> [String: Any] {
        var log = mirror
        let readable = mirror["status"] as? String == "ok"
        log["refresh"] = refresh.rawValue
        log["origin"] = readable ? (refresh == .updated ? "live" : "cache") : "none"
        return log
    }

    /// One write at a time: they share a temporary file.
    private static let mirrorQueue = DispatchQueue(label: "com.fuzevpn.native-trace", qos: .userInitiated)

    /// Text of a `session.trace` reply: a String, or an object carrying it in
    /// `log` (or `text`).
    static func traceText(_ reply: JSONValue) -> String? {
        if let text = reply.stringValue { return text }
        return reply["log"]?.stringValue ?? reply["text"]?.stringValue
    }

    /// First line of a mirror that lacks older events: the extension had
    /// dropped them, or they did not fit.
    private static let truncationMark = Array("truncated\r\n".utf8)

    /// The mirror of a trace: its last whole lines, at most 64 KiB with the
    /// mark of a truncated one.
    static func mirrorContent(_ text: String, truncated: Bool) -> [UInt8] {
        // A running extension may still be an older build.
        let lines = Array(NativeTraceVocabulary.withoutTrafficCounters(text).utf8)
        let maximum = maximumBytes - truncationMark.count
        guard lines.count > maximum else { return truncated ? truncationMark + lines : lines }
        let tail = lines.suffix(maximum)
        guard let newline = tail.firstIndex(of: 0x0a) else { return truncationMark }
        return truncationMark + tail[tail.index(after: newline)...]
    }

    /// Replaces the mirror, atomically.
    @discardableResult
    static func writeMirror(_ content: [UInt8]) -> Bool {
        guard let directory = directory else { return false }
        if mkdir(directory.path, 0o700) != 0 && errno != EEXIST { return false }
        var directoryInfo = stat()
        guard lstat(directory.path, &directoryInfo) == 0,
              (directoryInfo.st_mode & typeMask) == directoryType,
              directoryInfo.st_uid == getuid() else { return false }
        var bytes = content
        defer { DiagnosticsModel.clear(&bytes) }
        let target = directory.appendingPathComponent(fileName).path
        let temporary = directory.appendingPathComponent(".\(fileName).\(getpid()).tmp").path
        _ = unlink(temporary)
        let file = open(temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        if file < 0 { return false }
        var offset = 0
        var complete = true
        while offset < bytes.count {
            let written = bytes.withUnsafeBytes { raw in
                write(file, raw.baseAddress!.advanced(by: offset), raw.count - offset)
            }
            if written < 0 && errno == EINTR { continue }
            if written <= 0 { complete = false; break }
            offset += written
        }
        complete = complete && fchmod(file, 0o600) == 0 && fsync(file) == 0
        close(file)
        guard complete, rename(temporary, target) == 0 else {
            _ = unlink(temporary)
            return false
        }
        return true
    }

    /// Asks the running session for its trace and refreshes the mirror. Never
    /// starts a session. Completes on the main queue.
    static func refreshMirror(timeout: TimeInterval = 1.5, completion: (() -> Void)? = nil) {
        refreshForDiagnostic(timeout: timeout) { _ in completion?() }
    }

    static func storeReply(_ reply: Result<JSONValue, TunnelError>, write: ([UInt8]) -> Bool) -> Refresh {
        switch reply {
        case .failure(let error):
            return error.code == "broker_response_timeout" ? .timeout : .requestFailed
        case .success(let value):
            guard let text = traceText(value) else { return .invalidReply }
            let truncated = value["truncated"]?.boolValue ?? false
            return write(mirrorContent(text, truncated: truncated)) ? .updated : .writeFailed
        }
    }

    static func refreshForDiagnostic(timeout: TimeInterval, completion: @escaping (Refresh) -> Void) {
        guard TunnelController.shared.isSessionRunning else {
            DispatchQueue.main.async { completion(.noSession) }
            return
        }
        TunnelController.shared.send(
            method: TunnelMethod.sessionTrace,
            args: .object(["max_bytes": .int(Int64(maximumBytes))]),
            secret: nil,
            timeout: timeout
        ) { result in
            mirrorQueue.async {
                let refresh = storeReply(result, write: writeMirror)
                DispatchQueue.main.async { completion(refresh) }
            }
        }
    }
}

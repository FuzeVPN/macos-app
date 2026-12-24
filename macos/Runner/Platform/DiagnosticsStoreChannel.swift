// SPDX-License-Identifier: MPL-2.0
//
// `fuzevpn/diagnostics_store`: the pending diagnostic report queue. Port of
// the channel half of the Windows `diagnostics_store.cpp`: same arguments,
// same synchronous session fence, same busy limit, same error mapping
// (`ChannelError`) with `{reason: <internal code>}` details. Jobs run in order
// on one serial queue; each holds the cross-process queue lock for one
// read-modify-write of the encrypted file.

import FlutterMacOS
import Foundation

/// Generation and revision of the bound Dart session. Read by the worker
/// (`current`), changed on the main thread.
final class DiagnosticsSessionFence {
    private let lock = NSLock()
    private var generationValue: Int64 = -1
    private var revisionValue: UInt64 = 0

    var generation: Int64 {
        lock.lock()
        defer { lock.unlock() }
        return generationValue
    }

    var revision: UInt64 {
        lock.lock()
        defer { lock.unlock() }
        return revisionValue
    }

    func bind(_ next: Int64) {
        lock.lock()
        defer { lock.unlock() }
        guard next >= 0, next > generationValue else { return }
        generationValue = next
        revisionValue &+= 1
    }

    func invalidate() {
        lock.lock()
        defer { lock.unlock() }
        revisionValue &+= 1
    }

    func matches(_ generation: Int64, _ revision: UInt64) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return generation == generationValue && revision == revisionValue
    }
}

final class DiagnosticsStoreChannel {
    static let name = "fuzevpn/diagnostics_store"
    private(set) static var shared: DiagnosticsStoreChannel?

    private struct Job {
        var method: String
        var account: [UInt8] = []
        var previousAccount: [UInt8] = []
        var id = ""
        var terminal = ""
        var generation: Int64 = -1
        var revision: UInt64 = 0
        var flag = false
        var timestamp: Int64 = 0
        var accountRetryAfter: Int64 = 0
        var report = DiagnosticReport()

        var isClearing: Bool { method == "clear" || (method == "bindSession" && flag) }
    }

    private let channel: FlutterMethodChannel
    private let queue = DispatchQueue(label: "com.fuzevpn.diagnostics-store")
    private let store = DiagnosticsFileStore()
    private let fence = DiagnosticsSessionFence()
    private var account: [UInt8] = []  // Main thread only; jobs capture theirs.
    private var pending = 0  // Main thread only: channel calls not yet answered.
    private let queuedLock = NSLock()
    private var queued = 0  // Jobs waiting for the worker, maintenance included.
    private var idleTimer: DispatchSourceTimer?

    static func register(with messenger: FlutterBinaryMessenger) {
        shared = DiagnosticsStoreChannel(messenger: messenger)
    }

    private init(messenger: FlutterBinaryMessenger) {
        channel = FlutterMethodChannel(
            name: Self.name, binaryMessenger: messenger,
            codec: FlutterStandardMethodCodec.sharedInstance())
        channel.setMethodCallHandler { [weak self] call, result in
            self?.submit(call, result: result)
        }
    }

    /// Purges, now and each idle minute, from the first session of an account
    /// on: expired payloads never outlive retention by more than a minute
    /// while the interface runs. Without a session there is no report: macOS
    /// binds none as long as reports are not sent
    /// (PlatformFeatures.diagnosticReports).
    private func startMaintenance() {
        guard idleTimer == nil else { return }
        let timer = DispatchSource.makeTimerSource(queue: .main)
        timer.schedule(deadline: .now() + 60, repeating: 60, leeway: .seconds(5))
        timer.setEventHandler { [weak self] in
            guard let self = self, self.pending == 0, self.queuedCount == 0 else { return }
            self.purgeExpired()
        }
        timer.resume()
        idleTimer = timer
        purgeExpired()
    }

    private var queuedCount: Int {
        queuedLock.lock()
        defer { queuedLock.unlock() }
        return queued
    }

    private func adjustQueued(_ delta: Int) {
        queuedLock.lock()
        queued += delta
        queuedLock.unlock()
    }

    /// Drops expired reports (network change, wake, idle), once a session was
    /// bound. Skipped when the worker is already saturated.
    func purgeExpired() {
        guard idleTimer != nil, queuedCount < 8 else { return }
        enqueue(Job(method: "purge"), reply: nil)
    }

    private static func fail(_ result: FlutterResult, _ code: String) {
        result(FlutterError(code: code, message: nil, details: nil))
    }

    /// Number(args, key, optional) of the Windows channel.
    private static func number(_ args: [String: Any], _ key: String, optional: Bool = false) -> Int64? {
        let value = args[key]
        if StandardValue.isNull(value) { return optional ? 0 : nil }
        return StandardValue.integer(value)
    }

    /// Boolean(args, key, fallback) of the Windows channel.
    private static func boolean(_ args: [String: Any], _ key: String, fallback: Bool = false) -> Bool? {
        let value = args[key]
        if StandardValue.isNull(value) { return fallback }
        return StandardValue.bool(value)
    }

    private func submit(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        guard let args = call.arguments as? [String: Any],
              let generation = Self.number(args, "generation"), generation >= 0 else {
            Self.fail(result, "invalid_argument")
            return
        }
        var job = Job(method: call.method)
        job.generation = generation
        let bind = job.method == "bindSession"
        let clear = job.method == "clear"
        let current = fence.generation
        if bind ? generation <= current : generation != current {
            Self.fail(result, "diagnostics_stale_session")
            return
        }
        if pending >= 4 && !bind && !clear {
            Self.fail(result, "diagnostics_busy")
            return
        }
        if bind {
            let value = args["account_id"]
            if !StandardValue.isNull(value) {
                guard let name = StandardValue.string(value),
                      DiagnosticsModel.isValidAccount(Array(name.utf8)) else {
                    Self.fail(result, "invalid_argument")
                    return
                }
                job.account = Array(name.utf8)
            }
            guard let purgePrevious = Self.boolean(args, "purge_previous") else {
                Self.fail(result, "invalid_argument")
                return
            }
            job.flag = purgePrevious
            job.previousAccount = account
            account = job.account
            fence.bind(generation)
            job.revision = fence.revision
            if !account.isEmpty { startMaintenance() }
        } else {
            job.account = account
            if job.account.isEmpty {
                Self.fail(result, "diagnostics_stale_session")
                return
            }
            job.revision = fence.revision
            switch job.method {
            case "clear":
                guard let revoke = Self.boolean(args, "revoke_consent", fallback: true) else {
                    Self.fail(result, "invalid_argument")
                    return
                }
                job.flag = revoke
                fence.invalidate()
                job.revision = fence.revision
            case "setConsent":
                guard let enabled = Self.boolean(args, "enabled"),
                      let notice = Self.number(args, "notice_version"), notice == 1 else {
                    Self.fail(result, "invalid_argument")
                    return
                }
                job.flag = enabled
            case "enqueue":
                guard let id = StandardValue.string(args["report_id"]), DiagnosticsModel.isValidReportId(id),
                      let body = StandardValue.bytes(args["body"]), !body.isEmpty,
                      body.count <= DiagnosticsLimits.maximumReportBytes,
                      let createdAt = Self.number(args, "created_at"),
                      let expiresAt = Self.number(args, "expires_at"),
                      let manual = Self.boolean(args, "manual", fallback: true) else {
                    Self.fail(result, "invalid_argument")
                    return
                }
                job.report.id = id
                job.report.body = [UInt8](body)
                job.report.createdAt = createdAt
                job.report.expiresAt = expiresAt
                job.report.manual = manual
            case "markAttempt", "updateReport", "remove":
                guard let id = StandardValue.string(args["report_id"]), DiagnosticsModel.isValidReportId(id) else {
                    Self.fail(result, "invalid_argument")
                    return
                }
                job.id = id
                if job.method == "markAttempt" {
                    // `at` is ignored: the attempt is stamped with this clock.
                    guard let automatic = Self.boolean(args, "automatic") else {
                        Self.fail(result, "invalid_argument")
                        return
                    }
                    job.flag = automatic
                } else if job.method == "updateReport" {
                    guard let next = Self.number(args, "next_attempt_at", optional: true),
                          let retryAfter = Self.number(args, "account_retry_after", optional: true),
                          let paused = Self.boolean(args, "paused_for_auth") else {
                        Self.fail(result, "invalid_argument")
                        return
                    }
                    job.timestamp = next
                    job.accountRetryAfter = retryAfter
                    job.flag = paused
                    let terminal = args["terminal_code"]
                    if !StandardValue.isNull(terminal) {
                        guard let code = StandardValue.string(terminal), DiagnosticsModel.isValidCode(code) else {
                            Self.fail(result, "invalid_argument")
                            return
                        }
                        job.terminal = code
                    }
                }
            case "readState":
                break
            default:
                result(FlutterMethodNotImplemented)
                return
            }
        }
        pending += 1
        enqueue(job, reply: result)
    }

    private func enqueue(_ job: Job, reply: FlutterResult?) {
        adjustQueued(1)
        queue.async { [weak self] in
            guard let self = self else { return }
            self.adjustQueued(-1)
            var work = job
            var value: Any?
            let error = self.execute(&work, value: &value)
            DiagnosticsModel.clear(&work.report.body)
            guard let reply = reply else { return }
            let generation = work.generation
            let revision = work.revision
            let cancellation = work.isClearing
            DispatchQueue.main.async {
                self.pending -= 1
                var outcome = error
                if !cancellation && !self.fence.matches(generation, revision) {
                    outcome = "operation_cancelled"
                }
                if outcome.isEmpty {
                    reply(value ?? NSNull())
                } else {
                    reply(FlutterError(code: Self.channelError(outcome), message: "",
                                       details: ["reason": outcome]))
                }
            }
        }
    }

    /// `ChannelError` of the Windows channel.
    static func channelError(_ error: String) -> String {
        if error.hasPrefix("storage_") { return "diagnostics_storage_failed" }
        if error == "operation_cancelled" { return "diagnostics_stale_session" }
        if error.hasPrefix("diagnostic_") { return "diagnostics_" + String(error.dropFirst("diagnostic_".count)) }
        return error
    }

    private func isCurrent(_ job: Job) -> Bool {
        fence.matches(job.generation, job.revision)
    }

    /// Worker side of one job; the returned internal code is "" on success.
    private func execute(_ job: inout Job, value: inout Any?) -> String {
        let clearing = job.isClearing
        if job.method != "purge" && !clearing && !isCurrent(job) { return "operation_cancelled" }
        let lock = DiagnosticsQueueLock()
        if let error = lock.acquire(store) { return error }
        if job.method == "purge" { return store.purgeExpired(now: DiagnosticsModel.nowMs()) }

        var state = DiagnosticState()
        defer { DiagnosticsModel.wipe(&state) }
        var error = store.load(&state)
        if !error.isEmpty {
            // Explicit erasure may recover an unreadable encrypted queue, but
            // normal reads never reinterpret corruption as "no consent".
            if clearing && (error == "storage_corrupt" || error == "storage_decryption_failed") {
                return store.erase()
            }
            return error
        }
        let now = DiagnosticsModel.nowMs()
        var changed = DiagnosticsModel.purge(&state, now: now)
        if clearing {
            let owner = job.method == "clear" ? job.account : job.previousAccount
            if !state.account.isEmpty && (job.method == "bindSession" || state.account == owner) {
                for index in state.reports.indices { DiagnosticsModel.clear(&state.reports[index].body) }
                state.reports.removeAll()
                if job.method == "bindSession" || job.flag { state.automaticConsent = false }
                error = store.save(state, current: { true })
                if !error.isEmpty { return error }
            }
            if !isCurrent(job) { return "operation_cancelled" }
        }
        if !isCurrent(job) { return "operation_cancelled" }
        if job.method == "bindSession" {
            if job.account.isEmpty { return "" }
            if state.account != job.account {
                DiagnosticsModel.wipe(&state)
                state.account = job.account
                state.lastSeen = now
                changed = true
            }
        } else {
            if state.account.isEmpty {
                state.account = job.account
                state.lastSeen = now
            }
            if state.account != job.account { return "operation_cancelled" }
            switch job.method {
            case "setConsent":
                state.automaticConsent = job.flag
                if !job.flag {
                    for index in state.reports.indices where !state.reports[index].manual {
                        DiagnosticsModel.clear(&state.reports[index].body)
                    }
                    state.reports.removeAll { !$0.manual }
                }
                changed = true
            case "enqueue":
                error = DiagnosticsModel.enqueue(&state, job.report, now: now)
                changed = error.isEmpty || changed
            case "markAttempt":
                error = DiagnosticsModel.markAttempt(&state, id: job.id, automatic: job.flag, now: now)
                changed = error.isEmpty || changed
            case "updateReport":
                error = DiagnosticsModel.updateReport(
                    &state, id: job.id, next: job.timestamp, paused: job.flag,
                    terminal: job.terminal, accountRetryAfter: job.accountRetryAfter)
                changed = error.isEmpty || changed
            case "remove":
                for index in state.reports.indices where state.reports[index].id == job.id {
                    DiagnosticsModel.clear(&state.reports[index].body)
                }
                state.reports.removeAll { $0.id == job.id }
                changed = true
            default:
                break
            }
        }
        if changed {
            let snapshot = job
            let saved = store.save(state, current: { self.isCurrent(snapshot) })
            if !saved.isEmpty { return saved }
        }
        if error.isEmpty && job.method == "readState" { value = Self.stateValue(state) }
        return error
    }

    /// 0 means "none" in the model and null on the channel.
    private static func optionalTime(_ value: Int64) -> Any {
        if value != 0 { return NSNumber(value: value) }
        return NSNull()
    }

    private static func stateValue(_ state: DiagnosticState) -> [String: Any] {
        let reports: [[String: Any]] = state.reports.map { report in
            [
                "report_id": report.id,
                "body": FlutterStandardTypedData(bytes: Data(report.body)),
                "created_at": NSNumber(value: report.createdAt),
                "expires_at": NSNumber(value: report.expiresAt),
                "manual": report.manual,
                "attempts": NSNumber(value: Int32(clamping: report.attempts)),
                "automatic_attempts": NSNumber(value: Int32(clamping: report.automaticAttempts)),
                "next_attempt_at": optionalTime(report.nextAttemptAt),
                "paused_for_auth": report.pausedForAuth,
                "terminal_code": report.terminalCode.isEmpty ? NSNull() as Any : report.terminalCode as Any,
            ]
        }
        let rates: [[String: Any]] = state.rateAttempts.map {
            ["at": NSNumber(value: $0.at), "automatic": $0.automatic]
        }
        return [
            "automatic_consent": state.automaticConsent,
            "notice_version": NSNumber(value: Int32(clamping: state.noticeVersion)),
            "retry_after_until": optionalTime(state.retryAfterUntil),
            "reports": reports,
            "rate_attempts": rates,
        ]
    }
}

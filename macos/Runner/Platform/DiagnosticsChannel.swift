// SPDX-License-Identifier: MPL-2.0
//
// `com.fuzevpn/diagnostics`: bounded, read-only observations for the
// diagnostics page. Same contract as the Windows `diagnostics_snapshot.cpp` /
// `diagnostics_local.cpp`: `collectLocalDiagnostics` answers a positive
// collection id with `collection_pending` until the passive collection is
// done, then once with the result (kept 4 s); `collectSnapshot` encodes an
// absent runtime locally and otherwise asks the running session
// (`session.snapshot`), caching the reply 8 s for one consumer. Nothing here
// starts, repairs or reconfigures the VPN. `copyDiagnostic`, macOS only, puts
// the document on the clipboard of this Mac.

import AppKit
import FlutterMacOS
import Foundation
import NetworkExtension

/// One passive worker at a time; a result is consumable once and only by the
/// request key that started it (`AsyncSnapshot` on Windows). Main thread.
final class PassiveCollector<Value> {
    private var working = false
    private var generation: UInt64 = 0
    private var completedKey: String?
    private var completed: Value?
    private let work: (String, @escaping (Value) -> Void) -> Void

    init(_ work: @escaping (String, @escaping (Value) -> Void) -> Void) {
        self.work = work
    }

    func poll(_ key: String) -> Value? {
        if let value = completed {
            let matches = completedKey == key
            completed = nil
            completedKey = nil
            if matches { return value }
        }
        if !working {
            working = true
            let started = generation
            work(key) { [weak self] value in
                DispatchQueue.main.async {
                    guard let self = self else { return }
                    self.working = false
                    if started == self.generation {
                        self.completedKey = key
                        self.completed = value
                    }
                }
            }
        }
        return nil
    }

    func invalidate() {
        generation &+= 1
        completed = nil
        completedKey = nil
    }
}

final class DiagnosticsChannel {
    static let name = "com.fuzevpn/diagnostics"
    private static var instance: DiagnosticsChannel?

    private struct Timed {
        let started: TimeInterval
        let value: [String: Any]
    }

    private let channel: FlutterMethodChannel
    private let local: PassiveCollector<Timed>
    private let snapshot: PassiveCollector<Timed>
    private var snapshotSession: TunnelController.DiagnosticSession?
    // Accessed only from the main thread. Capture before dispatching work.
    private static var traceStart: UInt64 = 0

    static func register(with messenger: FlutterBinaryMessenger) {
        instance = DiagnosticsChannel(messenger: messenger)
    }

    private static var uptime: TimeInterval { ProcessInfo.processInfo.systemUptime }

    private init(messenger: FlutterBinaryMessenger) {
        Self.traceStart = DispatchTime.now().uptimeNanoseconds
        local = PassiveCollector { _, done in
            let started = DiagnosticsChannel.uptime
            DiagnosticsChannel.collectLocal { value in done(Timed(started: started, value: value)) }
        }
        snapshot = PassiveCollector { _, done in
            let started = DiagnosticsChannel.uptime
            DiagnosticsChannel.collectSession { value in done(Timed(started: started, value: value)) }
        }
        channel = FlutterMethodChannel(
            name: Self.name, binaryMessenger: messenger,
            codec: FlutterStandardMethodCodec.sharedInstance())
        channel.setMethodCallHandler { [weak self] call, result in
            self?.handle(call, result: result)
        }
    }

    private func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        switch call.method {
        case "beginDiagnosticSession":
            Self.traceStart = DispatchTime.now().uptimeNanoseconds
            local.invalidate()
            snapshot.invalidate()
            snapshotSession = nil
            result(true)
        case "collectLocalDiagnostics":
            guard let id = StandardValue.integer(call.arguments), id > 0, id <= Int64(Int32.max) else {
                result(FlutterError(code: "invalid_argument",
                                    message: "Expected a positive local collection id.", details: nil))
                return
            }
            // The cache is process-local and keyed by the collection only.
            if let done = local.poll(String(id)), Self.uptime - done.started < 4 {
                result(done.value)
            } else {
                result(["schema_version": NSNumber(value: Int64(1)), "collection_pending": true] as [String: Any])
            }
        case "collectSnapshot":
            collectSnapshot(result: result)
        case "copyDiagnostic":
            guard let text = call.arguments as? String, !text.isEmpty else {
                result(FlutterError(code: "invalid_argument",
                                    message: "Expected the text of the diagnostic.", details: nil))
                return
            }
            if Self.copy(text, to: .general) {
                result(nil)
            } else {
                result(FlutterError(code: "native_operation_failed",
                                    message: "The clipboard refused the diagnostic.", details: nil))
            }
        default:
            result(FlutterMethodNotImplemented)
        }
    }

    /// An ordinary copy reaches the other devices of the Apple account through
    /// Universal Clipboard; this one stays on the Mac.
    static func copy(_ text: String, to pasteboard: NSPasteboard) -> Bool {
        _ = pasteboard.prepareForNewContents(with: .currentHostOnly)
        return pasteboard.setString(text, forType: .string)
    }

    // MARK: collectSnapshot

    private static let pendingSnapshot: [String: Any] = [
        "runtime": ["presence": "present", "cleanup_eligible": false, "protocol": "unknown",
                    "collection_pending": true] as [String: Any],
        "snapshot": [String: Any](),
        "checks": [Any](),
    ]

    private func collectSnapshot(result: @escaping FlutterResult) {
        let session = TunnelController.shared.diagnosticSession
        if snapshotSession != session {
            snapshot.invalidate()
            snapshotSession = session
        }
        guard session != nil else {
            Self.encodeWithoutSession(result: result)
            return
        }
        guard let done = snapshot.poll("session") else {
            result(Self.pendingSnapshot)
            return
        }
        let age = Self.uptime - done.started
        guard age <= 8 else {
            // Stale: start a new passive read and keep Dart polling.
            snapshot.invalidate()
            _ = snapshot.poll("session")
            result(Self.pendingSnapshot)
            return
        }
        var value = done.value
        // Every live check carries a conservative age from collection start.
        if let checks = value["checks"] as? [[String: Any]] {
            let ageMs = NSNumber(value: Int64(age * 1000))
            value["checks"] = checks.map { check -> [String: Any] in
                var tagged = check
                tagged["age_ms"] = ageMs
                return tagged
            }
        }
        result(value)
    }

    private static func check(_ id: String, _ outcome: String) -> [String: Any] {
        ["id": id, "result": outcome]
    }

    /// No session (the runtime is the extension process, alive only with a
    /// session): `EncodeSnapshot` of an absent or unknown runtime.
    private static func encodeWithoutSession(result: @escaping FlutterResult) {
        TunnelManagerProbe.observe(timeout: 2.5) { observation in
            let presence: String
            if let observation = observation, !(observation.status.map(TunnelManagerProbe.isEngaged) ?? false) {
                presence = "absent"
            } else {
                // Load failed, or the system reports a session the controller
                // has not seen yet: nothing is known.
                presence = "unknown"
            }
            let outcome = presence == "absent" ? "skipped" : "unknown"
            let encoded: [String: Any] = [
                "runtime": ["presence": presence, "cleanup_eligible": false, "protocol": "unknown",
                            "collection_pending": false] as [String: Any],
                "snapshot": [String: Any](),
                "checks": [
                    Self.check("service_availability", outcome),
                    Self.check("tunnel_connection", outcome),
                    Self.check("kill_switch", outcome),
                ],
            ]
            result(encoded)
        }
    }

    /// Keys of the `snapshot` fragment the report validator accepts; any
    /// other key would reject the whole fragment.
    private static let snapshotKeys: Set<String> = [
        "phase", "ip_families", "kill_switch_requested", "kill_switch_verified",
        "traffic_blocked", "handshake_age_ms",
        "connection_duration_ms", "freshness_ms", "bytes_sent", "bytes_received",
        "reconnect_count", "recovery_state", "certificate_state", "cleanup_state",
    ]

    private static let checkKeys: Set<String> = ["id", "result", "code", "duration_ms"]
    private static let environmentKeys: Set<String> = [
        "architecture", "os_family", "os_major", "network_type", "windows_build",
        "installation_mode", "engine_version", "driver_version",
    ]
    private static let protocols: Set<String> = ["unknown", "wireguard", "openvpn"]

    /// `session.snapshot` through the running session (6 s, inside Dart's
    /// 8 s budget).
    private static func collectSession(_ done: @escaping ([String: Any]) -> Void) {
        let session = TunnelController.shared.diagnosticSession
        let requester = JSONValue.object(["diagnosticUser": .string(AutomaticResume.currentUser)])
        TunnelController.shared.send(method: TunnelMethod.sessionSnapshot, args: nil, secret: requester,
                                     timeout: 6) { reply in
            guard session == TunnelController.shared.diagnosticSession else {
                done(Self.encodeSession(.failure(TunnelError("broker_unavailable")), ruleArmed: false))
                return
            }
            done(Self.encodeObservedSession(reply, ruleArmed: TunnelController.shared.hasArmedRule,
                                            savedOther: session?.ownedByAnotherUser))
        }
    }

    /// A prepare can save a new configuration without replacing the engine.
    /// Only the current provider knows whose engine produced these counters.
    /// Older providers lack this comparison and cannot establish ownership.
    static func encodeObservedSession(_ reply: Result<JSONValue, TunnelError>, ruleArmed: Bool,
                                      savedOther: Bool?) -> [String: Any] {
        var other: Bool?
        if case .success(let value) = reply, let live = value["otherDesktop"]?.boolValue,
           live || savedOther == false {
            other = live
        }
        return encodeSession(reply, ruleArmed: ruleArmed, ownedByAnotherUser: other)
    }

    /// `EncodeSnapshot` of a present runtime from the extension's reply. The
    /// reply is either the Windows shape (`runtime`, `snapshot`, `checks`,
    /// optional `environment`) or a flat engine fragment (`protocol`,
    /// snapshot fields and `checks` at the top level). Unknown keys are
    /// dropped here; Dart validates the values that remain. The extension
    /// sees the routing of the kill switch only: without the on-demand rule
    /// (`ruleArmed`), nothing blocks nor restarts a session that ends.
    static func encodeSession(_ reply: Result<JSONValue, TunnelError>, ruleArmed: Bool,
                              ownedByAnotherUser: Bool? = nil) -> [String: Any] {
        var runtime: [String: Any] = ["presence": "present", "cleanup_eligible": false,
                                      "protocol": "unknown", "collection_pending": false]
        var snapshot: [String: Any] = [:]
        if let other = ownedByAnotherUser {
            runtime["owned_by_another_user"] = other
            snapshot["owned_by_another_user"] = other
        }
        guard case .success(let value) = reply, let object = value.objectValue else {
            return [
                "runtime": runtime,
                "snapshot": snapshot,
                "checks": [
                    check("service_availability", "unknown"),
                    check("tunnel_connection", "unknown"),
                    check("kill_switch", "unknown"),
                ],
            ]
        }
        let runtimeSource = object["runtime"]?.objectValue ?? object
        if let text = runtimeSource["protocol"]?.stringValue, protocols.contains(text) {
            runtime["protocol"] = text
        }
        if ownedByAnotherUser == false, let eligible = runtimeSource["cleanup_eligible"]?.boolValue {
            runtime["cleanup_eligible"] = eligible
        }

        let snapshotSource = object["snapshot"]?.objectValue ?? object
        for (key, item) in snapshotSource where snapshotKeys.contains(key) {
            // Report the shared tunnel's status, but include traffic totals
            // only when the session is known to belong to this desktop.
            if ownedByAnotherUser != false && (key == "bytes_sent" || key == "bytes_received") { continue }
            snapshot[key] = item.anyValue
        }
        // A v1 provider may still be running after an update. Its booleans
        // alone cannot establish that macOS accepted the current plan.
        let acknowledged = object["planAcknowledged"]?.boolValue == true
        let requested = snapshotSource["kill_switch_requested"]?.boolValue == true
        let ruleMissing = requested && !ruleArmed
        let verified = acknowledged && requested && ruleArmed &&
            snapshotSource["kill_switch_verified"]?.boolValue == true
        if requested || snapshotSource["kill_switch_verified"] != nil {
            snapshot["kill_switch_verified"] = verified
        }
        if !acknowledged || (!verified && snapshotSource["traffic_blocked"]?.boolValue == true) {
            snapshot.removeValue(forKey: "traffic_blocked")
        }

        var checks: [[String: Any]] = []
        var seen = Set<String>()
        for item in object["checks"]?.arrayValue ?? [] {
            guard checks.count < 61, let entry = item.objectValue,
                  let id = entry["id"]?.stringValue, entry["result"]?.stringValue != nil,
                  !seen.contains(id) else { continue }
            seen.insert(id)
            var kept: [String: Any] = [:]
            for (key, field) in entry where checkKeys.contains(key) { kept[key] = field.anyValue }
            if ruleMissing && id == "kill_switch" {
                kept["result"] = "failed"
            } else if entry["result"]?.stringValue == "passed" &&
                ((id == "kill_switch" && !verified) || (id == "tunnel_configuration" && !acknowledged)) {
                kept["result"] = "unknown"
            }
            checks.append(kept)
        }
        // The extension answered: the runtime is available. Checks it did
        // not report were not observed.
        var leading: [[String: Any]] = []
        if !seen.contains("service_availability") { leading.append(check("service_availability", "passed")) }
        if !seen.contains("kill_switch") { leading.append(check("kill_switch", "unknown")) }
        if !seen.contains("tunnel_connection") { leading.append(check("tunnel_connection", "unknown")) }

        var result: [String: Any] = [
            "runtime": runtime,
            "snapshot": snapshot,
            "checks": leading + checks,
        ]
        if let source = object["environment"]?.objectValue {
            let environment = source.filter { environmentKeys.contains($0.key) }
            if !environment.isEmpty { result["environment"] = JSONValue.object(environment).anyValue }
        }
        return result
    }

    // MARK: collectLocalDiagnostics

    /// Main thread.
    private static func collectLocal(_ done: @escaping ([String: Any]) -> Void) {
        let start = traceStart
        let networkExtension = TunnelController.shared.diagnosticReport()
        let group = DispatchGroup()
        var observation: TunnelManagerProbe.Observation?
        var refresh = NativeTrace.Refresh.noSession
        group.enter()
        // The extension's trace is pulled only from a session that already
        // runs; both reads are bounded so the result fits the 4 s window.
        NativeTrace.refreshForDiagnostic(timeout: 1.5) { result in
            refresh = result
            group.leave()
        }
        group.enter()
        TunnelManagerProbe.observe(timeout: 2.5) { value in
            observation = value
            group.leave()
        }
        group.notify(queue: .global(qos: .utility)) {
            var result: [String: Any] = [
                "schema_version": NSNumber(value: Int64(1)),
                "collection_pending": false,
            ]
            result["environment"] = Self.environment()
            result["runtime"] = Self.runtime(observation)
            result["network_extension"] = networkExtension
            // No `service` fragment: macOS has no service control manager,
            // and the report treats a missing fragment as absent.
            result["native_log"] = NativeTrace.observation(NativeTrace.readMirror(after: start), after: refresh)
            done(result)
        }
    }

    /// `^[0-9]{1,5}(\.[0-9]{1,5}){0,3}$`.
    static func isNumericVersion(_ version: String) -> Bool {
        guard !version.isEmpty, version.utf8.count <= 23 else { return false }
        var components = 1
        var digits = 0
        for byte in version.utf8 {
            if byte == 0x2e {
                components += 1
                if digits == 0 || components > 4 { return false }
                digits = 0
            } else if byte >= 0x30 && byte <= 0x39 {
                digits += 1
                if digits > 5 { return false }
            } else {
                return false
            }
        }
        return digits != 0
    }

    private static func environment() -> [String: Any] {
        let bundle = Bundle.main.bundleURL.resolvingSymlinksInPath()
        let extensionURL = bundle
            .appendingPathComponent("Contents/Library/SystemExtensions", isDirectory: true)
            .appendingPathComponent(TunnelManagerProbe.tunnelBundleIdentifier + ".systemextension",
                                    isDirectory: true)
        var isDirectory: ObjCBool = false
        let present = FileManager.default.fileExists(atPath: extensionURL.path, isDirectory: &isDirectory) &&
            isDirectory.boolValue
        let mode: String
        if bundle.path.isEmpty || bundle.path == "/" {
            mode = "unavailable"
        } else if bundle.path.hasPrefix("/Applications/") && present {
            mode = "installed"
        } else {
            // A disk image, Downloads or a build folder: activation of the
            // system extension requires /Applications.
            mode = "portable"
        }
        var result: [String: Any] = [
            "installation_mode": mode,
            // One system extension carries the provider, the tunnel and the
            // engines (linked into it): the three Windows binaries.
            "service_executable_present": present,
            "tunnel_executable_present": present,
            "runtime_executable_present": present,
        ]
        if let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String,
           isNumericVersion(version) {
            result["binary_version"] = version
        }
        return result
    }

    private static func runtime(_ observation: TunnelManagerProbe.Observation?) -> [String: Any] {
        guard let observation = observation else {
            return ["presence": "unknown", "detection_failed": true]
        }
        // The runtime is the extension process, which runs only with a
        // session (standby included), as `collectSnapshot` reports it.
        let present = observation.status.map(TunnelManagerProbe.isEngaged) ?? false
        return ["presence": present ? "present" : "absent", "detection_failed": false]
    }
}

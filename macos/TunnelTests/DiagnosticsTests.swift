// SPDX-License-Identifier: MPL-2.0
//
// What the extension reports for a diagnostic: its native trace (LocalTrace)
// and the checks of the session snapshot (SessionCheck).

import Darwin
import Foundation
import XCTest

final class DiagnosticsTests: XCTestCase {
    private var directory = FileManager.default.temporaryDirectory

    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("TunnelTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try FileManager.default.removeItem(at: directory)
    }

    /// The lines of the `session.trace` reply, without their timestamps.
    private func events(_ trace: LocalTrace) -> [String] {
        (trace.reply()["log"]?.stringValue ?? "").components(separatedBy: "\r\n")
            .filter { !$0.isEmpty }.map {
                let payload = $0.dropFirst(25)
                guard payload.hasPrefix("tick="), let space = payload.firstIndex(of: " ") else {
                    return String(payload)
                }
                return String(payload[payload.index(after: space)...])
            }
    }

    // MARK: Trace

    func testNativeLinesKeepTheirOriginalBootRelativeStampAfterReload() throws {
        let start = DispatchTime.now().uptimeNanoseconds
        let trace = LocalTrace(directory: directory)
        trace.bind(SessionMutation(user: "501", generation: "one"))
        trace.stage("broker_ready")
        let line = try XCTUnwrap(trace.reply()["log"]?.stringValue)
        let end = DispatchTime.now().uptimeNanoseconds
        XCTAssertTrue(NativeTraceClock.belongs(Array(line.utf8)[...], to: "501", after: start, through: end))
        let restored = LocalTrace(directory: directory)
        XCTAssertEqual(restored.reply()["log"]?.stringValue, line)
        XCTAssertFalse(NativeTraceClock.belongs(Array(line.utf8)[...], to: "501", after: end, through: end + 1))
    }

    func testTakingOverALiveSessionKeepsOverlappingDesktopsSeparate() throws {
        let start = DispatchTime.now().uptimeNanoseconds
        let trace = LocalTrace(directory: directory)
        let a = SessionMutation(user: "501", generation: "one")
        let b = SessionMutation(user: "502", generation: "two")
        let replay = TunnelRequest(method: "wireguard.connect", secret: .object([
            "binding": .object(["user": .string(a.user)]),
        ]))
        trace.bind(a)
        trace.withRequest(replay, replay: true) {
            trace.record(area: "broker", event: "restore_started")
        }
        trace.bind(b)
        trace.withRequest(replay, replay: true) {
            trace.record(area: "broker", event: "restore_started")
        }
        var connect = TunnelRequest(method: "wireguard.connect")
        connect.mutation = b
        trace.withRequest(connect, replay: false) {
            trace.diagnostic(connect.method, error: TunnelError("tunnel_handshake_timeout"))
        }
        trace.bind(nil)
        trace.stage("shutdown_pending")

        let end = DispatchTime.now().uptimeNanoseconds
        for source in [trace, LocalTrace(directory: directory)] {
            let log = try XCTUnwrap(source.reply()["log"]?.stringValue)
            let lines = log.components(separatedBy: "\r\n").filter { !$0.isEmpty }
            XCTAssertEqual(lines.count, 4)
            XCTAssertEqual(lines.map {
                NativeTraceClock.belongs(Array($0.utf8)[...], to: a.user, after: start, through: end)
            }, [true, false, false, false])
            XCTAssertEqual(lines.map {
                NativeTraceClock.belongs(Array($0.utf8)[...], to: b.user, after: start, through: end)
            }, [false, false, true, false])
            XCTAssertFalse(log.contains("user="))
            XCTAssertFalse(log.contains("generation="))
        }
    }

    func testUnknownOrNonDesktopUserCannotStampALine() {
        for user in [nil, "", "0", "0501", "-1", "4294967296", "user"] {
            XCTAssertNil(NativeTraceClock.stamp(1, user: user))
        }
    }

    func testStartCannotInheritAnUnrelatedDesktopOrGeneration() throws {
        let owner = SessionMutation(user: "501", generation: "one")
        let start = TunnelRequest(method: "wireguard.prepareConnection", epoch: "old")
        let cases: [(user: String?, saved: String, epoch: String, matches: Bool)] = [
            ("501", "501", "old", true), (nil, "501", "old", true),
            ("502", "501", "old", false), ("501", "502", "old", false),
            (nil, "501", "new", false), (nil, "502", "new", false),
        ]
        for row in cases {
            let trace = LocalTrace(directory: nil)
            trace.bind(owner)
            trace.checkStart(start, user: row.user, saved: [
                TunnelIPC.configurationUserKey: row.saved, TunnelIPC.configurationEpochKey: row.epoch,
            ])
            trace.stage("broker_ready")
            let line = try XCTUnwrap(trace.reply()["log"]?.stringValue)
            XCTAssertEqual(NativeTraceClock.belongs(Array(line.utf8)[...], to: owner.user,
                                                    after: 0, through: UInt64.max), row.matches)
        }
    }

    func testRefusalDeduplicationIsLocalToEachDesktop() {
        let trace = LocalTrace(directory: directory)
        for user in ["501", "502"] {
            trace.bind(SessionMutation(user: user, generation: "one"))
            for _ in 0..<2 {
                trace.record(area: "broker", event: "start_refused", code: RestorePolicy.startRequiresApp, once: true)
            }
        }
        XCTAssertEqual(events(trace), Array(repeating: "area=broker event=start_refused code=start_requires_app", count: 2))
    }

    func testSharedTraceDiscardsLegacyAndNewAttemptByteTotals() throws {
        let body = "area=wireguard event=connection_attempt_snapshot success=1"
        let old = "2026-12-23T09:00:00.000Z \(body) tx_bytes=12345 rx_bytes=54321 stats_reads=7\r\n"
        try Data(old.utf8).write(to: directory.appendingPathComponent("native_diagnostic.log"))
        let trace = LocalTrace(directory: directory)
        trace.record(area: "wireguard", event: "connection_attempt_snapshot",
                     fields: [("success", "1"), ("rx_bytes", "23"), ("tx_bytes", "54"), ("stats_reads", "8")])
        XCTAssertEqual(events(trace), ["\(body) stats_reads=7", "\(body) stats_reads=8"])
        XCTAssertEqual(events(LocalTrace(directory: directory)), events(trace))
    }

    func testMeasuringTrafficRequiresOneStableLiveOwner() {
        let engine = SessionMutation(user: "A", generation: "one")
        let next = SessionMutation(user: "A", generation: "two")
        XCTAssertEqual(SessionMutation.otherDesktop("A", before: engine, after: engine), false)
        XCTAssertEqual(SessionMutation.otherDesktop("B", before: engine, after: engine), true)
        XCTAssertNil(SessionMutation.otherDesktop("A", before: engine, after: next))
        XCTAssertNil(SessionMutation.otherDesktop("A", before: nil, after: engine))
        XCTAssertNil(SessionMutation.otherDesktop("A", before: engine, after: nil))
        XCTAssertNil(SessionMutation.otherDesktop(nil, before: engine, after: engine))
    }

    func testAFailedConnectionKeepsItsCodeAndItsStep() {
        let trace = LocalTrace(directory: directory)
        for method in ["wireguard.connect", "wireguard.connectAmneziaWg", "wireguard.connectStealth",
                       "wireguard.reconnect", "openvpn.importAndConnect", "openvpn.reconnect"] {
            trace.operation(method, state: "started")
        }
        trace.diagnostic("wireguard.connect", error: TunnelError("wireguard_ipv4_unavailable"))
        trace.diagnostic("wireguard.connectAmneziaWg",
                         error: TunnelError.stage("tunnel_handshake_timeout", "handshake"))
        XCTAssertEqual(events(trace), [
            "area=wireguard event=connect_started",
            "area=wireguard event=connectAmneziaWg_started",
            "area=wireguard event=connectStealth_started",
            "area=wireguard event=reconnect_started",
            "area=openvpn event=importAndConnect_started",
            "area=openvpn event=reconnect_started",
            "area=wireguard event=native_error code=wireguard_ipv4_unavailable",
            "area=wireguard event=native_error code=tunnel_handshake_timeout stage=handshake",
        ])
    }

    func testEveryWordOfTheVocabularyIsWritten() {
        for code in NativeTraceVocabulary.failureCodes {
            let trace = LocalTrace(directory: nil)
            trace.record(area: "openvpn", event: "connect_failed", code: code)
            XCTAssertEqual(events(trace), ["area=openvpn event=connect_failed code=\(code)"])
        }
        for event in NativeTraceVocabulary.brokerEvents {
            let trace = LocalTrace(directory: nil)
            trace.record(area: "broker", event: event)
            XCTAssertEqual(events(trace), ["area=broker event=\(event)"])
        }
    }

    func testAnUnknownCodeCostsItsNameNeverTheEvent() {
        let trace = LocalTrace(directory: nil)
        trace.record(area: "openvpn", event: "connect_failed", code: "user@example.invalid", stage: "198.51.100.7")
        trace.record(area: "openvpn", event: "connect_failed", code: "openvpn_client_certificate_rejected")
        trace.record(area: "openvpn", event: "user@example.invalid")
        trace.record(area: "broker", event: "connect_failed")
        trace.operation("wireguard.trafficStatistics", state: "started")
        trace.operation("session.standby", state: "started")
        XCTAssertEqual(events(trace), [
            "area=openvpn event=connect_failed code=unknown_error",
            "area=openvpn event=connect_failed code=certificate_invalid",
        ])
    }

    func testARefusedStartThatRepeatsIsWrittenOnce() {
        for _ in 0..<2 {
            // macOS starts another process of the extension each time.
            let trace = LocalTrace(directory: directory)
            for _ in 0..<3 {
                trace.record(area: "broker", event: "start_refused", code: RestorePolicy.startRequiresApp, once: true)
            }
        }
        let trace = LocalTrace(directory: directory)
        trace.record(area: "broker", event: "restore_started")
        trace.record(area: "broker", event: "start_refused", code: RestorePolicy.startRequiresApp, once: true)
        XCTAssertEqual(events(trace), [
            "area=broker event=start_refused code=start_requires_app",
            "area=broker event=restore_started",
            "area=broker event=start_refused code=start_requires_app",
        ])
    }

    func testATraceWithoutItsOldestLinesSaysSo() throws {
        let trace = LocalTrace(directory: directory)
        for _ in 0..<LocalTrace.maximumEvents { trace.stage("request_decoded") }
        XCTAssertEqual(trace.reply()["truncated"]?.boolValue, false)
        trace.stage("request_decoded")
        XCTAssertEqual(trace.reply()["truncated"]?.boolValue, true)

        // After a rotation, the lines before it are in another file.
        let log = directory.appendingPathComponent("native_diagnostic.log")
        try FileManager.default.moveItem(at: log, to: log.appendingPathExtension("previous"))
        XCTAssertEqual(LocalTrace(directory: directory).reply()["truncated"]?.boolValue, true)
    }

    func testInterruptedTraceNeverCompletesAPartialFailure() throws {
        let log = directory.appendingPathComponent("native_diagnostic.log")
        let prefix = "2026-12-23T09:00:00.000Z "
        let first = "area=broker event=restore_started"
        let last = "area=wireguard event=native_error code=tunnel_handshake_timeout stage=handshake"
        let record = Array((prefix + last + "\r\n").utf8)
        for cut in 0...record.count {
            let bytes = Array((prefix + first + "\r\n").utf8) + Array(record.prefix(cut))
            try Data(bytes).write(to: log)
            let trace = LocalTrace(directory: directory)
            let expected = cut == record.count ? [first, last] : [first]
            XCTAssertEqual(events(trace), expected, "cut=\(cut)")
            XCTAssertEqual(trace.reply()["truncated"]?.boolValue, cut > 0 && cut < record.count)
            trace.record(area: "wireguard", event: "engine_stopped")
            XCTAssertEqual(events(LocalTrace(directory: directory)),
                           expected + ["area=wireguard event=engine_stopped"], "cut=\(cut)")
        }
    }

    func testShortAndInterruptedWritesContinueAtTheRightByte() {
        let input = Array("area=wireguard event=engine_stopped\r\n".utf8)
        var saved = [UInt8]()
        var interrupted = false
        let complete = LocalTrace.writeAll(input) { pointer, count in
            if !interrupted && !saved.isEmpty {
                interrupted = true
                errno = EINTR
                return -1
            }
            let length = min(count, 3)
            saved.append(contentsOf: UnsafeRawBufferPointer(start: pointer, count: length))
            return length
        }
        XCTAssertTrue(complete)
        XCTAssertTrue(interrupted)
        XCTAssertEqual(saved, input)
        XCTAssertFalse(LocalTrace.writeAll(input) { _, _ in 0 })
    }

    // MARK: Checks

    func testATunnelWhoseServerNoLongerAnswersIsNotReportedAsPassed() {
        for owner in TunnelOwner.allCases where owner != .none {
            XCTAssertEqual(SessionCheck.connection(owner: owner, tunnel: true, peerHealthy: true), .passed)
            XCTAssertEqual(SessionCheck.connection(owner: owner, tunnel: true, peerHealthy: false), .failed)
            XCTAssertEqual(SessionCheck.connection(owner: owner, tunnel: true, peerHealthy: nil),
                           owner == .openvpn ? .passed : .unknown)
            XCTAssertEqual(SessionCheck.connection(owner: owner, tunnel: false, peerHealthy: nil), .failed)
        }
        XCTAssertEqual(SessionCheck.connection(owner: .none, tunnel: false, peerHealthy: nil), .skipped)
    }

    func testAHealthyIncludePolicyShowsNoFailure() {
        let physical = ["192.0.2.1"]
        let dns = SessionCheck.dns(expected: ["10.64.0.1"], system: physical, includeSplit: true)
        let routing = SessionCheck.routing(primary: "en0", tunnel: "utun4", includeSplit: true)
        XCTAssertEqual(dns, .skipped)
        XCTAssertEqual(routing, .skipped)
        XCTAssertEqual(SessionCheck.configuration(ipv4: .passed, ipv6: .skipped, routing: routing, dns: dns,
                                                  hasResolvers: true, includeSplit: true), .passed)
        // Seen among the main resolvers, they are verified in this mode too.
        XCTAssertEqual(SessionCheck.dns(expected: ["10.64.0.1"], system: physical + ["10.64.0.1"],
                                        includeSplit: true), .passed)
    }

    func testAFullTunnelMustCarryTheRoutesAndTheResolvers() {
        XCTAssertEqual(SessionCheck.routing(primary: "utun4", tunnel: "utun4", includeSplit: false), .passed)
        XCTAssertEqual(SessionCheck.routing(primary: "en0", tunnel: "utun4", includeSplit: false), .failed)
        XCTAssertEqual(SessionCheck.routing(primary: nil, tunnel: "utun4", includeSplit: false), .unknown)
        XCTAssertEqual(SessionCheck.routing(primary: "en0", tunnel: nil, includeSplit: false), .unknown)

        let expected = ["10.64.0.1", "fd00::1"]
        XCTAssertEqual(SessionCheck.dns(expected: expected, system: ["fd00::1", "10.64.0.1"],
                                        includeSplit: false), .passed)
        XCTAssertEqual(SessionCheck.dns(expected: expected, system: ["10.64.0.1"], includeSplit: false), .failed)
        XCTAssertEqual(SessionCheck.dns(expected: expected, system: nil, includeSplit: false), .unknown)
        XCTAssertEqual(SessionCheck.dns(expected: [], system: ["10.64.0.1"], includeSplit: false), .failed)

        XCTAssertEqual(SessionCheck.configuration(ipv4: .passed, ipv6: .skipped, routing: .passed, dns: .failed,
                                                  hasResolvers: true, includeSplit: false), .failed)
        XCTAssertEqual(SessionCheck.configuration(ipv4: .unknown, ipv6: .skipped, routing: .passed, dns: .passed,
                                                  hasResolvers: true, includeSplit: false), .unknown)
    }

    func testAddressObservationDistinguishesUnavailableAndMissing() {
        let expected = ["10.0.0.7"]
        XCTAssertEqual(PacketTunnelProvider.addressCheck(expected: expected, present: nil), .unknown)
        XCTAssertEqual(PacketTunnelProvider.addressCheck(expected: expected, present: []), .failed)
        XCTAssertEqual(PacketTunnelProvider.addressCheck(expected: [], present: nil), .skipped)
    }

    func testConfigurationRequiresAllApplicableObservations() {
        let outcomes: [SessionCheck] = [.passed, .failed, .unknown, .skipped]
        for include in [false, true] {
            for ipv4 in outcomes {
                for ipv6 in outcomes {
                    for routing in outcomes {
                        for dns in outcomes {
                            let observed = [ipv4, ipv6, routing, dns]
                            let expected: SessionCheck
                            if observed.contains(.failed) {
                                expected = .failed
                            } else if observed.contains(.unknown) || ipv4 == .skipped ||
                                       (!include && [routing, dns].contains(.skipped)) {
                                expected = .unknown
                            } else {
                                expected = .passed
                            }
                            XCTAssertEqual(SessionCheck.configuration(
                                ipv4: ipv4, ipv6: ipv6, routing: routing, dns: dns,
                                hasResolvers: true, includeSplit: include), expected,
                                "include=\(include), observations=\(observed)")
                        }
                    }
                }
            }
        }
    }
}

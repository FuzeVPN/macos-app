// SPDX-License-Identifier: MPL-2.0
//
// What the extension reports for a diagnostic: its native trace (LocalTrace)
// and the checks of the session snapshot (SessionCheck).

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
            .filter { !$0.isEmpty }.map { String($0.dropFirst(25)) }
    }

    // MARK: Trace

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
                                                  hasResolvers: true), .passed)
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
                                                  hasResolvers: true), .failed)
        XCTAssertEqual(SessionCheck.configuration(ipv4: .unknown, ipv6: .skipped, routing: .passed, dns: .passed,
                                                  hasResolvers: true), .unknown)
    }
}

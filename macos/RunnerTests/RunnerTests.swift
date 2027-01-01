// SPDX-License-Identifier: MPL-2.0
//
// Tests of the application module, which also compiles
// macos/Shared/TunnelIPC.swift: the wire format and the restore, recovery and
// stop policies shared with the packet tunnel system extension, and the code
// of macos/Runner (activation of the extension, session plan, on-demand rule,
// stops and ends of a session, identities, native trace, diagnostic, window,
// menu bar). They run in the hosted application and need neither the system
// extension nor a VPN configuration.

import AppKit
import CryptoKit
import Foundation
import NetworkExtension
import ServiceManagement
import SystemExtensions
import XCTest

@testable import FuzeVPN

final class RunnerTests: XCTestCase {
    func testRequestRoundTripKeepsArgumentsAndSecret() throws {
        let arguments: JSONValue = .object([
            "accountId": .string("account-1"),
            "killSwitch": .bool(true),
            "mtu": .int(1280),
            "ratio": .double(0.5),
            "routes": .array([.string("0.0.0.0/0"), .string("::/0")]),
            "relay": .null,
        ])
        let secret: JSONValue = .object(["privateKey": .string("c2VjcmV0LWtleQ==")])
        let request = TunnelRequest(
            method: TunnelMethod.wireguard("connect"),
            args: arguments,
            secret: secret
        )

        let decoded = try TunnelRequest.decode(try request.encoded())

        XCTAssertEqual(decoded.v, TunnelIPC.version)
        XCTAssertEqual(decoded.id, request.id)
        XCTAssertEqual(decoded.method, "wireguard.connect")
        XCTAssertEqual(decoded.args, arguments)
        XCTAssertEqual(decoded.secret, secret)
        XCTAssertEqual(decoded.args?["mtu"]?.intValue, 1280)
        XCTAssertNil(decoded.args?["ratio"]?.intValue)
        XCTAssertEqual(decoded.args?["killSwitch"]?.boolValue, true)
        XCTAssertEqual(decoded.args?["relay"]?.isNull, true)
        XCTAssertEqual(decoded.args?["routes"]?.arrayValue?.count, 2)
    }

    func testRequestWithoutArgumentsDecodes() throws {
        let data = Data(#"{"v":1,"id":"status-1","method":"session.status"}"#.utf8)
        let request = try TunnelRequest.decode(data)
        XCTAssertEqual(request.id, "status-1")
        XCTAssertEqual(request.method, TunnelMethod.sessionStatus)
        XCTAssertNil(request.args)
        XCTAssertNil(request.secret)
    }

    func testIntegersAndFloatingPointNumbersStayDistinct() throws {
        let data = Data(#"{"count":3,"ratio":1.5,"enabled":false,"name":"x"}"#.utf8)
        let value = try JSONDecoder().decode(JSONValue.self, from: data)
        XCTAssertEqual(value["count"], JSONValue.int(3))
        XCTAssertEqual(value["ratio"], JSONValue.double(1.5))
        XCTAssertEqual(value["enabled"], JSONValue.bool(false))
        XCTAssertEqual(value["name"]?.stringValue, "x")
    }

    func testFlutterCodecValuesConvert() {
        let converted = JSONValue(any: [
            "count": 3,
            "ratio": 2.5,
            "enabled": true,
            "missing": NSNull(),
            "items": ["a", "b"],
        ] as [String: Any])
        XCTAssertEqual(converted?["count"], JSONValue.int(3))
        XCTAssertEqual(converted?["ratio"], JSONValue.double(2.5))
        XCTAssertEqual(converted?["enabled"], JSONValue.bool(true))
        XCTAssertEqual(converted?["missing"], JSONValue.null)
        XCTAssertEqual(converted?["items"], JSONValue.array([.string("a"), .string("b")]))
        // Maps with non-string keys cannot cross the tunnel boundary.
        XCTAssertNil(JSONValue(any: [1: "one"] as [Int: String]))
    }

    func testOversizedMessagesAreRejected() {
        let large = String(repeating: "x", count: TunnelIPC.maximumMessageBytes + 1)
        let request = TunnelRequest(method: TunnelMethod.sessionStatus, args: JSONValue.string(large))
        XCTAssertThrowsError(try request.encoded()) { error in
            XCTAssertEqual(error as? TunnelIPCError, TunnelIPCError.messageTooLarge)
        }
        let data = Data(repeating: 0x20, count: TunnelIPC.maximumMessageBytes + 1)
        XCTAssertThrowsError(try TunnelRequest.decode(data)) { error in
            XCTAssertEqual(error as? TunnelIPCError, TunnelIPCError.messageTooLarge)
        }
        XCTAssertThrowsError(try TunnelReply.decode(data)) { error in
            XCTAssertEqual(error as? TunnelIPCError, TunnelIPCError.messageTooLarge)
        }
    }

    func testOtherProtocolVersionsAreRejected() {
        let request = Data(#"{"v":2,"id":"a","method":"session.status"}"#.utf8)
        XCTAssertThrowsError(try TunnelRequest.decode(request)) { error in
            XCTAssertEqual(error as? TunnelIPCError, TunnelIPCError.unsupportedVersion)
        }
        let reply = Data(#"{"v":2,"id":"a","ok":true}"#.utf8)
        XCTAssertThrowsError(try TunnelReply.decode(reply)) { error in
            XCTAssertEqual(error as? TunnelIPCError, TunnelIPCError.unsupportedVersion)
        }
    }

    func testReplyRoundTrip() throws {
        let success = try TunnelReply.decode(
            TunnelReply.success("request-1", .object(["owner": .string("wireguard")])).encoded()
        )
        XCTAssertTrue(success.ok)
        XCTAssertEqual(success.id, "request-1")
        XCTAssertEqual(success.result?["owner"]?.stringValue, "wireguard")
        XCTAssertNil(success.error)

        let error = TunnelError.stage("tunnel_failure", "engine_start", osError: 5)
        let failure = try TunnelReply.decode(TunnelReply.failure("request-2", error).encoded())
        XCTAssertFalse(failure.ok)
        XCTAssertEqual(failure.id, "request-2")
        XCTAssertEqual(failure.error, error)
        XCTAssertEqual(failure.error?.details?["stage"]?.stringValue, "engine_start")
        XCTAssertEqual(failure.error?.details?["os_error"]?.intValue, 5)
    }

    func testErrorsSurviveTheStartCompletionHandler() {
        let error = TunnelError("openvpn_tls_handshake_failed")
        let nsError = error.nsError
        XCTAssertEqual(nsError.domain, TunnelIPC.errorDomain)
        XCTAssertEqual(nsError.code, 23)
        XCTAssertEqual(TunnelError(nsError: nsError), error)

        // Without the string code, the stable numeric code is mapped back.
        let numericOnly = NSError(domain: TunnelIPC.errorDomain, code: 2, userInfo: nil)
        XCTAssertEqual(TunnelError(nsError: numericOnly)?.code, "network_protection_failed")
        XCTAssertNil(TunnelError(nsError: NSError(domain: TunnelIPC.errorDomain, code: 999, userInfo: nil)))
        XCTAssertNil(TunnelError(nsError: NSError(domain: NSPOSIXErrorDomain, code: 1, userInfo: nil)))
        XCTAssertEqual(TunnelError.numericCode(for: "not_a_known_code"), 1)
    }

    func testTheReportedKillSwitchIsTheOneOfTheSession() {
        func holds(owner: TunnelOwner, killSwitch: Bool, saved: Bool = true, includeAllNetworks: Bool = false) -> Bool {
            TunnelController.holdsKillSwitch(
                TunnelSessionStatus(
                    owner: owner, phase: .standby, killSwitch: killSwitch, ipv4Only: false, engineRunning: false,
                    peerHealthy: nil, connectInFlight: false, relayPort: nil),
                saved: saved, includeAllNetworks: includeAllNetworks)
        }
        XCTAssertTrue(holds(owner: .wireguard, killSwitch: true))
        // Started without the protection that the configuration asks for.
        XCTAssertFalse(holds(owner: .wireguard, killSwitch: false))
        // macOS drops the traffic itself.
        XCTAssertTrue(holds(owner: .wireguard, killSwitch: false, includeAllNetworks: true))
        // No request yet: the defaults of the extension say nothing.
        XCTAssertFalse(holds(owner: TunnelOwner.none, killSwitch: true, saved: false))
        XCTAssertTrue(holds(owner: TunnelOwner.none, killSwitch: false, saved: true))
    }

    func testSessionStatusAndProtectionSettingsRoundTrip() throws {
        let status = TunnelSessionStatus(
            owner: .stealth,
            phase: .tunnel,
            killSwitch: true,
            ipv4Only: false,
            engineRunning: true,
            peerHealthy: nil,
            connectInFlight: false,
            relayPort: 53_123,
            splitTunnelRangesUnrouted: true
        )
        let statusData = try JSONEncoder().encode(status)
        XCTAssertEqual(try JSONDecoder().decode(TunnelSessionStatus.self, from: statusData), status)
        let object = try JSONSerialization.jsonObject(with: statusData) as? [String: Any]
        XCTAssertEqual(object?["owner"] as? String, "stealth")
        XCTAssertEqual(object?["phase"] as? String, "tunnel")
        XCTAssertEqual(object?["splitTunnelRangesUnrouted"] as? Bool, true)

        let protection = TunnelProtectionSettings.failClosed
        let protectionData = try JSONEncoder().encode(protection)
        XCTAssertEqual(try JSONDecoder().decode(TunnelProtectionSettings.self, from: protectionData), protection)
        XCTAssertTrue(protection.killSwitch)
        XCTAssertFalse(protection.allowLocalNetwork)

        XCTAssertTrue(TunnelOwner.amneziawg.isWireGuardFamily)
        XCTAssertTrue(TunnelOwner.stealth.isWireGuardFamily)
        XCTAssertFalse(TunnelOwner.openvpn.isWireGuardFamily)
        XCTAssertFalse(TunnelOwner.none.isWireGuardFamily)
    }

    func testRoutingModeAndKillSwitchCheck() {
        XCTAssertEqual(TunnelRoutingMode(killSwitch: true, splitActive: false), .allNetworks)
        XCTAssertEqual(TunnelRoutingMode(killSwitch: true, splitActive: true), .enforcedRoutes)
        XCTAssertEqual(TunnelRoutingMode(killSwitch: false, splitActive: false), .enforcedRoutes)
        XCTAssertEqual(TunnelRoutingMode(killSwitch: false, splitActive: true), .enforcedRoutes)

        for mode in [TunnelRoutingMode.allNetworks, TunnelRoutingMode.enforcedRoutes] {
            XCTAssertNotEqual(mode.includeAllNetworks, mode.enforceRoutes)
            XCTAssertTrue(mode.matches(includeAllNetworks: mode.includeAllNetworks, enforceRoutes: mode.enforceRoutes))
            XCTAssertFalse(mode.matches(includeAllNetworks: mode.enforceRoutes, enforceRoutes: mode.includeAllNetworks))
            XCTAssertFalse(mode.matches(includeAllNetworks: true, enforceRoutes: true))
            XCTAssertFalse(mode.matches(includeAllNetworks: false, enforceRoutes: false))
        }

        XCTAssertTrue(TunnelRoutingMode.holdsKillSwitch(
            killSwitch: true, splitActive: false, includeAllNetworks: true, enforceRoutes: false))
        // A split policy, include or exclude, holds it with enforceRoutes.
        XCTAssertTrue(TunnelRoutingMode.holdsKillSwitch(
            killSwitch: true, splitActive: true, includeAllNetworks: false, enforceRoutes: true))
        // A full tunnel without includeAllNetworks is weaker than designed.
        XCTAssertFalse(TunnelRoutingMode.holdsKillSwitch(
            killSwitch: true, splitActive: false, includeAllNetworks: false, enforceRoutes: true))
        // A split policy under includeAllNetworks has its exceptions ignored.
        XCTAssertFalse(TunnelRoutingMode.holdsKillSwitch(
            killSwitch: true, splitActive: true, includeAllNetworks: true, enforceRoutes: false))
        XCTAssertFalse(TunnelRoutingMode.holdsKillSwitch(
            killSwitch: false, splitActive: false, includeAllNetworks: false, enforceRoutes: true))
    }

    func testKillSwitchBlocksTrafficOutsideTheTunnel() {
        // Either mode blocks outside the tunnel, including a split policy
        // saved under includeAllNetworks, whose kill switch check fails.
        XCTAssertTrue(TunnelRoutingMode.blocksTraffic(
            tunnelled: false, killSwitch: true, includeAllNetworks: true, enforceRoutes: false))
        XCTAssertTrue(TunnelRoutingMode.blocksTraffic(
            tunnelled: false, killSwitch: true, includeAllNetworks: false, enforceRoutes: true))
        XCTAssertFalse(TunnelRoutingMode.blocksTraffic(
            tunnelled: true, killSwitch: true, includeAllNetworks: true, enforceRoutes: false))
        XCTAssertFalse(TunnelRoutingMode.blocksTraffic(
            tunnelled: true, killSwitch: true, includeAllNetworks: false, enforceRoutes: true))
        XCTAssertFalse(TunnelRoutingMode.blocksTraffic(
            tunnelled: false, killSwitch: false, includeAllNetworks: false, enforceRoutes: true))
        XCTAssertFalse(TunnelRoutingMode.blocksTraffic(
            tunnelled: false, killSwitch: true, includeAllNetworks: false, enforceRoutes: false))
    }

    func testSessionPlanHonoursSplitExceptionsUnderTheKillSwitch() throws {
        func plan(_ arguments: [String: JSONValue]) throws -> SessionPlan {
            let protection = try XCTUnwrap(ProtectionOptions.decode(arguments))
            return SessionPlan(owner: .wireguard, protection: protection)
        }

        let fullTunnel = try plan(["killSwitch": .bool(true)])
        XCTAssertTrue(fullTunnel.includeAllNetworks)
        XCTAssertFalse(fullTunnel.enforceRoutes)
        XCTAssertFalse(fullTunnel.excludeLocalNetworks)
        XCTAssertTrue(fullTunnel.onDemand)

        // includeAllNetworks would ignore the split routes: every split
        // policy runs with enforceRoutes and keeps the on-demand rule.
        let policies: [[String: JSONValue]] = [
            ["splitTunnelMode": .string("exclude"), "splitTunnelLan": .bool(true)],
            ["splitTunnelMode": .string("exclude"), "splitTunnelRoutes": .array([.string("192.168.1.0/24")])],
            ["splitTunnelMode": .string("exclude"), "splitTunnelDomains": .array([.string("example.org")])],
            ["splitTunnelMode": .string("include"), "splitTunnelRoutes": .array([.string("10.20.0.0/16")])],
        ]
        for (index, policy) in policies.enumerated() {
            var arguments = policy
            arguments["killSwitch"] = .bool(true)
            let split = try plan(arguments)
            XCTAssertFalse(split.includeAllNetworks, "policy \(index)")
            XCTAssertTrue(split.enforceRoutes, "policy \(index)")
            XCTAssertFalse(split.excludeLocalNetworks, "policy \(index)")
            XCTAssertTrue(split.onDemand, "policy \(index)")
        }

        // An exclude request with no exception normalizes to a full tunnel.
        let inert = try plan(["killSwitch": .bool(true), "splitTunnelMode": .string("exclude")])
        XCTAssertTrue(inert.includeAllNetworks)
        XCTAssertFalse(inert.enforceRoutes)

        let unprotected = try plan([
            "killSwitch": .bool(false), "splitTunnelMode": .string("exclude"), "splitTunnelLan": .bool(true),
        ])
        XCTAssertFalse(unprotected.includeAllNetworks)
        XCTAssertTrue(unprotected.enforceRoutes)
        XCTAssertFalse(unprotected.excludeLocalNetworks)
        XCTAssertFalse(unprotected.onDemand)

        // An on-demand start restores the same exclusions in standby.
        let lan = try plan([
            "killSwitch": .bool(true), "splitTunnelMode": .string("exclude"), "splitTunnelLan": .bool(true),
        ])
        let saved = lan.providerConfiguration[TunnelIPC.configurationProtectionKey] as? [String: Any]
        XCTAssertEqual(saved?["killSwitch"] as? Bool, true)
        XCTAssertEqual(saved?["splitTunnelMode"] as? String, "exclude")
        XCTAssertEqual(saved?["splitTunnelLan"] as? Bool, true)
        XCTAssertEqual(saved?["allowLocalNetwork"] as? Bool, true)
    }

    // MARK: Restore after a restart, off after a stop outside the application

    private func onDemandStart(
        _ previous: SessionEnd?,
        boot: String? = "boot-2",
        released: Bool = false,
        killSwitch: Bool = true,
        hasRecord: Bool = true
    ) -> OnDemandStart {
        RestorePolicy.onDemandStart(
            previous: previous, boot: boot, released: released, killSwitch: killSwitch, hasRecord: hasRecord)
    }

    func testARestartReplaysTheRestoreRecord() {
        // macOS stops the session with a user reason at a restart too.
        let stopped = SessionEnd(state: .stopped, stop: .user, boot: "boot-1")
        XCTAssertEqual(onDemandStart(stopped, boot: "boot-2"), .replay)
        XCTAssertEqual(onDemandStart(stopped, boot: "boot-2", hasRecord: false), .standby)
    }

    func testAUserStopInTheSameBootSessionIsADisconnect() {
        let stopped = SessionEnd(state: .stopped, stop: .user, boot: "boot-1")
        XCTAssertEqual(onDemandStart(stopped, boot: "boot-1"), .refuse(RestorePolicy.stoppedOutsideApp))
        XCTAssertEqual(
            onDemandStart(stopped, boot: "boot-1", killSwitch: false), .refuse(RestorePolicy.stoppedOutsideApp))
    }

    func testAUserStopIsAFinalReleaseOnlyOnceNoRestartExplainsIt() {
        func isFinal(_ previous: SessionEnd?, boot: String? = "boot-1", released: Bool = false, nowMs: UInt64) -> Bool {
            RestorePolicy.isFinalRelease(previous, boot: boot, released: released, nowMs: nowMs)
        }
        let limit = RestorePolicy.restartDurationMs
        let stopped = SessionEnd(state: .stopped, stop: .user, boot: "boot-1", atMs: 1_000)
        // Started again on demand while the Mac restarts: refused, but the
        // next boot still restores the session.
        XCTAssertFalse(isFinal(stopped, nowMs: 1_000))
        XCTAssertFalse(isFinal(stopped, nowMs: 1_000 + limit - 1))
        XCTAssertEqual(onDemandStart(stopped, boot: "boot-1"), .refuse(RestorePolicy.stoppedOutsideApp))
        XCTAssertEqual(onDemandStart(stopped, boot: "boot-2"), .replay)
        // The Mac still runs: it was a stop in System Settings.
        XCTAssertTrue(isFinal(stopped, nowMs: 1_000 + limit))
        XCTAssertFalse(isFinal(stopped, boot: "boot-2", nowMs: 1_000 + limit))
        XCTAssertFalse(isFinal(stopped, boot: nil, nowMs: 1_000 + limit))
        // A time that cannot be compared keeps the record.
        XCTAssertFalse(isFinal(stopped, nowMs: 0))
        XCTAssertFalse(isFinal(SessionEnd(state: .stopped, stop: .user, boot: "boot-1"), nowMs: 1_000 + limit))
        // A Disconnect of the application, or a release already made.
        XCTAssertTrue(isFinal(stopped, released: true, nowMs: 1_000))
        XCTAssertTrue(isFinal(nil, released: true, nowMs: 1_000))
        XCTAssertTrue(isFinal(SessionEnd(state: .released, stop: nil, boot: "boot-1"), boot: "boot-2", nowMs: 0))
        // Nothing to release.
        XCTAssertFalse(isFinal(nil, nowMs: limit))
        XCTAssertFalse(isFinal(SessionEnd(state: .running, stop: nil, boot: "boot-1"), nowMs: 1_000 + limit))
        XCTAssertFalse(isFinal(SessionEnd(state: .stopped, stop: .session, boot: "boot-1", atMs: 0), nowMs: limit))
    }

    func testAReleaseOutlivesARestart() {
        let released = SessionEnd(state: .released, stop: .user, boot: "boot-1")
        XCTAssertEqual(onDemandStart(released, boot: "boot-2"), .refuse(RestorePolicy.stoppedOutsideApp))
        XCTAssertEqual(onDemandStart(released, boot: nil), .refuse(RestorePolicy.stoppedOutsideApp))
    }

    func testTheProviderRefusesAResumeOverAStopOfTheUser() {
        func refuses(_ previous: SessionEnd?, boot: String? = "boot-1", released: Bool = false) -> Bool {
            RestorePolicy.refusesResume(previous: previous, boot: boot, released: released)
        }
        // Turned off in System Settings, which macOS did not report.
        XCTAssertTrue(refuses(SessionEnd(state: .stopped, stop: .user, boot: "boot-1")))
        XCTAssertTrue(refuses(SessionEnd(state: .released, stop: nil, boot: "boot-1")))
        XCTAssertTrue(refuses(nil, released: true))
        // A crash, a failure, a logout or a user switch: resumed.
        XCTAssertFalse(refuses(nil))
        XCTAssertFalse(refuses(SessionEnd(state: .running, stop: nil, boot: "boot-1")))
        XCTAssertFalse(refuses(SessionEnd(state: .stopped, stop: .other, boot: "boot-1")))
        XCTAssertFalse(refuses(SessionEnd(state: .stopped, stop: .session, boot: "boot-1")))
        // Another boot session: the stop may be that of the restart.
        XCTAssertFalse(refuses(SessionEnd(state: .stopped, stop: .user, boot: "boot-0")))
        XCTAssertFalse(refuses(SessionEnd(state: .stopped, stop: .user, boot: "boot-1"), boot: nil))
    }

    func testTheReleaseMarkerRefusesAStartWithoutTheApplication() {
        XCTAssertEqual(onDemandStart(nil, released: true), .refuse(RestorePolicy.stoppedOutsideApp))
        let running = SessionEnd(state: .running, stop: nil, boot: "boot-2")
        XCTAssertEqual(onDemandStart(running, released: true), .refuse(RestorePolicy.stoppedOutsideApp))
    }

    func testACrashALogoutAndAUserSwitchReplay() {
        // A session that never reached stopTunnel: crash, power loss.
        XCTAssertEqual(onDemandStart(SessionEnd(state: .running, stop: nil, boot: "boot-2")), .replay)
        XCTAssertEqual(onDemandStart(SessionEnd(state: .stopped, stop: .session, boot: "boot-2")), .replay)
        XCTAssertEqual(onDemandStart(SessionEnd(state: .stopped, stop: .other, boot: "boot-2")), .replay)
    }

    func testAnUnknownBootSessionRestores() {
        XCTAssertEqual(onDemandStart(nil), .replay)
        XCTAssertEqual(onDemandStart(SessionEnd(state: .stopped, stop: .user, boot: nil), boot: "boot-1"), .replay)
        XCTAssertEqual(onDemandStart(SessionEnd(state: .stopped, stop: .user, boot: "boot-1"), boot: nil), .replay)
    }

    func testAStartWithoutTheKillSwitchNeedsTheApplication() {
        XCTAssertEqual(onDemandStart(nil, killSwitch: false), .refuse(RestorePolicy.startRequiresApp))
        XCTAssertEqual(
            onDemandStart(nil, killSwitch: false, hasRecord: false), .refuse(RestorePolicy.startRequiresApp))
        XCTAssertEqual(onDemandStart(nil, killSwitch: true, hasRecord: false), .standby)
    }

    // MARK: Recovery of a running session

    private func recoveryStep(
        killSwitch: Bool = true,
        hasRecord: Bool = true,
        replayPending: Bool = true,
        requestWaiting: Bool = false,
        silentForMs: UInt64 = 0
    ) -> RecoveryStep {
        RestorePolicy.recoveryStep(
            killSwitch: killSwitch, hasRecord: hasRecord, replayPending: replayPending,
            requestWaiting: requestWaiting, applicationSilentForMs: silentForMs)
    }

    func testAnEngineThatStoppedByItselfIsReplayedWithoutTheApplication() {
        XCTAssertEqual(recoveryStep(), .replay)
        XCTAssertEqual(recoveryStep(hasRecord: false), .wait)
    }

    func testAStandbyWithoutTheKillSwitchEndsOnceTheApplicationIsGone() {
        let limit = RecoverySchedule.applicationSilenceMs
        for hasRecord in [true, false] {
            func step(waiting: Bool = false, silentForMs: UInt64) -> RecoveryStep {
                recoveryStep(killSwitch: false, hasRecord: hasRecord, requestWaiting: waiting, silentForMs: silentForMs)
            }
            // Never replayed: only the application connects.
            XCTAssertEqual(step(silentForMs: 0), .leaveToApplication(againAfterMs: limit))
            XCTAssertEqual(step(silentForMs: limit - 1), .leaveToApplication(againAfterMs: 1))
            XCTAssertEqual(step(waiting: true, silentForMs: limit), .leaveToApplication(againAfterMs: limit))
            XCTAssertEqual(step(silentForMs: limit), .endSession)
        }
    }

    func testOnlyTheKillSwitchKeepsTheSessionOfAFailedConnection() throws {
        func protection(killSwitch: Bool, ipv4Only: Bool) throws -> ProtectionOptions {
            try XCTUnwrap(ProtectionOptions.decode(["killSwitch": .bool(killSwitch), "ipv4Only": .bool(ipv4Only)]))
        }
        for ipv4Only in [false, true] {
            let blocking = try protection(killSwitch: true, ipv4Only: ipv4Only)
            XCTAssertTrue(blocking.blocksBeforeTunnel)
            XCTAssertTrue(blocking.retainsProtectionAfterFailure)
        }
        // IPv4 would leave in clear under a VPN shown connected.
        let ipv4Only = try protection(killSwitch: false, ipv4Only: true)
        XCTAssertTrue(ipv4Only.blocksBeforeTunnel)
        XCTAssertFalse(ipv4Only.retainsProtectionAfterFailure)
        let open = try protection(killSwitch: false, ipv4Only: false)
        XCTAssertFalse(open.blocksBeforeTunnel)
        XCTAssertFalse(open.retainsProtectionAfterFailure)
    }

    func testAnApplicationThatAsksDrivesTheRecoveryUntilItIsGone() {
        let limit = RecoverySchedule.applicationSilenceMs
        XCTAssertEqual(recoveryStep(requestWaiting: true), .leaveToApplication(againAfterMs: limit))
        XCTAssertEqual(
            recoveryStep(replayPending: false, requestWaiting: true, silentForMs: limit),
            .leaveToApplication(againAfterMs: limit))
        XCTAssertEqual(recoveryStep(replayPending: false), .leaveToApplication(againAfterMs: limit))
        XCTAssertEqual(
            recoveryStep(replayPending: false, silentForMs: limit - 1), .leaveToApplication(againAfterMs: 1))
        XCTAssertEqual(recoveryStep(replayPending: false, silentForMs: limit), .replay)
        XCTAssertEqual(recoveryStep(hasRecord: false, replayPending: false, silentForMs: limit), .wait)
    }

    func testFailedReplaysAreSpacedAndTheLastDelayRepeats() {
        var schedule = RecoverySchedule()
        let delays = (0..<8).map { _ in schedule.delayAfterFailure() }
        XCTAssertEqual(delays, [5_000, 15_000, 30_000, 60_000, 120_000, 300_000, 300_000, 300_000])
    }

    func testANetworkChangeIsNeverDropped() {
        var schedule = RecoverySchedule()
        XCTAssertEqual(schedule.delayAfterNetworkChange(nowMs: 50), 0)
        for _ in 0..<6 { _ = schedule.delayAfterFailure() }
        schedule.attemptStarted(nowMs: 1_000)
        // Too soon after an attempt: postponed, and the delays start over.
        XCTAssertEqual(schedule.delayAfterNetworkChange(nowMs: 1_200), 4_800)
        XCTAssertEqual(schedule.delayAfterFailure(), 5_000)
        XCTAssertEqual(schedule.delayAfterNetworkChange(nowMs: 6_000), 0)
    }

    func testAServerThatEndsEverySessionIsNotAskedInALoop() {
        var schedule = RecoverySchedule()
        XCTAssertEqual(schedule.delayAfterEngineStop(nowMs: 10), 0)
        schedule.attemptStarted(nowMs: 100)
        XCTAssertEqual(schedule.delayAfterEngineStop(nowMs: 2_100), 5_000)
        schedule.attemptStarted(nowMs: 7_100)
        XCTAssertEqual(schedule.delayAfterEngineStop(nowMs: 9_100), 15_000)
        // A session that held recovers at once.
        schedule.attemptStarted(nowMs: 24_100)
        XCTAssertEqual(schedule.delayAfterEngineStop(nowMs: 24_100 + RecoverySchedule.settledMs), 0)
        XCTAssertEqual(schedule.delayAfterFailure(), 5_000)
    }

    func testTheRestoreRecordNamesItsOwnerAndAccount() {
        XCTAssertEqual(RestorePolicy.owner(ofRecord: "wireguard.connect"), .wireguard)
        XCTAssertEqual(RestorePolicy.owner(ofRecord: "wireguard.connectStealth"), .stealth)
        XCTAssertEqual(RestorePolicy.owner(ofRecord: "wireguard.connectAmneziaWg"), .amneziawg)
        XCTAssertEqual(RestorePolicy.owner(ofRecord: "openvpn.importAndConnect"), .openvpn)
        XCTAssertNil(RestorePolicy.owner(ofRecord: "wireguard.prepareConnection"))

        let bound = TunnelRequest(
            method: "wireguard.connect",
            secret: .object(["binding": .object(["account": .string("account-1")])]))
        XCTAssertEqual(RestorePolicy.account(of: bound), "account-1")
        XCTAssertNil(RestorePolicy.account(of: TunnelRequest(method: "wireguard.connect", secret: .string("key"))))
        XCTAssertNil(RestorePolicy.account(of: TunnelRequest(method: "wireguard.connect")))
    }

    func testOnlyWhatARecordConnectsWithEndsIt() {
        let records = [
            "wireguard.connect", "wireguard.connectStealth", "wireguard.connectAmneziaWg", "openvpn.importAndConnect",
        ]
        let cleared: [String: [String]] = [
            "wireguard.disconnect": records,
            "openvpn.disconnect": records,
            "wireguard.resetIdentity": ["wireguard.connect", "wireguard.connectStealth"],
            "wireguard.recreateIdentityForAccount": ["wireguard.connect", "wireguard.connectStealth"],
            // Sent in the background while another protocol is connected.
            "wireguard.resetAmneziaWgIdentity": ["wireguard.connectAmneziaWg"],
            "openvpn.deleteProfile": ["openvpn.importAndConnect"],
            // The change of server that follows may never succeed.
            "wireguard.suspendForMigration": [],
            "openvpn.suspendForMigration": [],
        ]
        for (method, expected) in cleared {
            XCTAssertEqual(records.filter { RestorePolicy.clearsRecord(method, of: $0) }, expected, method)
        }
    }

    func testAnAmneziaWgReconnectFromTheSavedProfileLeavesARecord() throws {
        let binding: JSONValue = .object(["account": .string("account-1")])
        let profile: [String: JSONValue] = [
            "args": .object([
                "accountId": .string("account-1"), "killSwitch": .bool(false), "ipv4Only": .bool(false),
            ]),
            "privateKey": .string("synthetic"),
            "binding": binding,
        ]
        func record(_ profile: [String: JSONValue]) -> TunnelRequest? {
            RestorePolicy.amneziaWgRecord(
                from: TunnelRequest(
                    method: "wireguard.reconnect", args: .object(["ipv4Only": .bool(true)]),
                    secret: .object(["privateKey": .string("other"), "amneziaWgProfile": .object(profile)])),
                protection: ["killSwitch": .bool(true), "ipv4Only": .bool(true), "splitTunnelMode": .string("off")])
        }
        let saved = try XCTUnwrap(record(profile))
        XCTAssertEqual(saved.method, "wireguard.connectAmneziaWg")
        XCTAssertEqual(saved.args?["accountId"]?.stringValue, "account-1")
        // The protection of the session, not the older one of the profile.
        XCTAssertEqual(saved.args?["killSwitch"]?.boolValue, true)
        XCTAssertEqual(saved.args?["ipv4Only"]?.boolValue, true)
        XCTAssertNil(saved.args?["splitTunnelMode"])
        XCTAssertEqual(saved.secret?["privateKey"]?.stringValue, "synthetic")
        XCTAssertEqual(RestorePolicy.account(of: saved), "account-1")

        for key in profile.keys {
            var incomplete = profile
            incomplete[key] = nil
            XCTAssertNil(record(incomplete), key)
        }
        XCTAssertNil(RestorePolicy.amneziaWgRecord(
            from: TunnelRequest(method: "wireguard.reconnect"), protection: [:]))
    }

    func testAReplayUsesTheProtectionOfTheSession() throws {
        let protection: [String: JSONValue] = [
            "killSwitch": .bool(true), "ipv4Only": .bool(true), "splitTunnelMode": .string("off"),
            "splitTunnelRoutes": .array([]),
        ]
        func arguments(_ method: String) throws -> [String: JSONValue] {
            let record = TunnelRequest(
                method: method,
                args: .object([
                    "serverEndpoint": .string("203.0.113.7:51820"), "ipv4Only": .bool(false),
                    "splitTunnelMode": .string("include"),
                ]),
                secret: .string("synthetic"))
            let replay = RestorePolicy.replay(of: record, protection: protection)
            XCTAssertEqual(replay.method, method)
            XCTAssertEqual(replay.secret?.stringValue, "synthetic")
            return try XCTUnwrap(replay.args?.objectValue)
        }
        let wireguard = try arguments("wireguard.connect")
        XCTAssertEqual(wireguard["serverEndpoint"]?.stringValue, "203.0.113.7:51820")
        XCTAssertEqual(wireguard["killSwitch"]?.boolValue, true)
        XCTAssertEqual(wireguard["ipv4Only"]?.boolValue, true)
        XCTAssertEqual(wireguard["splitTunnelMode"]?.stringValue, "off")
        XCTAssertNotNil(wireguard["splitTunnelRoutes"])

        let amneziaWg = try arguments("wireguard.connectAmneziaWg")
        XCTAssertEqual(amneziaWg["ipv4Only"]?.boolValue, true)
        XCTAssertEqual(amneziaWg["splitTunnelMode"]?.stringValue, "include")
        XCTAssertNil(amneziaWg["splitTunnelRoutes"])
    }

    func testStealthRelayAddressCorpus() throws {
        struct Corpus: Decodable {
            let profile: [String: JSONValue]
            let addresses: [String: Bool]
        }
        let url = try XCTUnwrap(Bundle(for: type(of: self)).url(
            forResource: "stealth_relay_addresses", withExtension: "json"))
        let corpus = try JSONDecoder().decode(Corpus.self, from: Data(contentsOf: url))
        XCTAssertFalse(corpus.addresses.isEmpty)
        for (address, accepted) in corpus.addresses {
            var profile = corpus.profile
            profile["address"] = .string(address)
            XCTAssertEqual(StealthProfile.isValid(profile), accepted, address)
        }
    }

    func testARenewedStealthAccessReplacesTheEntryOfItsOwnRecord() throws {
        func entry(_ address: String, _ type: String, _ shortId: String) -> JSONValue {
            .object([
                "address": .string(address), "port": .int(443), "type": .string(type), "shortId": .string(shortId),
            ])
        }
        let identity: [String: JSONValue] = [
            "accountId": .string("account-1"), "deviceId": .string("device-1"),
            "clientPublicKey": .string("client"), "serverPublicKey": .string("server"),
        ]
        func record(_ method: String, _ used: JSONValue) -> TunnelRequest {
            var arguments = identity
            arguments["stealth"] = used
            arguments["killSwitch"] = .bool(true)
            return TunnelRequest(
                method: method, args: .object(arguments), secret: .string("synthetic"), epoch: "epoch-1")
        }
        func renewal(_ entries: [JSONValue], _ changes: [String: JSONValue] = [:]) -> TunnelRequest {
            var arguments = identity.merging(changes) { $1 }
            arguments["entries"] = .array(entries)
            return TunnelRequest(method: TunnelMethod.sessionRenewStealth, args: .object(arguments))
        }
        let old = record("wireguard.connectStealth", entry("203.0.113.2", "xhttp", "aa"))
        let entries = [
            entry("203.0.113.1", "raw", "bb"), entry("203.0.113.2", "raw", "bb"), entry("203.0.113.2", "xhttp", "bb"),
        ]

        // The entry that worked, with its new credentials; the rest stays.
        let renewed = try XCTUnwrap(RestorePolicy.renewStealth(old, with: renewal(entries)))
        XCTAssertEqual(renewed.args?["stealth"], entries[2])
        XCTAssertEqual(renewed.method, "wireguard.connectStealth")
        XCTAssertEqual(renewed.args?["killSwitch"]?.boolValue, true)
        XCTAssertEqual(renewed.secret?.stringValue, "synthetic")
        XCTAssertEqual(renewed.epoch, "epoch-1")
        // That entry is gone: the first one.
        XCTAssertEqual(
            RestorePolicy.renewStealth(old, with: renewal([entries[0]]))?.args?["stealth"], entries[0])

        // Nothing to write, or not the connection of the record.
        XCTAssertNil(RestorePolicy.renewStealth(renewed, with: renewal(entries)))
        XCTAssertNil(RestorePolicy.renewStealth(old, with: renewal([])))
        XCTAssertNil(RestorePolicy.renewStealth(record("wireguard.connect", entries[0]), with: renewal(entries)))
        for key in identity.keys {
            XCTAssertNil(RestorePolicy.renewStealth(old, with: renewal(entries, [key: .string("other")])), key)
        }
    }

    func testAStartThatTheApplicationGaveUpIsRefused() {
        let request = TunnelRequest(method: "wireguard.prepareConnection", epoch: "epoch-1")
        // The start itself, and one of a session that goes on.
        XCTAssertFalse(RestorePolicy.isAbandoned(request, epoch: "epoch-1", released: false))
        // macOS makes it again after its failure was reported, or after a
        // Disconnect.
        XCTAssertTrue(RestorePolicy.isAbandoned(request, epoch: "epoch-2", released: true))
        XCTAssertTrue(RestorePolicy.isAbandoned(
            TunnelRequest(method: "wireguard.prepareConnection"), epoch: "epoch-2", released: true))
        // The next connection of the user, while the extension still reads
        // the release that it replaced, or the configuration before that.
        XCTAssertFalse(RestorePolicy.isAbandoned(request, epoch: "epoch-1", released: true))
        XCTAssertFalse(RestorePolicy.isAbandoned(request, epoch: "epoch-0", released: false))
    }

    func testARecordOfAnEarlierEpochIsNotUsed() throws {
        let record = TunnelRequest(method: "wireguard.connect", epoch: "epoch-1")
        XCTAssertTrue(RestorePolicy.isCurrent(record, epoch: "epoch-1"))
        XCTAssertFalse(RestorePolicy.isCurrent(record, epoch: "epoch-2"))
        XCTAssertFalse(RestorePolicy.isCurrent(record, epoch: nil))
        // Made before any epoch was saved.
        let older = TunnelRequest(method: "wireguard.connect")
        XCTAssertTrue(RestorePolicy.isCurrent(older, epoch: nil))
        XCTAssertFalse(RestorePolicy.isCurrent(older, epoch: "epoch-1"))

        // Every form of the record keeps it.
        XCTAssertEqual(try TunnelRequest.decode(record.encoded()).epoch, "epoch-1")
        XCTAssertEqual(RestorePolicy.replay(of: record, protection: [:]).epoch, "epoch-1")
        let reconnect = TunnelRequest(
            method: "wireguard.reconnect",
            secret: .object(["amneziaWgProfile": .object([
                "args": .object(["accountId": .string("account-1")]),
                "privateKey": .string("synthetic"),
                "binding": .object(["account": .string("account-1")]),
            ])]),
            epoch: "epoch-1")
        XCTAssertEqual(RestorePolicy.amneziaWgRecord(from: reconnect, protection: [:])?.epoch, "epoch-1")
    }

    func testNewManagersDoNotShareTheRestoreRecordOfAnEarlierConfiguration() throws {
        let protection = try XCTUnwrap(ProtectionOptions.decode(["killSwitch": .bool(true)]))
        let plan = SessionPlan(owner: .wireguard, protection: protection)
        let first = plan.providerConfiguration(over: nil)
        let epoch = try XCTUnwrap(SavedEpoch.of(first))
        XCTAssertNotNil(SavedEpoch.of(plan.providerConfiguration(over: [:])))
        let old = TunnelRequest(method: "wireguard.connect", epoch: epoch)
        XCTAssertEqual(SavedEpoch.of(plan.providerConfiguration(over: first)), epoch)
        XCTAssertFalse(RestorePolicy.isCurrent(old, epoch: SavedEpoch.of(SavedEpoch.released(first))))

        // The manager was removed, but the provider's directory survived.
        let next = try XCTUnwrap(SavedEpoch.of(plan.providerConfiguration(over: nil)))
        XCTAssertNotEqual(epoch, next)
        XCTAssertFalse(RestorePolicy.isCurrent(old, epoch: next))
        XCTAssertFalse(RestorePolicy.isCurrent(TunnelRequest(method: "wireguard.connect"), epoch: next))
        XCTAssertEqual(RestorePolicy.recoveryStep(
            killSwitch: true, hasRecord: RestorePolicy.isCurrent(old, epoch: next),
            replayPending: false, requestWaiting: false, applicationSilentForMs: 180_000), .wait)
    }

    func testTakingOverAnotherUsersManagerAlwaysChangesTheRestoreEpoch() throws {
        let protection = try XCTUnwrap(ProtectionOptions.decode(["killSwitch": .bool(true)]))
        let plan = SessionPlan(owner: .wireguard, protection: protection)
        for var previous in [plan.providerConfiguration, plan.providerConfiguration(over: nil)] {
            previous[TunnelIPC.configurationUserKey] = "other-uid"
            let old = TunnelRequest(method: "wireguard.connect", epoch: SavedEpoch.of(previous))
            let next = plan.providerConfiguration(over: previous)
            XCTAssertEqual(next[TunnelIPC.configurationUserKey] as? String, AutomaticResume.currentUser)
            XCTAssertFalse(RestorePolicy.isCurrent(old, epoch: try XCTUnwrap(SavedEpoch.of(next))))
            previous[TunnelIPC.configurationUserKey] = nil
            XCTAssertNotNil(SavedEpoch.of(plan.providerConfiguration(over: previous)))
        }
    }

    func testFailedInvalidationIsReportedAndRetriedBeforeAnotherConnection() throws {
        let suite = "RestoreInvalidation-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let manager = NETunnelProviderManager()
        let configuration = NETunnelProviderProtocol()
        configuration.providerBundleIdentifier = TunnelController.providerBundleIdentifier
        configuration.providerConfiguration = [
            TunnelIPC.configurationEpochKey: "earlier",
            TunnelIPC.configurationOwnerKey: TunnelOwner.openvpn.rawValue,
            TunnelIPC.configurationUserKey: AutomaticResume.currentUser,
        ]
        manager.protocolConfiguration = configuration
        manager.isEnabled = true
        manager.isOnDemandEnabled = true
        let old = TunnelRequest(method: "openvpn.importAndConnect", epoch: "earlier")
        var loads = 0
        var saves = 0
        let refused = NSError(domain: "SyntheticFailure", code: 1)
        var environment = TunnelEnvironment()
        environment.defaults = defaults
        environment.isRemoved = { false }
        environment.status = { _ in .disconnected }
        environment.loadAll = { complete in
            loads += 1
            if loads == 1 { complete(nil, refused) } else { complete([manager], nil) }
        }
        environment.save = { _, complete in
            saves += 1
            complete(saves == 1 ? refused : nil)
        }
        environment.reload = { _, complete in complete(nil) }
        let finished = expectation(description: "invalidation prior to admission")
        let original = TunnelController(environment: environment)
        let relaunched = TunnelController(environment: environment)
        original.forgetRestoreRecord { readError in
            XCTAssertNotNil(readError)
            XCTAssertEqual(saves, 0)
            relaunched.admitRequest(automaticResume: false) { writeError in
                XCTAssertNotNil(writeError)
                XCTAssertEqual(saves, 1)
                relaunched.admitRequest(automaticResume: false) { finalError in
                    XCTAssertNil(finalError)
                    XCTAssertEqual(saves, 2)
                    let saved = (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
                    XCTAssertNotNil(SavedEpoch.of(saved))
                    XCTAssertFalse(RestorePolicy.isCurrent(old, epoch: SavedEpoch.of(saved)))
                    XCTAssertTrue(manager.isOnDemandEnabled)
                    finished.fulfill()
                }
            }
        }
        wait(for: [finished], timeout: 5)
    }

    func testOnlyAReleaseOrARemovedIdentityRenewsAnExistingEpoch() throws {
        let protection = try XCTUnwrap(ProtectionOptions.decode(["killSwitch": JSONValue.bool(true)]))
        let plan = SessionPlan(owner: .wireguard, protection: protection)
        // A legacy manager keeps its matching pre-epoch record.
        XCTAssertNil(SavedEpoch.of(plan.providerConfiguration(over: plan.providerConfiguration)))

        let renewed = SavedEpoch.renewed(plan.providerConfiguration)
        let epoch = try XCTUnwrap(SavedEpoch.of(renewed))
        XCTAssertNil(renewed[TunnelIPC.configurationReleasedKey])
        XCTAssertEqual(renewed[TunnelIPC.configurationOwnerKey] as? String, "wireguard")

        let released = SavedEpoch.released(renewed)
        XCTAssertEqual(released[TunnelIPC.configurationReleasedKey] as? Bool, true)
        let afterRelease = try XCTUnwrap(SavedEpoch.of(released))
        XCTAssertNotEqual(afterRelease, epoch)

        // The next connection keeps it, without the marker.
        let next = plan.providerConfiguration(over: released)
        XCTAssertEqual(SavedEpoch.of(next), afterRelease)
        XCTAssertNil(next[TunnelIPC.configurationReleasedKey])
        XCTAssertEqual(NSDictionary(dictionary: next), NSDictionary(dictionary: plan.providerConfiguration(over: next)))
    }

    func testStopReasonsAndWhatAStopRecords() {
        XCTAssertEqual(StopKind(.userInitiated), .user)
        XCTAssertEqual(StopKind(.userLogout), .session)
        XCTAssertEqual(StopKind(.userSwitch), .session)
        XCTAssertEqual(StopKind(.configurationDisabled), .configuration)
        XCTAssertEqual(StopKind(.configurationRemoved), .configuration)
        XCTAssertEqual(StopKind(.providerFailed), .other)
        XCTAssertEqual(StopKind(.superceded), .other)
        XCTAssertEqual(StopKind(.appUpdate), .other)
        XCTAssertEqual(StopKind(NEProviderStopReason.none), .other)

        XCTAssertTrue(RestorePolicy.releasesAtStop(.configuration))
        XCTAssertFalse(RestorePolicy.releasesAtStop(.user))
        XCTAssertFalse(RestorePolicy.releasesAtStop(.session))
        XCTAssertFalse(RestorePolicy.releasesAtStop(.other))

        XCTAssertEqual(
            RestorePolicy.sessionEnd(stoppedBy: .user, released: false, previous: nil, boot: "boot-1", nowMs: 5),
            SessionEnd(state: .stopped, stop: .user, boot: "boot-1", atMs: 5))
        XCTAssertEqual(
            RestorePolicy.sessionEnd(stoppedBy: .configuration, released: false, previous: nil, boot: "boot-1").state,
            .released)
        XCTAssertEqual(
            RestorePolicy.sessionEnd(stoppedBy: .user, released: true, previous: nil, boot: "boot-1").state,
            .released)
        // The stop that follows the application's Disconnect never undoes
        // its release.
        let disconnected = SessionEnd(state: .released, stop: nil, boot: "boot-1")
        XCTAssertEqual(
            RestorePolicy.sessionEnd(stoppedBy: .user, released: false, previous: disconnected, boot: "boot-1").state,
            .released)
        let running = SessionEnd(state: .running, stop: nil, boot: "boot-1")
        XCTAssertEqual(
            RestorePolicy.sessionEnd(stoppedBy: .session, released: false, previous: running, boot: "boot-1"),
            SessionEnd(state: .stopped, stop: .session, boot: "boot-1"))
    }

    func testTheSessionLedgerFormat() throws {
        let end = SessionEnd(state: .stopped, stop: .user, boot: "boot-1", atMs: 1_234)
        let data = try JSONEncoder().encode(end)
        XCTAssertEqual(try JSONDecoder().decode(SessionEnd.self, from: data), end)
        let object = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        XCTAssertEqual(object?["state"] as? String, "stopped")
        XCTAssertEqual(object?["stop"] as? String, "user")
        XCTAssertEqual(
            try JSONDecoder().decode(SessionEnd.self, from: Data(#"{"state":"released"}"#.utf8)),
            SessionEnd(state: .released, stop: nil, boot: nil))
        XCTAssertThrowsError(try JSONDecoder().decode(SessionEnd.self, from: Data(#"{"state":"paused"}"#.utf8)))
    }

    func testRefusalsOfAStartWithoutTheApplicationSurviveTheSystem() {
        let codes = [(RestorePolicy.stoppedOutsideApp, 28), (RestorePolicy.startRequiresApp, 29)]
        for (code, number) in codes {
            let nsError = TunnelError(code).nsError
            XCTAssertEqual(nsError.code, number)
            XCTAssertEqual(TunnelError(nsError: nsError)?.code, code)
            // NetworkExtension may report the provider's error underneath
            // its own.
            let wrapped = NSError(
                domain: "NEVPNConnectionErrorDomain", code: 12, userInfo: [NSUnderlyingErrorKey: nsError])
            XCTAssertEqual(TunnelError(systemError: wrapped)?.code, code)
            XCTAssertEqual(TunnelController.sessionStartError(wrapped).code, code)
        }
        XCTAssertNil(TunnelError(systemError: nil))
        XCTAssertNil(TunnelError(systemError: NSError(domain: "NEVPNConnectionErrorDomain", code: 12, userInfo: nil)))
        XCTAssertEqual(TunnelController.sessionStartError(nil).code, "network_protection_failed")
    }

    func testOnlyDefinitiveSignalsLatchAStopOutsideTheApplication() {
        let refusal = TunnelError(RestorePolicy.stoppedOutsideApp).nsError
        let wrapped = NSError(
            domain: "NEVPNConnectionErrorDomain", code: 12, userInfo: [NSUnderlyingErrorKey: refusal])
        for error in [refusal, wrapped] {
            XCTAssertTrue(ExternalStop.latches(error: error, endedRunning: false, restartsOnDemand: true))
            XCTAssertTrue(ExternalStop.latches(error: error, endedRunning: false, restartsOnDemand: false))
            // A refusal never brings a session up: read when one that was
            // up ends (a crash, an update), it is an earlier one.
            XCTAssertFalse(ExternalStop.latches(error: error, endedRunning: true, restartsOnDemand: false))
            XCTAssertFalse(ExternalStop.latches(error: error, endedRunning: true, restartsOnDemand: true))
        }
        // A failure is not a stop.
        XCTAssertFalse(ExternalStop.latches(
            error: TunnelError("tunnel_failure").nsError, endedRunning: true, restartsOnDemand: false))
        XCTAssertFalse(ExternalStop.latches(
            error: TunnelError(RestorePolicy.startRequiresApp).nsError, endedRunning: false, restartsOnDemand: false))
        XCTAssertFalse(ExternalStop.latches(
            error: NSError(domain: "NEVPNConnectionErrorDomain", code: 12, userInfo: nil),
            endedRunning: true, restartsOnDemand: false))
        // A clean stop is the user's unless on-demand restarts the session:
        // the provider then decides.
        XCTAssertTrue(ExternalStop.latches(error: nil, endedRunning: true, restartsOnDemand: false))
        XCTAssertFalse(ExternalStop.latches(error: nil, endedRunning: true, restartsOnDemand: true))
        XCTAssertFalse(ExternalStop.latches(error: nil, endedRunning: false, restartsOnDemand: false))
    }

    func testAnAutomaticResumeIsRefusedOnlyForARefusalOfItsOwnWait() {
        let refusal = TunnelError(RestorePolicy.stoppedOutsideApp).nsError
        let wrapped = NSError(
            domain: "NEVPNConnectionErrorDomain", code: 12, userInfo: [NSUnderlyingErrorKey: refusal])
        for error in [refusal, wrapped] {
            XCTAssertTrue(ExternalStop.refusesResume(error: error, endedRunning: false))
            // Read once a session that was up ended (an update of the
            // extension, a wake): an earlier refusal, which neither refuses
            // the resume nor latches.
            XCTAssertFalse(ExternalStop.refusesResume(error: error, endedRunning: true))
        }
        XCTAssertFalse(ExternalStop.refusesResume(error: nil, endedRunning: false))
        XCTAssertFalse(ExternalStop.refusesResume(error: nil, endedRunning: true))
        XCTAssertFalse(ExternalStop.refusesResume(
            error: TunnelError(RestorePolicy.startRequiresApp).nsError, endedRunning: false))
        XCTAssertFalse(ExternalStop.refusesResume(error: TunnelError("tunnel_failure").nsError, endedRunning: false))
    }

    func testTheSameEndNotifiedTwiceIsOneEnd() {
        func latches(_ sessions: inout ObservedSessions, _ notice: ObservedSessions.Notice, refused: Bool) -> Bool {
            let error = refused ? TunnelError(RestorePolicy.stoppedOutsideApp).nsError : nil
            let trusted = sessions.settle(notice, refused: refused)
            return ExternalStop.latches(
                error: error, endedRunning: refused ? !trusted : notice.endedRunning, restartsOnDemand: true)
        }

        // An earlier refusal, still returned after a session that worked.
        var sessions = ObservedSessions()
        XCTAssertFalse(sessions.isObserving)
        sessions.note(.connected)
        XCTAssertTrue(sessions.isObserving)
        XCTAssertTrue(sessions.isUp)
        let end = sessions.note(.disconnected)
        XCTAssertTrue(end.endedRunning)
        let again = sessions.note(.disconnected)
        XCTAssertFalse(again.endedRunning)
        // Whichever answer comes first.
        XCTAssertFalse(latches(&sessions, again, refused: true))
        XCTAssertFalse(latches(&sessions, end, refused: true))
        XCTAssertFalse(sessions.trustsRefusal)
        let third = sessions.note(.disconnected)
        XCTAssertFalse(latches(&sessions, third, refused: true))

        // The end was clean, so the refusal is new: on-demand's start came
        // and went before a notification.
        sessions = ObservedSessions()
        sessions.note(.connected)
        let clean = sessions.note(.disconnected)
        XCTAssertFalse(latches(&sessions, clean, refused: false))
        XCTAssertTrue(sessions.trustsRefusal)
        let refused = sessions.note(.disconnected)
        XCTAssertTrue(latches(&sessions, refused, refused: true))

        // A start seen since: its refusal counts, also when it is read after
        // a later start.
        sessions = ObservedSessions()
        sessions.note(.connected)
        sessions.note(.disconnected)
        sessions.note(.connecting)
        let start = sessions.note(.disconnected)
        XCTAssertFalse(start.endedRunning)
        sessions.note(.connecting)
        XCTAssertTrue(latches(&sessions, start, refused: true))

        // The notification of an end that already reads the next start.
        sessions = ObservedSessions()
        sessions.note(.connected)
        sessions.note(.connecting)
        XCTAssertFalse(sessions.isUp)
        XCTAssertTrue(sessions.trustsRefusal)
        sessions.note(.reasserting)
        XCTAssertFalse(sessions.trustsRefusal)
    }

    func testAnAutomaticResumeLeavesWhatTheUserOrAnotherAccountDid() {
        func decide(
            running: Bool = false, anotherUser: Bool = false, resumes: Bool = true,
            saved: Bool = true, enabled: Bool = true, released: Bool = false
        ) -> AutomaticResume.Decision {
            AutomaticResume.decide(
                running: running, anotherUser: anotherUser, resumes: resumes,
                saved: saved, enabled: enabled, released: released)
        }
        XCTAssertEqual(decide(), .allowed)
        XCTAssertEqual(decide(running: true), .allowed)

        // The other account's tunnel, or its kill switch that waits.
        XCTAssertEqual(decide(running: true, anotherUser: true), .usedByAnotherUser)
        XCTAssertEqual(decide(running: true, anotherUser: true, resumes: false), .usedByAnotherUser)
        XCTAssertEqual(decide(anotherUser: true), .stopped)

        // Its Disconnect of the session that this account connected.
        XCTAssertEqual(decide(released: true), .stopped)
        // The configuration was removed, or another VPN enabled.
        XCTAssertEqual(decide(saved: false, enabled: false), .stopped)
        XCTAssertEqual(decide(enabled: false), .stopped)
        XCTAssertEqual(decide(running: true, enabled: false), .stopped)
        XCTAssertEqual(decide(resumes: false, enabled: false), .stopped)

        // A connection at launch, or a first one, resumes nothing.
        XCTAssertEqual(decide(anotherUser: true, resumes: false), .allowed)
        XCTAssertEqual(decide(resumes: false, released: true), .allowed)
        XCTAssertEqual(decide(resumes: false, saved: false, enabled: false), .allowed)
    }

    func testTheConfigurationNamesTheAccountThatConnected() throws {
        let protection = try XCTUnwrap(ProtectionOptions.decode(["killSwitch": .bool(true)]))
        let saved = SessionPlan(owner: .wireguard, protection: protection)
            .providerConfiguration[TunnelIPC.configurationUserKey] as? String
        XCTAssertEqual(saved, String(getuid()))
        XCTAssertFalse(AutomaticResume.isAnotherUser(saved))
        XCTAssertTrue(AutomaticResume.isAnotherUser(String(getuid() + 1)))
        // Saved by an earlier version.
        XCTAssertFalse(AutomaticResume.isAnotherUser(nil))
    }

    func testTheReleaseOfAnOutsideStopIsSavedOnce() {
        // The rule goes off whoever saved it, or macOS starts again.
        for ofAnotherUser in [true, false] {
            for released in [true, false] {
                XCTAssertTrue(ExternalStop.owesRelease(
                    onDemand: true, released: released, ofAnotherUser: ofAnotherUser))
            }
        }
        // Already off: the marker alone is missing, then it is there.
        XCTAssertTrue(ExternalStop.owesRelease(onDemand: false, released: false, ofAnotherUser: false))
        XCTAssertFalse(ExternalStop.owesRelease(onDemand: false, released: true, ofAnotherUser: false))
        // The other account may be connecting with this configuration.
        XCTAssertFalse(ExternalStop.owesRelease(onDemand: false, released: false, ofAnotherUser: true))
    }

    func testAStopOutsideTheApplicationDuringAnOperation() {
        XCTAssertEqual(ExternalStop.handling(during: nil), .latchNow)
        // An automatic resume must not start a session over it.
        XCTAssertEqual(ExternalStop.handling(during: .automaticResume), .latchNow)
        // The user asked to connect.
        XCTAssertEqual(ExternalStop.handling(during: .userRequest), .ignore)
        XCTAssertEqual(ExternalStop.handling(during: .other), .latchAfterOperation)
    }

    func testADisconnectIsUnfinishedWhileItsSessionRuns() {
        let running: [NEVPNStatus] = [.connecting, .connected, .reasserting, .disconnecting]
        for status in running {
            XCTAssertTrue(ExternalStop.leavesDisconnectUnfinished(released: true, status: status))
            // No Disconnect: a session to resume.
            XCTAssertFalse(ExternalStop.leavesDisconnectUnfinished(released: false, status: status))
        }
        // The marker stays saved after a Disconnect: alone, it must not hold
        // up a later launch connection.
        XCTAssertFalse(ExternalStop.leavesDisconnectUnfinished(released: true, status: .disconnected))
        XCTAssertFalse(ExternalStop.leavesDisconnectUnfinished(released: true, status: .invalid))
    }

    func testAWindowClosedInFullScreenLeavesItFirst() {
        XCTAssertEqual(WindowHiding.step(fullScreen: false, inTransition: false), .hide)
        XCTAssertEqual(WindowHiding.step(fullScreen: true, inTransition: false), .leaveFullScreen)
        XCTAssertEqual(WindowHiding.step(fullScreen: true, inTransition: true), .waitForTransition)
        XCTAssertEqual(WindowHiding.step(fullScreen: false, inTransition: true), .waitForTransition)
    }

    // MARK: The system extension

    private func extensionError(_ code: Int) -> NSError {
        NSError(domain: OSSystemExtensionErrorDomain, code: code)
    }

    func testTheAnswersToAnActivation() {
        XCTAssertEqual(ExtensionAnswer.errorDomain, OSSystemExtensionErrorDomain)
        // The delegate's own `.cancel`: the installed extension is kept.
        XCTAssertNil(ExtensionAnswer.activation(extensionError(OSSystemExtensionError.Code.requestCanceled.rawValue)))
        XCTAssertEqual(
            ExtensionAnswer.activation(
                extensionError(OSSystemExtensionError.Code.unsupportedParentBundleLocation.rawValue)),
            TunnelError("application_location_required"))
        let forbidden = OSSystemExtensionError.Code.forbiddenBySystemPolicy.rawValue
        XCTAssertEqual(
            ExtensionAnswer.activation(extensionError(forbidden)),
            TunnelError.stage("extension_blocked_by_policy", "system_extension_activation", osError: forbidden))
        let unsigned = OSSystemExtensionError.Code.codeSignatureInvalid.rawValue
        XCTAssertEqual(
            ExtensionAnswer.activation(extensionError(unsigned)),
            TunnelError.stage("extension_install_failed", "system_extension_activation", osError: unsigned))
        // The same numbers mean nothing in another domain.
        let other = NSError(domain: NSCocoaErrorDomain, code: OSSystemExtensionError.Code.requestCanceled.rawValue)
        XCTAssertEqual(ExtensionAnswer.activation(other)?.code, "extension_install_failed")
    }

    func testOnlyABuildWithoutOpenVpnSaysThatItIsNotAvailable() {
        XCTAssertFalse(SystemExtensionActivator.includesOpenVpn(["FuzeOpenVpnEnabled": "NO"]))
        XCTAssertTrue(SystemExtensionActivator.includesOpenVpn(["FuzeOpenVpnEnabled": "YES"]))
        // An extension built before the key, or unreadable.
        XCTAssertTrue(SystemExtensionActivator.includesOpenVpn([:]))
        XCTAssertTrue(SystemExtensionActivator.includesOpenVpn(nil))
    }

    func testTheAnswersToADeactivation() {
        XCTAssertEqual(ExtensionAnswer.removal(.completed), .done)
        XCTAssertEqual(ExtensionAnswer.removal(.willCompleteAfterReboot), .afterRestart)
        // Never approved, or already removed: nothing is left to remove.
        XCTAssertEqual(
            ExtensionAnswer.deactivation(extensionError(OSSystemExtensionError.Code.extensionNotFound.rawValue)),
            .success(.done))
        let refused = OSSystemExtensionError.Code.authorizationRequired.rawValue
        XCTAssertEqual(
            ExtensionAnswer.deactivation(extensionError(refused)),
            .failure(TunnelError.stage(
                "extension_uninstall_failed", "system_extension_deactivation", osError: refused)))
    }

    func testProviderCancellationTargetsOneRequestEvenAcrossPreparationAndConnect() {
        let attempt = ConnectAttempt(family: .wireguard)
        XCTAssertNil(attempt.providerRequestID)
        let preparation = attempt.beginProviderRequest()
        XCTAssertNotNil(UUID(uuidString: preparation))
        XCTAssertEqual(attempt.providerRequestID, preparation)
        attempt.endProviderRequest()
        XCTAssertNil(attempt.providerRequestID)
        let connect = attempt.beginProviderRequest()
        XCTAssertNotEqual(connect, preparation)
        XCTAssertEqual(attempt.providerRequestID, connect)
        attempt.endProviderRequest()
        XCTAssertNil(attempt.providerRequestID)
    }

    func testACancelledAttemptLeavesTheWaitForTheExtension() {
        // macOS replaces the extension and has not answered yet.
        var answer: ((TunnelError?) -> Void)?
        var ended: [TunnelError?] = []
        let attempt = ConnectAttempt(family: .wireguard)
        CancellableStep.run(attempt, { answer = $0 }) { ended.append($0) }
        XCTAssertNotNil(answer)
        XCTAssertTrue(ended.isEmpty)
        attempt.cancel()
        XCTAssertEqual(ended, [TunnelError("connection_cancelled")])
        // Its late answer changes nothing.
        answer?(nil)
        XCTAssertEqual(ended.count, 1)

        // Cancelled after the answer: the step is over.
        let answered = ConnectAttempt(family: .openvpn)
        ended = []
        CancellableStep.run(answered, { $0(nil) }) { ended.append($0) }
        answered.cancel()
        XCTAssertEqual(ended, [nil])

        // Cancelled before: macOS is not asked.
        var asked = false
        ended = []
        CancellableStep.run(attempt, { _ in asked = true }) { ended.append($0) }
        XCTAssertFalse(asked)
        XCTAssertEqual(ended, [TunnelError("connection_cancelled")])
    }

    func testOnlyAStartThatTheProviderDidNotExplainAsksForTheExtensionAgain() {
        let silent = NSError(domain: "NEVPNConnectionErrorDomainPlugin", code: 6)
        XCTAssertTrue(TunnelController.isUnexplainedStartFailure(TunnelController.sessionStartError(silent)))
        XCTAssertTrue(TunnelController.isUnexplainedStartFailure(TunnelController.sessionStartError(nil)))
        // The provider answered, so the extension runs.
        let answered = TunnelError("network_protection_failed").nsError
        XCTAssertFalse(TunnelController.isUnexplainedStartFailure(TunnelController.sessionStartError(answered)))
        XCTAssertFalse(TunnelController.isUnexplainedStartFailure(TunnelError("connection_cancelled")))
        XCTAssertFalse(TunnelController.isUnexplainedStartFailure(
            TunnelError.stage("network_protection_failed", "vpn_configuration")))
    }

    func testTheTraceIsReadBeforeAStopThatNeverWaitsForItLong() {
        var steps: [String] = []
        BoundedStep.run(limit: 0.05, { done in
            steps.append("trace")
            done()
        }, then: { steps.append("stop") })
        XCTAssertEqual(steps, ["trace", "stop"])

        // An extension that never answers, and one that answers too late.
        let stopped = expectation(description: "stopped without the trace")
        var late: (() -> Void)?
        BoundedStep.run(limit: 0.05, { late = $0 }, then: {
            steps.append("stop without")
            stopped.fulfill()
        })
        XCTAssertEqual(steps.count, 2)
        wait(for: [stopped], timeout: 5)
        late?()
        XCTAssertEqual(steps, ["trace", "stop", "stop without"])
    }

    func testTheActivityOutlivesASessionThatDartReconnects() {
        var hold = ActivityHold()
        // Nothing to protect before the first session.
        XCTAssertNil(hold.update(engaged: false, now: 0))
        XCTAssertFalse(hold.isHeld)
        XCTAssertNil(hold.update(engaged: true, now: 10))
        XCTAssertTrue(hold.isHeld)
        // The session ended: held while Dart's reconnect timers run.
        XCTAssertEqual(hold.update(engaged: false, now: 100), ActivityHold.afterSession)
        XCTAssertEqual(hold.update(engaged: false, now: 160), ActivityHold.afterSession - 60)
        XCTAssertTrue(hold.isHeld)
        // An attempt engages it again: its own end counts.
        XCTAssertNil(hold.update(engaged: true, now: 170))
        XCTAssertEqual(hold.update(engaged: false, now: 200), ActivityHold.afterSession)
        XCTAssertNil(hold.update(engaged: false, now: 200 + ActivityHold.afterSession))
        XCTAssertFalse(hold.isHeld)
        XCTAssertNil(hold.update(engaged: false, now: 1000))
    }

    // MARK: The on-demand rule around the application's starts and stops

    func testAStartNeverTurnsOffARuleThatIsOn() {
        // A failed resume of a blocked session must not open the block.
        XCTAssertTrue(OnDemandRule.staysOn(killSwitch: true, armed: true))
        // A first connection: nothing blocks before the session runs.
        XCTAssertFalse(OnDemandRule.staysOn(killSwitch: true, armed: false))
        // The user turned the kill switch off.
        XCTAssertFalse(OnDemandRule.staysOn(killSwitch: false, armed: true))
        XCTAssertFalse(OnDemandRule.staysOn(killSwitch: false, armed: false))
    }

    func testAFailedStartUnderTheRule() {
        let failure = TunnelError.stage("network_protection_failed", "session_start", osError: 7)
        for automaticResume in [true, false] {
            XCTAssertEqual(
                OnDemandRule.afterFailedStart(failure, automaticResume: automaticResume, trusted: true, starts: 1),
                .fail(failure))
        }
        // An on-demand start came first and was refused after a stop made
        // outside the application: the user's request starts again, an
        // automatic resume does not undo that stop.
        let refusal = TunnelError(RestorePolicy.stoppedOutsideApp)
        for trusted in [true, false] {
            XCTAssertEqual(
                OnDemandRule.afterFailedStart(refusal, automaticResume: false, trusted: trusted, starts: 1),
                .startAgain)
        }
        XCTAssertEqual(
            OnDemandRule.afterFailedStart(refusal, automaticResume: true, trusted: true, starts: 1), .refuse)
        // Maybe an earlier refusal returned again: the start failed, and the
        // rule stays on.
        let unanswered = TunnelError.stage("network_protection_failed", "session_start")
        XCTAssertEqual(
            OnDemandRule.afterFailedStart(refusal, automaticResume: true, trusted: false, starts: 1),
            .fail(unanswered))
        // It ends, with a code that Dart knows.
        let last = OnDemandRule.maximumStarts
        for code in [RestorePolicy.stoppedOutsideApp, RestorePolicy.startRequiresApp] {
            XCTAssertEqual(
                OnDemandRule.afterFailedStart(
                    TunnelError(code), automaticResume: false, trusted: true, starts: last),
                .fail(unanswered))
        }
    }

    func testTheRefusalOfAFailedStartCountsOnceAStartWasSeen() {
        // The session worked and ended by itself, macOS returns an earlier
        // refusal, and the start of the application never shows.
        var sessions = ObservedSessions()
        sessions.note(.connected)
        let end = sessions.note(.disconnected)
        XCTAssertFalse(sessions.trustsRefusalOfFailedStart)
        XCTAssertFalse(sessions.settle(end, refused: true))
        XCTAssertFalse(sessions.trustsRefusalOfFailedStart)
        // The start shows, then the extension refuses it.
        sessions.note(.connecting)
        XCTAssertTrue(sessions.trustsRefusalOfFailedStart)
        sessions.note(.disconnected)
        XCTAssertTrue(sessions.trustsRefusalOfFailedStart)

        // The end was read without a refusal: this one is new.
        sessions = ObservedSessions()
        sessions.note(.connected)
        let clean = sessions.note(.disconnected)
        XCTAssertFalse(sessions.settle(clean, refused: false))
        XCTAssertTrue(sessions.trustsRefusalOfFailedStart)

        // Nothing seen since the application opened. A notification still
        // tells of a refused start (trustsRefusal), a failed start does not.
        sessions = ObservedSessions()
        sessions.note(.disconnected)
        XCTAssertTrue(sessions.trustsRefusal)
        XCTAssertFalse(sessions.trustsRefusalOfFailedStart)
        sessions.note(.connecting)
        XCTAssertTrue(sessions.trustsRefusalOfFailedStart)
        // A session that is up was not refused.
        sessions.note(.connected)
        XCTAssertFalse(sessions.trustsRefusalOfFailedStart)
    }

    func testAFirstStartThatFailedIsGivenUp() {
        let failed = TunnelError.stage("network_protection_failed", "session_start")
        let cancelled = TunnelError("connection_cancelled")
        XCTAssertTrue(OnDemandRule.retires(failed, resumes: false, running: false))
        // It came up, or was still starting, after the failure.
        XCTAssertTrue(OnDemandRule.retires(failed, resumes: false, running: true))
        XCTAssertTrue(OnDemandRule.retires(cancelled, resumes: false, running: false))
        // Cancelled while its session comes up: the kill switch holds it.
        XCTAssertFalse(OnDemandRule.retires(cancelled, resumes: false, running: true))
        // A session that nobody ended is tried again.
        XCTAssertFalse(OnDemandRule.retires(failed, resumes: true, running: false))
    }

    func testARuleThatCouldNotBeSavedOn() {
        // Only the reload after the save failed: the session is protected,
        // and stopping it would count as the user's stop.
        XCTAssertEqual(OnDemandRule.afterFailedEnable(saved: true, running: true), .ready)
        XCTAssertEqual(OnDemandRule.afterFailedEnable(saved: true, running: false), .keepSession)
        XCTAssertEqual(OnDemandRule.afterFailedEnable(saved: nil, running: true), .keepSession)
        XCTAssertEqual(OnDemandRule.afterFailedEnable(saved: false, running: true), .stopSession)
    }

    func testAKillSwitchSessionWithoutItsRuleGetsItBack() {
        func missing(
            _ status: NEVPNStatus, enabled: Bool = true, onDemand: Bool = false,
            killSwitch: Bool = true, released: Bool = false
        ) -> Bool {
            OnDemandRule.isMissing(
                status: status, enabled: enabled, onDemand: onDemand, killSwitch: killSwitch, released: released)
        }
        // The application ended between the start and the save of the rule.
        XCTAssertTrue(missing(.connected))
        XCTAssertTrue(missing(.reasserting))
        for status in [NEVPNStatus.invalid, .disconnected, .connecting, .disconnecting] {
            XCTAssertFalse(missing(status))
        }
        XCTAssertFalse(missing(.connected, onDemand: true))
        XCTAssertFalse(missing(.connected, killSwitch: false))
        // Never after a Disconnect, nor over another VPN configuration.
        XCTAssertFalse(missing(.connected, released: true))
        XCTAssertFalse(missing(.connected, enabled: false))
    }

    func testABlockWithoutASessionIsReportedOnlyWhereMacOSHoldsIt() {
        for (startFailed, unanswered) in [(true, false), (false, true), (true, true)] {
            func blocks(armed: Bool, includeAllNetworks: Bool) -> Bool {
                OnDemandRule.blocksWithoutSession(
                    startFailed: startFailed, unanswered: unanswered,
                    armed: armed, includeAllNetworks: includeAllNetworks)
            }
            XCTAssertTrue(blocks(armed: true, includeAllNetworks: true))
            // With split tunnelling only the extension blocks.
            XCTAssertFalse(blocks(armed: true, includeAllNetworks: false))
            XCTAssertFalse(blocks(armed: false, includeAllNetworks: true))
        }
        XCTAssertFalse(OnDemandRule.blocksWithoutSession(
            startFailed: false, unanswered: false, armed: true, includeAllNetworks: true))
    }

    func testTheWindowIsToldOfARuleThatMayStartASession() {
        func starts(
            armed: Bool = true, stopOwed: Bool = false,
            stoppedOutsideApp: Bool = false, ofAnotherUser: Bool = false
        ) -> Bool {
            OnDemandRule.startsWithoutTheWindow(
                armed: armed, stopOwed: stopOwed,
                stoppedOutsideApp: stoppedOutsideApp, ofAnotherUser: ofAnotherUser)
        }
        XCTAssertTrue(starts())
        XCTAssertFalse(starts(armed: false))
        // The extension refuses the starts that follow a stop.
        XCTAssertFalse(starts(stopOwed: true))
        XCTAssertFalse(starts(stoppedOutsideApp: true))
        // Signing out here must not end the VPN of another account.
        XCTAssertFalse(starts(ofAnotherUser: true))
    }

    func testARuleThatNoSessionAnswersIsToldApartFromAStart() {
        var rule = UnansweredRule()
        XCTAssertFalse(rule.note(waiting: false, now: 1_000))
        // On-demand starts the session in time.
        XCTAssertFalse(rule.note(waiting: true, now: 1_001))
        XCTAssertFalse(rule.note(waiting: true, now: 1_013))
        XCTAssertFalse(rule.note(waiting: false, now: 1_014))
        // Its next end counts from there.
        XCTAssertFalse(rule.note(waiting: true, now: 1_020))
        XCTAssertFalse(rule.note(waiting: true, now: 1_034.9))
        XCTAssertTrue(rule.note(waiting: true, now: 1_035))
        XCTAssertTrue(rule.note(waiting: true, now: 2_000))
        // Disconnected, or up at last.
        XCTAssertFalse(rule.note(waiting: false, now: 2_001))
        XCTAssertFalse(rule.note(waiting: true, now: 2_002))
    }

    func testAStopOfTheApplicationThatRestartsTheSessionReleasesNothing() {
        // macOS gives the application's stop the user's reason.
        let announced = RestorePolicy.isRestart(announcedMsAgo: 200)
        XCTAssertTrue(announced)
        let kind = RestorePolicy.stopKind(.userInitiated, restart: announced)
        XCTAssertEqual(kind, .other)
        let end = RestorePolicy.sessionEnd(stoppedBy: kind, released: false, previous: nil, boot: "boot-1")
        XCTAssertEqual(onDemandStart(end, boot: "boot-1"), .replay)
        XCTAssertEqual(onDemandStart(end, boot: "boot-1", hasRecord: false), .standby)

        // Without the announcement, or long after it, it is the user's.
        XCTAssertFalse(RestorePolicy.isRestart(announcedMsAgo: nil))
        XCTAssertFalse(RestorePolicy.isRestart(announcedMsAgo: RestorePolicy.restartWindowMs))
        XCTAssertEqual(RestorePolicy.stopKind(.userInitiated, restart: false), .user)
        // A removed configuration releases in any case.
        XCTAssertEqual(RestorePolicy.stopKind(.configurationRemoved, restart: true), .configuration)
        XCTAssertEqual(RestorePolicy.stopKind(.userLogout, restart: true), .session)
    }

    func testAStartSurvivesAShortEndOfItsSession() {
        // Still "disconnected" right after the start call, then never up.
        var wait = SessionStartWait()
        XCTAssertEqual(wait.step(status: .disconnected, elapsed: 0), .pending)
        XCTAssertEqual(wait.step(status: .disconnected, elapsed: 1.9), .pending)
        XCTAssertEqual(wait.step(status: .disconnected, elapsed: 2), .failed)

        // Ended, then brought back by macOS in the same second.
        wait = SessionStartWait()
        XCTAssertEqual(wait.step(status: .disconnected, elapsed: 0), .pending)
        XCTAssertEqual(wait.step(status: .connecting, elapsed: 0.25), .pending)
        XCTAssertEqual(wait.step(status: .disconnected, elapsed: 3), .pending)
        XCTAssertEqual(wait.step(status: .connecting, elapsed: 3.25), .pending)
        XCTAssertEqual(wait.step(status: .connected, elapsed: 3.5), .up)

        // Ended for good.
        wait = SessionStartWait()
        XCTAssertEqual(wait.step(status: .connecting, elapsed: 0), .pending)
        XCTAssertEqual(wait.step(status: .disconnecting, elapsed: 1), .pending)
        XCTAssertEqual(wait.step(status: .disconnected, elapsed: 1.25), .pending)
        XCTAssertEqual(wait.step(status: .disconnected, elapsed: 3), .pending)
        XCTAssertEqual(wait.step(status: .disconnected, elapsed: 3.25), .failed)

        // On-demand trying again and again.
        wait = SessionStartWait()
        XCTAssertEqual(wait.step(status: .connecting, elapsed: 0), .pending)
        XCTAssertEqual(wait.step(status: .disconnected, elapsed: 1), .pending)
        XCTAssertEqual(wait.step(status: .connecting, elapsed: 2), .pending)
        XCTAssertEqual(wait.step(status: .invalid, elapsed: 2.25), .failed)
    }

    func testTheEndOfAStoppedSession() {
        let connectedAt = Date(timeIntervalSince1970: 1_000)
        let later = Date(timeIntervalSince1970: 1_060)

        var stop = SessionStop(status: .connected, connectedAt: connectedAt, restartsOnDemand: false)
        XCTAssertFalse(stop.hasEnded(status: .connected, connectedAt: connectedAt))
        XCTAssertFalse(stop.hasEnded(status: .disconnecting, connectedAt: connectedAt))
        XCTAssertFalse(stop.hasEnded(status: .connecting, connectedAt: nil))
        XCTAssertTrue(stop.hasEnded(status: .disconnected, connectedAt: nil))

        // On-demand starts the next session before the end is seen.
        stop = SessionStop(status: .connected, connectedAt: connectedAt, restartsOnDemand: true)
        XCTAssertFalse(stop.hasEnded(status: .connected, connectedAt: connectedAt))
        XCTAssertTrue(stop.hasEnded(status: .connecting, connectedAt: nil))
        stop = SessionStop(status: .connected, connectedAt: connectedAt, restartsOnDemand: true)
        XCTAssertTrue(stop.hasEnded(status: .connected, connectedAt: later))

        // A session that was still starting is not the next one.
        stop = SessionStop(status: .connecting, connectedAt: nil, restartsOnDemand: true)
        XCTAssertFalse(stop.hasEnded(status: .connecting, connectedAt: nil))
        XCTAssertFalse(stop.hasEnded(status: .connected, connectedAt: later))
        XCTAssertFalse(stop.hasEnded(status: .disconnecting, connectedAt: later))
        XCTAssertTrue(stop.hasEnded(status: .connecting, connectedAt: nil))
    }

    /// A VPN configuration in memory and in the preferences, whose saves
    /// answer `answers` in turn (nil: saved).
    private final class SavedRule {
        var memory: Bool
        var disk: Bool
        var answers: [NSError?]
        var reloadFails = false
        private(set) var saves = 0

        init(_ onDemand: Bool, answers: [NSError?] = []) {
            memory = onDemand
            disk = onDemand
            self.answers = answers
        }

        func set(_ onDemand: Bool, completion: @escaping (ConfigurationSave.Outcome) -> Void) {
            ConfigurationSave.run(
                apply: {
                    let before = self.memory
                    self.memory = onDemand
                    return { self.memory = before }
                },
                save: { done in
                    self.saves += 1
                    let error = self.answers.isEmpty ? nil : self.answers.removeFirst()
                    if error == nil { self.disk = self.memory }
                    done(error)
                },
                reload: { done in
                    if self.reloadFails {
                        done(NSError(domain: "NEVPNErrorDomain", code: 5, userInfo: nil))
                    } else {
                        self.memory = self.disk
                        done(nil)
                    }
                },
                isStale: { ($0 as NSError).code == 4 },
                completion: completion
            )
        }
    }

    func testARefusedSaveLeavesTheRuleAsThePreferencesHoldIt() {
        let refusal = NSError(domain: "NEVPNErrorDomain", code: 5, userInfo: nil)
        for reloadFails in [false, true] {
            let rule = SavedRule(true, answers: [refusal])
            rule.reloadFails = reloadFails
            var refused = false
            rule.set(false) { outcome in
                if case .refused(let error) = outcome { refused = (error as NSError).code == 5 }
            }
            XCTAssertTrue(refused)
            // Still on, so the next status change tries again.
            XCTAssertTrue(rule.memory)
            XCTAssertTrue(rule.disk)
            XCTAssertEqual(rule.saves, 1)
        }
    }

    func testAStaleConfigurationIsSavedOnceMore() {
        let stale = NSError(domain: "NEVPNErrorDomain", code: 4, userInfo: nil)
        let rule = SavedRule(true, answers: [stale])
        var saved = false
        rule.set(false) { outcome in
            if case .saved = outcome { saved = true }
        }
        XCTAssertTrue(saved)
        XCTAssertFalse(rule.memory)
        XCTAssertFalse(rule.disk)
        XCTAssertEqual(rule.saves, 2)

        let twice = SavedRule(true, answers: [stale, stale])
        var refused = false
        twice.set(false) { outcome in
            if case .refused = outcome { refused = true }
        }
        XCTAssertTrue(refused)
        XCTAssertTrue(twice.memory)
        XCTAssertEqual(twice.saves, 2)
    }

    func testASaveThatIsNotReadBackIsNotARefusal() {
        let rule = SavedRule(false)
        rule.reloadFails = true
        var unread = false
        rule.set(true) { outcome in
            if case .reloadFailed = outcome { unread = true }
        }
        XCTAssertTrue(unread)
        XCTAssertTrue(rule.disk)
    }

    /// The steps of a Disconnect whose saves and stop answer in turn, and
    /// what it ends with.
    private func disconnect(
        ruleIsOn: Bool = true, saves: [TunnelError?], stop: TunnelError? = nil
    ) -> (steps: [String], error: TunnelError?) {
        var steps: [String] = []
        var answers = saves
        var result: TunnelError?
        ExplicitDisconnect.run(
            ruleIsOn: ruleIsOn,
            save: { done in
                steps.append("save")
                done(answers.removeFirst())
            },
            stop: { done in
                steps.append("stop")
                done(stop)
            },
            completion: { error in
                steps.append("done")
                result = error
            }
        )
        return (steps, result)
    }

    func testADisconnectSavesNothingInAConfigurationThatTheUserRefused() {
        for (onDemand, released) in [(false, false), (true, false), (false, true), (true, true)] {
            XCTAssertFalse(ExplicitDisconnect.owesRelease(saved: false, onDemand: onDemand, released: released))
        }
        XCTAssertTrue(ExplicitDisconnect.owesRelease(saved: true, onDemand: true, released: false))
        // The marker also when the rule is off, and the rule off also with it.
        XCTAssertTrue(ExplicitDisconnect.owesRelease(saved: true, onDemand: false, released: false))
        XCTAssertTrue(ExplicitDisconnect.owesRelease(saved: true, onDemand: true, released: true))
        // Nothing twice.
        XCTAssertFalse(ExplicitDisconnect.owesRelease(saved: true, onDemand: false, released: true))
    }

    func testASessionThatComesUpDoesNotUndoADisconnect() {
        func after(
            running: Bool = true, owed: Bool = true, released: Bool = false, ofAnotherUser: Bool = false,
            isTheOneDisconnected: Bool = false
        ) -> ExplicitDisconnect.AfterSessionCameUp {
            ExplicitDisconnect.afterSessionCameUp(
                running: running, owed: owed, released: released, ofAnotherUser: ofAnotherUser,
                isTheOneDisconnected: isTheOneDisconnected)
        }
        // On-demand started it: no session ran at the Disconnect, whose
        // release macOS refused to save.
        XCTAssertEqual(after(), .finish)
        // Saved while the session was coming up.
        XCTAssertEqual(after(owed: false, released: true), .finish)
        XCTAssertEqual(after(released: true, ofAnotherUser: true), .finish)
        // Another account connected since.
        XCTAssertEqual(after(ofAnotherUser: true), .giveUp)
        // The user disconnected the VPN of that account, which was not at the
        // screen since.
        XCTAssertEqual(after(ofAnotherUser: true, isTheOneDisconnected: true), .finish)
        // The user connected since, or the session has already ended: the
        // release is still owed then.
        XCTAssertEqual(after(owed: false), .nothing)
        XCTAssertEqual(after(owed: false, ofAnotherUser: true), .nothing)
        XCTAssertEqual(after(running: false), .nothing)
        XCTAssertEqual(after(running: false, ofAnotherUser: true), .nothing)
        XCTAssertEqual(after(running: false, ofAnotherUser: true, isTheOneDisconnected: true), .nothing)
        XCTAssertEqual(after(owed: false, ofAnotherUser: true, isTheOneDisconnected: true), .nothing)
    }

    func testADisconnectStopsTheSessionEvenWhenItsReleaseIsNotSaved() {
        let refused = TunnelError.stage("network_protection_failed", "on_demand_disable", osError: 5)

        // The rule goes off before the stop, or macOS would start again.
        let normal = disconnect(saves: [nil])
        XCTAssertEqual(normal.steps, ["save", "stop", "done"])
        XCTAssertNil(normal.error)

        let retried = disconnect(saves: [refused, nil])
        XCTAssertEqual(retried.steps, ["save", "stop", "save", "done"])
        XCTAssertNil(retried.error)

        // The rule is still on: said, because macOS may keep blocking.
        let kept = disconnect(saves: [refused, refused])
        XCTAssertEqual(kept.steps, ["save", "stop", "save", "done"])
        XCTAssertEqual(kept.error, refused)

        // Only the release marker is missing: nothing blocks.
        XCTAssertNil(disconnect(ruleIsOn: false, saves: [refused, refused]).error)

        let unconfirmed = TunnelError("tunnel_failure")
        XCTAssertEqual(disconnect(saves: [nil], stop: unconfirmed).error, unconfirmed)
        XCTAssertEqual(disconnect(saves: [refused, refused], stop: unconfirmed).error, unconfirmed)
    }

    func testAWaitCountsOnlyTheTimeTheMacIsAwake() {
        var uptime: TimeInterval = 500
        let timer = AwakeTimer(now: { uptime })
        XCTAssertEqual(timer.elapsed, 0)
        uptime += 3
        // 30 s of sleep, or of a clock moved forward, change nothing here.
        XCTAssertEqual(timer.elapsed, 3)

        // The clock of the application is the one that sleep stops.
        let before = ProcessInfo.processInfo.systemUptime
        let real = AwakeTimer()
        XCTAssertGreaterThanOrEqual(real.elapsed, 0)
        XCTAssertLessThanOrEqual(real.elapsed, ProcessInfo.processInfo.systemUptime - before)
    }

    func testACancelledLogoutStopsCountingAsOne() {
        let duration = SessionEndWindow.duration
        XCTAssertFalse(SessionEndWindow.contains(since: nil, now: 100))
        XCTAssertTrue(SessionEndWindow.contains(since: 100, now: 100))
        XCTAssertTrue(SessionEndWindow.contains(since: 100, now: 100 + duration - 1))
        XCTAssertFalse(SessionEndWindow.contains(since: 100, now: 100 + duration))
        XCTAssertFalse(SessionEndWindow.contains(since: 100, now: 99))
    }

    func testAFastUserSwitchStopsCountingShortlyAfterTheUserComesBack() {
        let grace = UserSwitchWindow.grace
        XCTAssertFalse(UserSwitchWindow.contains(switchedOut: false, switchedInSince: nil, now: 100))
        XCTAssertTrue(UserSwitchWindow.contains(switchedOut: true, switchedInSince: nil, now: 100))
        XCTAssertTrue(UserSwitchWindow.contains(switchedOut: true, switchedInSince: 10, now: 100))
        XCTAssertTrue(UserSwitchWindow.contains(switchedOut: false, switchedInSince: 100, now: 100))
        XCTAssertTrue(UserSwitchWindow.contains(switchedOut: false, switchedInSince: 100, now: 100 + grace - 1))
        XCTAssertFalse(UserSwitchWindow.contains(switchedOut: false, switchedInSince: 100, now: 100 + grace))
        XCTAssertFalse(UserSwitchWindow.contains(switchedOut: false, switchedInSince: 100, now: 99))
    }

    func testAnotherAccountNeedsAUserSwitchToConnect() {
        func stayed(switchedOut: Bool = false, switchedInSince: TimeInterval? = nil) -> Bool {
            UserSwitchWindow.stayedActive(since: 100, switchedOut: switchedOut, switchedInSince: switchedInSince)
        }
        XCTAssertTrue(stayed())
        XCTAssertTrue(stayed(switchedInSince: 40))
        XCTAssertFalse(stayed(switchedOut: true))
        XCTAssertFalse(stayed(switchedOut: true, switchedInSince: 40))
        XCTAssertFalse(stayed(switchedInSince: 101))
    }

    func testTheStartupFailureSpeaksTheFirstPreferredLanguageWithACatalog() {
        let cases: [(locales: [String], code: String)] = [
            (["ca-ES", "es-ES", "en-ES"], "es"),
            (["eu", "pt-PT", "fr"], "pt_BR"),
            (["sr-Latn", "zh-Hant-HK"], "zh_Hant"),
            (["pa-PK", "zh-CN"], "zh_Hans"),
            (["fr-CA", "en-CA"], "fr"),
            (["ca", "gl"], "fr"),
            ([], "fr"),
        ]
        for (locales, code) in cases {
            XCTAssertEqual(NativeLocalization.preferred(locales).code, code, "\(locales)")
        }
    }

    func testTheMenuBarTakesTheTitlesOfTheInterface() {
        func item(_ title: String, _ action: String) -> NSMenuItem {
            NSMenuItem(title: title, action: NSSelectorFromString(action), keyEquivalent: "")
        }
        func menu(_ title: String, _ items: [NSMenuItem]) -> (NSMenuItem, NSMenu) {
            let submenu = NSMenu(title: title)
            for item in items { submenu.addItem(item) }
            let holder = NSMenuItem(title: title, action: nil, keyEquivalent: "")
            holder.submenu = submenu
            return (holder, submenu)
        }
        let (servicesItem, services) = menu("Services", [item("Copy", "copy:")])
        let quit = item("Quit", "terminate:")
        let (applicationItem, _) = menu("FuzeVPN", [servicesItem, NSMenuItem.separator(), quit])
        let copy = item("Copy", "copy:")
        let (editItem, edit) = menu("Edit", [item("Undo", "undo:"), copy])
        let fullScreen = item("Exit Full Screen", "toggleFullScreen:")
        let (viewItem, _) = menu("View", [fullScreen])
        let minimize = item("Minimize", "performMiniaturize:")
        let (windowItem, _) = menu("Window", [item("Close", "performClose:"), minimize])
        let (helpItem, help) = menu("Help", [])
        let main = NSMenu(title: "Main Menu")
        for item in [applicationItem, editItem, viewItem, windowItem, helpItem] { main.addItem(item) }

        MenuTitles.apply(
            [
                "services": "Dienste", "quit": "FuzeVPN beenden", "edit": "Bearbeiten",
                "copy": "Kopieren", "view": "Darstellung", "window": "Fenster",
                "minimize": "Im Dock ablegen", "help": "Hilfe", "unknown": "?",
            ],
            to: main, services: services, help: help)

        XCTAssertEqual(applicationItem.title, "FuzeVPN")
        XCTAssertEqual(servicesItem.title, "Dienste")
        // The actions of other applications keep their own names.
        XCTAssertEqual(services.items.map(\.title), ["Copy"])
        XCTAssertEqual(quit.title, "FuzeVPN beenden")
        XCTAssertEqual([editItem.title, edit.title], ["Bearbeiten", "Bearbeiten"])
        // Without a title, the one of the xib stays.
        XCTAssertEqual(edit.items.map(\.title), ["Undo", "Kopieren"])
        XCTAssertEqual(viewItem.title, "Darstellung")
        XCTAssertEqual(fullScreen.title, "Exit Full Screen")
        XCTAssertEqual(windowItem.title, "Fenster")
        XCTAssertEqual(minimize.title, "Im Dock ablegen")
        XCTAssertEqual(helpItem.title, "Hilfe")
    }

    func testTheWindowPresentationSentToDart() {
        // Never shown yet: nothing to refresh.
        XCTAssertFalse(WindowPresentation().visible)
        let shown = WindowPresentation(visible: true, increaseContrast: true, reduceMotion: false)
        XCTAssertNotEqual(shown, WindowPresentation(visible: true))
        XCTAssertEqual(
            shown.channelValue as? [String: Bool],
            ["visible": true, "increaseContrast": true, "reduceMotion": false]
        )
    }

    func testAPrepareOrConnectSavesWithoutTheReleaseMarker() throws {
        for arguments in [["killSwitch": JSONValue.bool(true)], ["killSwitch": JSONValue.bool(false)]] {
            let protection = try XCTUnwrap(ProtectionOptions.decode(arguments))
            let plan = SessionPlan(owner: .openvpn, protection: protection)
            XCTAssertNil(plan.providerConfiguration[TunnelIPC.configurationReleasedKey])
        }
    }

    func testACopiedDiagnosticReplacesTheClipboard() {
        let pasteboard = NSPasteboard.withUniqueName()
        defer { pasteboard.releaseGlobally() }
        XCTAssertTrue(DiagnosticsChannel.copy("first", to: pasteboard))
        XCTAssertTrue(DiagnosticsChannel.copy("second", to: pasteboard))
        XCTAssertEqual(pasteboard.string(forType: .string), "second")
    }

    // MARK: Native trace

    private func traceLine(_ body: String) -> [UInt8] {
        Array("2026-12-23T09:00:00.000Z \(body)".utf8)
    }

    func testLocalDiagnosticRequiresTheCurrentBootAndSessionForLiveAndCachedLines() throws {
        let start = DispatchTime.now().uptimeNanoseconds - 20
        let user = String(getuid())
        let otherUser = user == "501" ? "502" : "501"
        let old = try XCTUnwrap(NativeTraceClock.stamp(start, user: user))
        let other = try XCTUnwrap(NativeTraceClock.stamp(start + 1, user: otherUser))
        let fresh = try XCTUnwrap(NativeTraceClock.stamp(start + 2, user: user))
        let future = try XCTUnwrap(NativeTraceClock.stamp(UInt64.max, user: user))
        let text = [
            "2099-12-31T23:59:59.999Z \(old) area=broker event=restore_started",
            "2026-12-23T09:00:00.000Z \(other) area=broker event=restore_started",
            "2026-12-23T09:00:00.000Z area=broker event=broker_ready",
            "2026-12-23T09:00:00.000Z tick=\(start + 1).invalid area=broker event=broker_ready",
            "2026-12-23T09:00:00.000Z \(future) area=broker event=broker_ready",
            "2026-12-23T08:00:00.000Z \(fresh) area=wireguard event=native_error code=tunnel_handshake_timeout",
        ].joined(separator: "\r\n") + "\r\n"
        let mirror = NativeTrace.mirrorContent(text, truncated: false)
        let log = NativeTrace.sanitizeTail(mirror, startsMidline: false, after: start)
        for source in [NativeTrace.Refresh.updated, .noSession, .timeout] {
            let result = NativeTrace.observation(log, after: source)
            let events = try XCTUnwrap(result["events"] as? [[String: Any]])
            XCTAssertEqual(events.count, 1)
            XCTAssertEqual(events.first?["code"] as? String, "tunnel_handshake_timeout")
            XCTAssertNil(events.first?["tick"])
            XCTAssertNil(events.first?["user"])
            XCTAssertEqual((result["discarded_lines"] as? NSNumber)?.intValue, 5)
        }
    }

    func testOldAttemptCountersAreRemovedBeforeWritingAndReadingAMirror() throws {
        let body = "area=wireguard event=connection_attempt_snapshot success=1"
        let line = traceLine("\(body) tx_bytes=12345 stats_reads=7 rx_bytes=54321")
        let text = String(decoding: line, as: UTF8.self) + "\r\n"
        let mirrored = NativeTrace.mirrorContent(text, truncated: false)
        XCTAssertEqual(mirrored, traceLine("\(body) stats_reads=7\r\n"))
        let historical = try XCTUnwrap(NativeTrace.parseLine(line[...]))
        XCTAssertEqual(historical["stats_reads"] as? Int, 7)
        XCTAssertNil(historical["tx_bytes"])
        XCTAssertNil(historical["rx_bytes"])
    }

    func testTheReaderKeepsEveryWordOfTheNativeTrace() throws {
        for event in NativeTraceVocabulary.brokerEvents {
            let parsed = NativeTrace.parseLine(traceLine("area=broker event=\(event)")[...])
            XCTAssertEqual(parsed?["event"] as? String, event)
        }
        for area in ["wireguard", "openvpn"] {
            for operation in NativeTraceVocabulary.engineOperations {
                let parsed = NativeTrace.parseLine(traceLine("area=\(area) event=\(operation)_failed")[...])
                XCTAssertEqual(parsed?["event"] as? String, "\(operation)_failed")
            }
        }
        for code in NativeTraceVocabulary.failureCodes {
            let parsed = NativeTrace.parseLine(traceLine("area=openvpn event=native_error code=\(code)")[...])
            XCTAssertEqual(parsed?["code"] as? String, code)
        }
        for stage in NativeTraceVocabulary.attemptStages.union(NativeTraceVocabulary.failureStages) {
            let parsed = NativeTrace.parseLine(traceLine("area=openvpn event=native_error stage=\(stage)")[...])
            XCTAssertEqual(parsed?["stage"] as? String, stage)
        }
    }

    func testTheReaderRefusesFreeText() {
        XCTAssertNil(NativeTrace.parseLine(traceLine("area=broker event=user@example.invalid")[...]))
        XCTAssertNil(NativeTrace.parseLine(traceLine("area=private event=native_error")[...]))
        let parsed = NativeTrace.parseLine(
            traceLine("area=openvpn event=native_error code=198.51.100.7 stage=private path=/private")[...])
        XCTAssertEqual(parsed?["code"] as? String, "unknown_error")
        XCTAssertNil(parsed?["stage"])
        XCTAssertNil(parsed?["path"])
    }

    func testAMirrorSaysThatOlderEventsAreMissing() {
        let line = String(decoding: traceLine("area=broker event=restore_started"), as: UTF8.self) + "\r\n"
        let incomplete = NativeTrace.sanitizeTail(Array(line.utf8.dropLast()), startsMidline: false)
        XCTAssertEqual(incomplete["truncated"] as? Bool, true)
        XCTAssertEqual(incomplete["discarded_lines"] as? Int, 1)
        XCTAssertEqual((incomplete["events"] as? [[String: Any]])?.count, 0)
        for truncated in [false, true] {
            let read = NativeTrace.sanitizeTail(
                NativeTrace.mirrorContent(line, truncated: truncated), startsMidline: false)
            XCTAssertEqual(read["truncated"] as? Bool, truncated)
            XCTAssertEqual(read["discarded_lines"] as? Int, 0)
            XCTAssertEqual((read["events"] as? [[String: Any]])?.count, 1)
        }

        // Too long: whole lines are kept, and the file stays within its limit.
        let long = String(repeating: line, count: NativeTrace.maximumBytes / line.utf8.count + 1)
        let content = NativeTrace.mirrorContent(long, truncated: false)
        XCTAssertLessThanOrEqual(content.count, NativeTrace.maximumBytes)
        XCTAssertTrue(content.starts(with: Array("truncated\r\n2026-".utf8)))
        XCTAssertEqual(NativeTrace.sanitizeTail(content, startsMidline: false)["truncated"] as? Bool, true)
    }

    func testNativeLogKeepsCachedEventsAndExplainsAFailedRefresh() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent(NativeTrace.fileName)
        let event = traceLine("area=broker event=restore_started") + [13, 10]
        try Data(event).write(to: file)
        let saved = Date(timeIntervalSince1970: 1_700_000_000)
        try FileManager.default.setAttributes([.modificationDate: saved], ofItemAtPath: file.path)
        let mirror = NativeTrace.readMirror(in: directory, now: saved.addingTimeInterval(60))
        let failure = NativeTrace.storeReply(.success(.string("new"))) { _ in false }
        let timeout = NativeTrace.storeReply(.failure(TunnelError("broker_response_timeout"))) { _ in
            XCTFail("No response was received")
            return true
        }
        XCTAssertEqual(failure, .writeFailed)
        XCTAssertEqual(timeout, .timeout)
        for result in [failure, timeout, .noSession, .requestFailed, .invalidReply] {
            let log = NativeTrace.observation(mirror, after: result)
            XCTAssertEqual(log["refresh"] as? String, result.rawValue)
            XCTAssertEqual(log["origin"] as? String, "cache")
            XCTAssertEqual(log["age_ms"] as? Int, 60_000)
            XCTAssertEqual((log["events"] as? [[String: Any]])?.first?["event"] as? String, "restore_started")
        }
        let success = NativeTrace.storeReply(.success(.string("new"))) { $0 == Array("new".utf8) }
        XCTAssertEqual(NativeTrace.observation(mirror, after: success)["origin"] as? String, "live")
        let missing = NativeTrace.readMirror(in: nil)
        XCTAssertEqual(NativeTrace.observation(missing, after: timeout)["origin"] as? String, "none")
    }

    func testPreparedConfigurationCannotClaimAnotherDesktopsEngine() throws {
        let rows: [(saved: Bool?, live: Bool?, reported: Bool?)] = [
            (false, true, true), (true, false, nil), (false, false, false),
            (nil, false, nil), (false, nil, nil), (true, nil, nil),
        ]
        for row in rows {
            var reply: [String: JSONValue] = [
                "runtime": .object(["protocol": .string("wireguard"), "owned_by_another_user": .bool(false)]),
                "snapshot": .object(["bytes_sent": .int(23), "bytes_received": .int(54)]),
            ]
            if let live = row.live { reply["otherDesktop"] = .bool(live) }
            let result = DiagnosticsChannel.encodeObservedSession(.success(.object(reply)), ruleArmed: true,
                                                                  savedOther: row.saved)
            let runtime = try XCTUnwrap(result["runtime"] as? [String: Any])
            let snapshot = try XCTUnwrap(result["snapshot"] as? [String: Any])
            XCTAssertEqual(runtime["owned_by_another_user"] as? Bool, row.reported)
            XCTAssertEqual(snapshot["owned_by_another_user"] as? Bool, row.reported)
            XCTAssertEqual(snapshot["bytes_sent"] as? Int, row.reported == false ? 23 : nil)
            XCTAssertEqual(snapshot["bytes_received"] as? Int, row.reported == false ? 54 : nil)
            XCTAssertNil(result["otherDesktop"])
        }
    }

    func testSessionOwnerComesFromTheRequestingDesktop() throws {
        // Even an older extension that claims ownership cannot override it.
        let reply: JSONValue = .object([
            "runtime": .object(["protocol": .string("openvpn"), "owned_by_another_user": .bool(false)]),
            "snapshot": .object([
                "owned_by_another_user": .bool(false),
                "kill_switch_requested": .bool(false),
                "bytes_sent": .int(23), "bytes_received": .int(54),
            ]),
        ])
        let users: [String?] = [AutomaticResume.currentUser, "another", nil]
        for user in users {
            let session = TunnelController.DiagnosticSession(manager: ObjectIdentifier(self), epoch: nil, user: user)
            let other = user.map { $0 != AutomaticResume.currentUser }
            let result = DiagnosticsChannel.encodeSession(.success(reply), ruleArmed: false,
                                                          ownedByAnotherUser: session.ownedByAnotherUser)
            let runtime = try XCTUnwrap(result["runtime"] as? [String: Any])
            let snapshot = try XCTUnwrap(result["snapshot"] as? [String: Any])
            XCTAssertEqual(runtime["protocol"] as? String, "openvpn")
            XCTAssertEqual(runtime["owned_by_another_user"] as? Bool, other)
            XCTAssertEqual(snapshot["owned_by_another_user"] as? Bool, other)
            XCTAssertEqual(snapshot["kill_switch_requested"] as? Bool, false)
            XCTAssertEqual(snapshot["bytes_sent"] as? Int, other == false ? 23 : nil)
            XCTAssertEqual(snapshot["bytes_received"] as? Int, other == false ? 54 : nil)
        }
    }

    // MARK: Kill switch check

    func testSessionProtectionRequiresAnAcknowledgedPlanEvenWithAV1Provider() throws {
        let rows: [(proof: JSONValue?, accepted: Bool)] = [
            (nil, false), (.bool(false), false), (.string("true"), false), (.bool(true), true),
        ]
        for row in rows {
            // An older extension can still run after an upgrade. It used to
            // report these successes from its settings alone, even on refusal.
            var reply: [String: JSONValue] = [
                "runtime": .object(["protocol": .string("wireguard")]),
                "snapshot": .object([
                    "kill_switch_requested": .bool(true),
                    "kill_switch_verified": .bool(true),
                    "traffic_blocked": .bool(true),
                ]),
                "checks": .array([
                    .object(["id": .string("kill_switch"), "result": .string("passed")]),
                    .object(["id": .string("tunnel_connection"), "result": .string("skipped")]),
                ]),
            ]
            reply["planAcknowledged"] = row.proof
            let result = DiagnosticsChannel.encodeObservedSession(.success(.object(reply)), ruleArmed: true,
                                                                  savedOther: nil)
            let snapshot = try XCTUnwrap(result["snapshot"] as? [String: Any])
            XCTAssertEqual(snapshot["kill_switch_requested"] as? Bool, true)
            XCTAssertEqual(snapshot["kill_switch_verified"] as? Bool, row.accepted)
            XCTAssertEqual(snapshot["traffic_blocked"] as? Bool, row.accepted ? true : nil)
            let checks = try XCTUnwrap(result["checks"] as? [[String: Any]])
            XCTAssertEqual(checks.first { $0["id"] as? String == "kill_switch" }?["result"] as? String,
                           row.accepted ? "passed" : "unknown")
            XCTAssertEqual(checks.first { $0["id"] as? String == "tunnel_connection" }?["result"] as? String,
                           "skipped")
            XCTAssertNil(snapshot["planAcknowledged"])
            XCTAssertNil(result["planAcknowledged"])
        }
    }

    func testSessionConfigurationDoesNotTrustALegacySummaryOverMissingDNS() throws {
        for acknowledged in [false, true] {
            var reply: [String: JSONValue] = [
                "runtime": .object(["protocol": .string("openvpn")]),
                "snapshot": .object([
                    "kill_switch_requested": .bool(true),
                    "kill_switch_verified": .bool(false),
                ]),
                "checks": .array([
                    .object(["id": .string("kill_switch"), "result": .string("failed")]),
                    .object(["id": .string("tunnel_connection"), "result": .string("passed")]),
                    .object(["id": .string("tunnel_configuration"), "result": .string("passed")]),
                    .object(["id": .string("dns"), "result": .string(acknowledged ? "passed" : "unknown")]),
                ]),
            ]
            if acknowledged { reply["planAcknowledged"] = .bool(true) }
            let result = DiagnosticsChannel.encodeObservedSession(.success(.object(reply)), ruleArmed: true,
                                                                  savedOther: false)
            let checks = try XCTUnwrap(result["checks"] as? [[String: Any]])
            for id in ["tunnel_configuration", "dns"] {
                XCTAssertEqual(checks.first { $0["id"] as? String == id }?["result"] as? String,
                               acknowledged ? "passed" : "unknown")
            }
            XCTAssertEqual(checks.first { $0["id"] as? String == "kill_switch" }?["result"] as? String,
                           "failed")
            XCTAssertEqual(checks.first { $0["id"] as? String == "tunnel_connection" }?["result"] as? String,
                           "passed")
        }
    }

    func testTheKillSwitchCheckNeedsTheOnDemandRule() throws {
        func encoded(requested: Bool, ruleArmed: Bool) throws -> (check: String?, verified: Bool?) {
            let reply: JSONValue = .object([
                "planAcknowledged": .bool(true),
                "runtime": .object(["protocol": .string("wireguard")]),
                "snapshot": .object([
                    "kill_switch_requested": .bool(requested),
                    "kill_switch_verified": .bool(requested),
                    "traffic_blocked": .bool(requested),
                ]),
                "checks": .array([
                    .object(["id": .string("kill_switch"), "result": .string(requested ? "passed" : "skipped")]),
                    .object(["id": .string("tunnel_connection"), "result": .string("passed")]),
                ]),
            ])
            let value = DiagnosticsChannel.encodeSession(.success(reply), ruleArmed: ruleArmed)
            let checks = try XCTUnwrap(value["checks"] as? [[String: Any]])
            let snapshot = try XCTUnwrap(value["snapshot"] as? [String: Any])
            XCTAssertEqual(snapshot["traffic_blocked"] as? Bool, requested && !ruleArmed ? nil : requested)
            XCTAssertEqual(checks.first { $0["id"] as? String == "tunnel_connection" }?["result"] as? String,
                           "passed")
            return (checks.first { $0["id"] as? String == "kill_switch" }?["result"] as? String,
                    (value["snapshot"] as? [String: Any])?["kill_switch_verified"] as? Bool)
        }
        let armed = try encoded(requested: true, ruleArmed: true)
        XCTAssertEqual(armed.check, "passed")
        XCTAssertEqual(armed.verified, true)
        // The routing is right, but nothing holds traffic if the session ends.
        let missing = try encoded(requested: true, ruleArmed: false)
        XCTAssertEqual(missing.check, "failed")
        XCTAssertEqual(missing.verified, false)
        let off = try encoded(requested: false, ruleArmed: false)
        XCTAssertEqual(off.check, "skipped")
        XCTAssertEqual(off.verified, false)
    }

    // MARK: Identities of several accounts

    /// Usable records of `account`, one per item that a change of account moves.
    private func identityRecords(of account: String) throws -> [String: Data] {
        let wireGuard = try XCTUnwrap(WireGuardKeys.generate())
        let amneziaWg = try XCTUnwrap(WireGuardKeys.generate())
        let wireGuardRecord: [String: Any] = [
            "v": 1, "account": account,
            "privateKey": wireGuard.privateKey, "publicKey": wireGuard.publicKey,
        ]
        let amneziaWgRecord: [String: Any] = [
            "v": 1, "account": account, "privateKey": amneziaWg.privateKey,
        ]
        let wireGuardData = try JSONSerialization.data(withJSONObject: wireGuardRecord)
        let amneziaWgData = try JSONSerialization.data(withJSONObject: amneziaWgRecord)
        func openVpn(_ name: String) -> Data {
            OpenVpnIdentity(
                keyPem: "-----BEGIN PRIVATE KEY-----\n\(name) \(account)\n",
                csrPem: "-----BEGIN CERTIFICATE REQUEST-----\n\(name) \(account)\n",
                account: account, device: "device-\(account)"
            ).encoded()
        }
        return [
            IdentityStore.wireGuardItem: wireGuardData,
            IdentityStore.amneziaWgIdentityItem: amneziaWgData,
            IdentityStore.openVpnActiveItem: openVpn("active"),
            IdentityStore.openVpnPendingItem: openVpn("pending"),
        ]
    }

    func testForgetRetriesTheDeletionOfTheLastAccountsCopyFirst() throws {
        let a = try identityRecords(of: "account-a")
        let b = try identityRecords(of: "account-b")
        for (item, first) in a {
            let kept = IdentityStore.keptItem(item, of: "account-a")
            let second = try XCTUnwrap(b[item])
            var stored = [item: second, kept: first]
            var refuse = true
            let items = IdentityItems(
                read: { key in
                    guard let data = stored[key] else { return .missing }
                    return .found(data)
                },
                write: { key, data in
                    stored[key] = data
                    return errSecSuccess
                },
                delete: { key in
                    if key == kept && refuse { return errSecInteractionNotAllowed }
                    stored.removeValue(forKey: key)
                    return errSecSuccess
                }
            )
            func forget() -> Bool {
                switch item {
                case IdentityStore.wireGuardItem:
                    return IdentityStore.deleteWireGuard(items: items) == nil
                case IdentityStore.amneziaWgIdentityItem:
                    return IdentityStore.resetAmneziaWg(account: nil, items: items)
                default:
                    return IdentityStore.deleteOpenVpn(pending: item == IdentityStore.openVpnPendingItem, items: items)
                }
            }

            XCTAssertNotNil(IdentityStore.switchItem(item, to: "account-a", items: items))
            XCTAssertEqual(stored[item], first)
            XCTAssertEqual(stored[kept], first)
            XCTAssertFalse(forget(), item)
            XCTAssertEqual(stored[item], first)
            refuse = false
            XCTAssertTrue(forget(), item)
            XCTAssertNil(IdentityStore.switchItem(item, to: "account-a", items: items))
            XCTAssertNil(stored[kept])
            XCTAssertNil(stored[item])
            XCTAssertNil(IdentityStore.switchItem(item, to: "account-b", items: items))
            XCTAssertEqual(stored[item], second)
        }
    }

    func testOpenVpnCsrAfterAnInterruptedPromotion() throws {
        let active = IdentityStore.openVpnActiveItem
        let pending = IdentityStore.openVpnPendingItem
        var stored = try identityRecords(of: "account-a")
        let renewed = try XCTUnwrap(stored[pending].flatMap(OpenVpnIdentity.decode))
        var next = renewed
        next.csrPem += "next"
        next.keyPem += "next"
        var refuse = true
        let items = IdentityItems(
            read: { key in
                guard let data = stored[key] else { return .missing }
                return .found(data)
            },
            write: { key, data in
                stored[key] = data
                return errSecSuccess
            },
            delete: { key in
                if key == pending && refuse { return errSecInteractionNotAllowed }
                stored.removeValue(forKey: key)
                return errSecSuccess
            }
        )
        XCTAssertFalse(IdentityStore.promoteOpenVpn(renewed, items: items))
        XCTAssertEqual(stored[active], stored[pending])
        XCTAssertThrowsError(try IdentityStore.openVpnForCsr(renew: true, items: items).get())
        XCTAssertEqual(try IdentityStore.openVpnForCsr(renew: false, items: items).get(), renewed)
        refuse = false
        XCTAssertNil(try IdentityStore.openVpnForCsr(renew: true, items: items).get())
        XCTAssertNil(stored[pending])
        XCTAssertTrue(IdentityStore.promoteOpenVpn(renewed, items: items))
        XCTAssertTrue(IdentityStore.saveOpenVpn(next, pending: true, items: items))
        // A late completion of the previous promotion keeps the new CSR.
        XCTAssertTrue(IdentityStore.promoteOpenVpn(renewed, items: items))
        XCTAssertEqual(try IdentityStore.openVpnForCsr(renew: true, items: items).get(), next)
        XCTAssertTrue(IdentityStore.promoteOpenVpn(next, items: items))
        XCTAssertEqual(try IdentityStore.openVpnForCsr(renew: false, items: items).get(), next)
        XCTAssertNil(try IdentityStore.openVpnForCsr(renew: true, items: items).get())
    }

    /// The request is encoded by hand (CSRBuilder): these bytes are those of
    /// OpenSSL 3.5, for a key pair made for this test, whose private key was
    /// not kept:
    ///   openssl ecparam -name prime256v1 -genkey -noout -out key.pem
    ///   openssl pkey -in key.pem -pubout -outform DER | tail -c 65 | openssl base64
    ///   openssl req -new -key key.pem -subj "/CN=FuzeVPN macOS" -outform DER |
    ///     tail -c +4 | head -c 124 | openssl base64
    func testTheOpenVpnCertificateRequestIsTheOneOfOpenSSL() throws {
        let point = try XCTUnwrap(Data(base64Encoded:
            "BGTZOM4FQR3UmwyYt/1S0/fJFDJ8QAHAH4itq5jocvVoyUvjjAezPMQUlLLeFFADjwoRRx/TfcjIy/szD8xP0Hw="))
        let fixed = try P256.Signing.PublicKey(x963Representation: point)
        XCTAssertEqual(
            Data(CSRBuilder.certificationRequestInfo(publicKey: fixed, commonName: CSRBuilder.commonName))
                .base64EncodedString(),
            "MHoCAQAwGDEWMBQGA1UEAwwNRnV6ZVZQTiBtYWNPUzBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABGTZOM4FQR3U" +
                "mwyYt/1S0/fJFDJ8QAHAH4itq5jocvVoyUvjjAezPMQUlLLeFFADjwoRRx/TfcjIy/szD8xP0HygAA==")

        let identity = try CSRBuilder.makeIdentity()
        let key = try P256.Signing.PrivateKey(pemRepresentation: identity.privateKeyPem).publicKey
        let blocks = PEMText.decodeAll(identity.csrPem, label: "CERTIFICATE REQUEST")
        XCTAssertEqual(blocks.count, 1)
        let request = try [UInt8](XCTUnwrap(blocks.first))
        // The same part for this key, ecdsa-with-SHA256, and the signature in
        // a BIT STRING without unused bits.
        let header: [UInt8] = [0x30, 0x81, UInt8(truncatingIfNeeded: request.count - 3)]
        let info = CSRBuilder.certificationRequestInfo(publicKey: key, commonName: CSRBuilder.commonName)
        let algorithm: [UInt8] = [0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]
        let signature = [UInt8](request.dropFirst(header.count + info.count + algorithm.count + 3))
        let bits: [UInt8] = [0x03, UInt8(truncatingIfNeeded: signature.count + 1), 0x00]
        XCTAssertEqual(request, header + info + algorithm + bits + signature)
        let read = try P256.Signing.ECDSASignature(derRepresentation: signature)
        XCTAssertTrue(key.isValidSignature(read, for: Data(info)))
    }

    func testOwnerChangeBeforeProfileDeletionDoesNotReachTheEngine() throws {
        let manager = NETunnelProviderManager()
        let configuration = NETunnelProviderProtocol()
        configuration.providerBundleIdentifier = TunnelController.providerBundleIdentifier
        configuration.providerConfiguration = [
            TunnelIPC.configurationOwnerKey: TunnelOwner.openvpn.rawValue,
            TunnelIPC.configurationUserKey: AutomaticResume.currentUser,
            TunnelIPC.configurationEpochKey: "epoch",
        ]
        manager.protocolConfiguration = configuration
        manager.isEnabled = true
        manager.isOnDemandEnabled = true
        let status = TunnelSessionStatus(
            owner: .openvpn, phase: .tunnel, killSwitch: true, ipv4Only: false,
            engineRunning: true, peerHealthy: nil, connectInFlight: false,
            relayPort: nil, splitTunnelRangesUnrouted: nil, mutationGeneration: "one"
        )
        let reply = try JSONDecoder().decode(JSONValue.self, from: JSONEncoder().encode(status))
        var sent: [String] = []
        var environment = TunnelEnvironment()
        environment.isRemoved = { false }
        environment.status = { _ in .connected }
        environment.loadAll = { $0([manager], nil) }
        environment.stop = { _ in XCTFail("stopped the new session") }
        environment.save = { _, done in XCTFail("changed the new session"); done(nil) }
        environment.send = { method, done in
            sent.append(method)
            // The original request started on this desktop. A new owner
            // connected while the extension was answering session.status.
            configuration.providerConfiguration = [TunnelIPC.configurationUserKey: "other"]
            manager.protocolConfiguration = configuration
            done(.success(reply))
        }
        let controller = TunnelController(environment: environment)
        let finished = expectation(description: "foreign maintenance refused")
        controller.send(method: "openvpn.deleteProfile", args: nil, secret: nil, timeout: 1) { result in
            guard case .failure(let error) = result else {
                XCTFail("the previous user deleted the new profile")
                finished.fulfill()
                return
            }
            XCTAssertEqual(error.code, "runtime_owned_by_another_user")
            controller.suspendForMigration(family: .wireguard) { refused in
                XCTAssertEqual(refused?.code, "runtime_owned_by_another_user")
                controller.engineRunning(where: { $0.engineRunning }) { running in
                    XCTAssertEqual(running, false)
                    XCTAssertEqual(sent, [TunnelMethod.sessionStatus])
                    finished.fulfill()
                }
            }
        }
        wait(for: [finished], timeout: 5)
    }

    func testOnlyTheCurrentUsersSessionAcceptsMaintenanceCommands() throws {
        let a = SessionMutation(user: "501", generation: "one")
        let b = SessionMutation(user: "502", generation: "two")
        let saved = [TunnelIPC.configurationUserKey: a.user, TunnelIPC.configurationEpochKey: "epoch"]
        for method in [
            "wireguard.suspendForMigration", "openvpn.suspendForMigration",
            "wireguard.resetIdentity", "wireguard.recreateIdentityForAccount",
            "wireguard.resetAmneziaWgIdentity", "openvpn.deleteProfile",
            "wireguard.prepareConnection", "wireguard.prepareAmneziaWgConnection", "openvpn.prepareConnection",
            "wireguard.connect", "wireguard.connectStealth", "wireguard.connectAmneziaWg",
            "openvpn.importAndConnect", "wireguard.reconnect", "openvpn.reconnect", "session.renewStealth",
        ] {
            var request = TunnelRequest(method: method, epoch: "epoch")
            XCTAssertNotNil(SessionMutation.refusal(request, live: a, saved: saved))
            request.mutation = a
            let message = try TunnelRequest.decode(try request.encoded())
            XCTAssertNil(SessionMutation.refusal(message, live: a, saved: saved))
            // B took over while the message was queued. Even an old NE
            // configuration naming A must not admit that command.
            XCTAssertEqual(SessionMutation.refusal(message, live: b, saved: saved)?.code,
                           "runtime_owned_by_another_user")
            let restarted = SessionMutation(user: a.user, generation: b.generation)
            XCTAssertEqual(SessionMutation.refusal(message, live: restarted, saved: saved)?.code,
                           "connection_cancelled")
            XCTAssertNotNil(SessionMutation.refusal(message, live: a, saved: SavedEpoch.renewed(saved)))
            XCTAssertNotNil(SessionMutation.refusal(message, live: a, saved: nil))
            // A stale sender cannot use the latest generation of B.
            request.mutation = restarted
            XCTAssertNotNil(SessionMutation.refusal(request, live: b, saved: [TunnelIPC.configurationUserKey: b.user]))
        }
        for method in ["wireguard.disconnect", "openvpn.disconnect"] {
            XCTAssertNil(SessionMutation.refusal(TunnelRequest(method: method), live: b, saved: saved))
        }
        var restart = TunnelRequest(method: TunnelMethod.sessionRestarting, epoch: "epoch")
        XCTAssertFalse(SessionMutation.protects(restart.method))
        XCTAssertTrue(SessionMutation.protects(restart.method, automaticRestart: true))
        restart.mutation = a
        XCTAssertNil(SessionMutation.refusal(restart, live: a, saved: saved))
        XCTAssertNotNil(SessionMutation.refusal(restart, live: b, saved: saved))
    }

    func testAutomaticStartMatchesTheSavedDesktopBeforeAnyGenerationExists() {
        let request = TunnelRequest(method: "wireguard.prepareConnection", epoch: "live")
        var saved: [String: Any] = [
            TunnelIPC.configurationUserKey: "501", TunnelIPC.configurationEpochKey: "live",
        ]
        XCTAssertTrue(SessionMutation.matchesStart(request, user: "501", saved: saved))
        XCTAssertFalse(SessionMutation.matchesStart(request, user: "502", saved: saved))
        XCTAssertFalse(SessionMutation.matchesStart(request, user: nil, saved: saved))
        XCTAssertFalse(SessionMutation.matchesStart(request, user: "501", saved: SavedEpoch.renewed(saved)))
        saved[TunnelIPC.configurationReleasedKey] = true
        XCTAssertFalse(SessionMutation.matchesStart(request, user: "501", saved: saved))
    }

    func testReconnectNeverRetiresAGenerationItDidNotAddress() throws {
        for family in [TunnelFamily.wireguard, .openvpn] {
            for change in ["user", "epoch", "generation", "cancel", "none"] {
                let manager = NETunnelProviderManager()
                let configuration = NETunnelProviderProtocol()
                configuration.providerBundleIdentifier = TunnelController.providerBundleIdentifier
                let owner: TunnelOwner = family == .openvpn ? .openvpn : .wireguard
                let protection = try XCTUnwrap(ProtectionOptions.decode(["killSwitch": .bool(false)]))
                var saved = SessionPlan(owner: owner, protection: protection).providerConfiguration(over: nil)
                configuration.providerConfiguration = saved
                manager.protocolConfiguration = configuration
                manager.isEnabled = true
                var generation = "original"
                var commands = 0
                var stops = 0
                var status = NEVPNStatus.connected
                var environment = TunnelEnvironment()
                environment.isRemoved = { false }
                environment.status = { _ in status }
                environment.connectedAt = { _ in Date(timeIntervalSinceReferenceDate: 100) }
                environment.loadAll = { $0([manager], nil) }
                environment.stop = { _ in stops += 1; status = .disconnected }
                environment.trace = { _, done in done() }
                environment.save = { _, done in XCTFail("changed the configuration"); done(nil) }
                let attempt = ConnectAttempt(family: family)
                environment.send = { method, done in
                    if method == TunnelMethod.sessionStatus {
                        if change == "user" { saved[TunnelIPC.configurationUserKey] = "other" }
                        if change == "epoch" { saved[TunnelIPC.configurationEpochKey] = "another" }
                        if change == "cancel" {
                            XCTAssertNil(attempt.providerRequestID)
                            attempt.cancel()
                        }
                        configuration.providerConfiguration = saved
                        manager.protocolConfiguration = configuration
                        done(.success(.object([
                            "owner": .string(owner.rawValue), "phase": .string("standby"),
                            "killSwitch": .bool(false), "ipv4Only": .bool(false),
                            "engineRunning": .bool(false), "connectInFlight": .bool(false),
                            "mutationGeneration": .string(generation),
                        ])))
                    } else {
                        XCTAssertEqual(method, family.method("reconnect"))
                        XCTAssertNotNil(attempt.providerRequestID)
                        commands += 1
                        if change == "generation" { generation = "successor" }
                        done(.failure(TunnelError("connection_cancelled")))
                    }
                }
                let controller = TunnelController(environment: environment)
                let finished = expectation(description: "reconnect \(change)")
                controller.reconnect(
                    family: family, arguments: .object([:]), secret: nil,
                    requiresConnectedStatus: family == .wireguard, attempt: attempt
                ) { result in
                    defer { finished.fulfill() }
                    guard case .failure(let error) = result else { XCTFail("unexpected success"); return }
                    XCTAssertEqual(error.code, change == "user" ? "runtime_owned_by_another_user" : "connection_cancelled")
                    XCTAssertNil(attempt.providerRequestID)
                }
                wait(for: [finished], timeout: 5)
                XCTAssertEqual(commands, ["none", "generation"].contains(change) ? 1 : 0, change)
                XCTAssertEqual(stops, ["none", "cancel"].contains(change) ? 1 : 0, change)
            }
        }
    }

    func testLocalCommitFailureSuspendsOnlyTheActivationInTheReceipt() throws {
        for owner in [TunnelOwner.openvpn, .amneziawg] {
            for killSwitch in [false, true] {
                for change in ["none", "user", "date", "epoch", "generation", "during", "after",
                               "missing", "old", "late", "lost", "running", "engine"] {
                    if change == "late" && owner == .openvpn { continue }
                    try exerciseFailedCommit(owner: owner, killSwitch: killSwitch, change: change)
                }
            }
        }
    }

    private func exerciseFailedCommit(owner: TunnelOwner, killSwitch: Bool, change: String) throws {
        let family = TunnelFamily.of(owner)
        let method = owner == .openvpn ? "openvpn.importAndConnect" : "wireguard.connectAmneziaWg"
        let plan = SessionPlan(owner: owner, protection: try XCTUnwrap(
            ProtectionOptions.decode(["killSwitch": .bool(killSwitch)])))
        let manager = NETunnelProviderManager()
        let configuration = NETunnelProviderProtocol()
        configuration.providerBundleIdentifier = TunnelController.providerBundleIdentifier
        configuration.providerConfiguration = plan.providerConfiguration(over: nil)
        configuration.includeAllNetworks = plan.includeAllNetworks
        configuration.enforceRoutes = plan.enforceRoutes
        configuration.excludeLocalNetworks = plan.excludeLocalNetworks
        manager.protocolConfiguration = configuration
        manager.isEnabled = true
        manager.isOnDemandEnabled = killSwitch
        manager.onDemandRules = [NEOnDemandRuleConnect()]
        var date = Date(timeIntervalSinceReferenceDate: 100)
        var status = NEVPNStatus.connected
        var generation = "before"
        var running = false
        var suspensions = 0
        var stops = 0
        var sentID: String?
        var confirmedID: String?
        var environment = TunnelEnvironment()
        environment.isRemoved = { false }
        environment.activate = { $0(nil) }
        environment.trace = { _, done in done() }
        environment.loadAll = { $0([manager], nil) }
        environment.status = { _ in status }
        environment.connectedAt = { _ in date }
        environment.stop = { _ in stops += 1; status = .disconnected }
        environment.save = { _, done in XCTFail("changed a running configuration"); done(nil) }
        if change == "late" { environment.connectionTimeout = { _ in 0 } }
        // Use the real encoded envelopes, including the timeout confirmation.
        environment.sendProviderMessage = { _, bytes, done in
            let request = try TunnelRequest.decode(bytes)
            let reply: TunnelReply
            switch request.method {
            case TunnelMethod.sessionStatus:
                reply = .success(request.id, .object([
                    "owner": .string(owner.rawValue), "phase": .string(running ? "tunnel" : "standby"),
                    "killSwitch": .bool(killSwitch), "ipv4Only": .bool(false),
                    "engineRunning": .bool(running), "connectInFlight": .bool(false),
                    "mutationGeneration": .string(generation),
                ]))
            case method:
                sentID = request.id
                XCTAssertEqual(request.mutation?.generation, "before")
                if change == "engine" {
                    done(TunnelReply.failure(request.id, TunnelError("tunnel_failure")).encoded())
                    return
                }
                generation = "accepted"
                running = true
                if change == "late" { return }
                let receipt = change == "old" ? "before" : generation
                reply = .success(request.id, mutationGeneration: change == "missing" ? nil : receipt)
            case TunnelMethod.sessionWireGuardResult:
                confirmedID = request.args?.stringValue
                reply = .success(request.id, mutationGeneration: "accepted")
            case family.method("suspendForMigration"):
                XCTAssertEqual(request.mutation?.generation, "accepted")
                if change == "during" { generation = "successor" }
                let live = SessionMutation(user: AutomaticResume.currentUser, generation: generation)
                if let error = SessionMutation.refusal(request, live: live, saved: configuration.providerConfiguration) {
                    reply = .failure(request.id, error)
                } else {
                    suspensions += 1
                    running = change == "running"
                    if change == "after" { generation = "successor" }
                    if change == "lost" { done(nil); return }
                    reply = running ? .failure(request.id, TunnelError("tunnel_failure")) : .success(request.id)
                }
            default:
                XCTFail("unexpected method \(request.method)")
                reply = .failure(request.id, TunnelError("invalid_request"))
            }
            done(reply.encoded())
        }
        let controller = TunnelController(environment: environment)
        let label = "\(method) kill switch \(killSwitch) \(change)"
        let finished = expectation(description: label)
        let request = ConnectRequest(
            plan: plan, prepare: TunnelRequest(method: family.method("prepareConnection")),
            method: method, arguments: .object([:]), secret: nil)
        let local = owner == .openvpn ? TunnelError("openvpn_local_identity_failed") :
            TunnelError.stage("storage_failure", "amneziawg_profile")
        XCTAssertTrue(controller.enqueue { done in
            let attempt = controller.beginAttempt(family)
            let end: (Result<JSONValue, TunnelError>) -> Void = { result in
                XCTAssertEqual(result, .failure(change == "engine" ? TunnelError("tunnel_failure") : local), label)
                controller.endAttempt(attempt)
                done()
                finished.fulfill()
            }
            controller.connect(request, automaticResume: false, attempt: attempt) { result in
                guard case .success = result else { end(result); return }
                if change == "user" || change == "epoch" {
                    var saved = configuration.providerConfiguration ?? [:]
                    saved[change == "user" ? TunnelIPC.configurationUserKey : TunnelIPC.configurationEpochKey] = "other"
                    configuration.providerConfiguration = saved
                    manager.protocolConfiguration = configuration
                }
                if change == "date" { date.addTimeInterval(60) }
                if change == "generation" { generation = "successor" }
                controller.endFailedLocalCommit(local, retainsProtection: killSwitch, attempt: attempt, completion: end)
            }
        })
        wait(for: [finished], timeout: 5)
        XCTAssertNotNil(sentID, label)
        XCTAssertEqual(confirmedID, change == "late" ? sentID : nil, label)
        XCTAssertEqual(suspensions, ["none", "late", "lost", "after", "running"].contains(change) ? 1 : 0, label)
        let shouldStop = !killSwitch && ["none", "late", "lost", "engine"].contains(change)
        XCTAssertEqual(stops, shouldStop ? 1 : 0, label)
    }

    func testEachAccountFindsItsOwnKeysAgain() throws {
        let first = try identityRecords(of: "account-a")
        let second = try identityRecords(of: "account-b")
        var stored = first
        stored[IdentityStore.amneziaWgProfileItem] = Data("profile".utf8)
        let items = IdentityItems(
            read: { item in
                guard let data = stored[item] else { return .missing }
                return .found(data)
            },
            write: { item, data in
                stored[item] = data
                return errSecSuccess
            },
            delete: { item in
                stored.removeValue(forKey: item)
                return errSecSuccess
            }
        )

        // A new account starts without any key, nor the profile of the other.
        XCTAssertNil(IdentityStore.switchAccount(to: "account-b", items: items))
        XCTAssertNil(stored[IdentityStore.amneziaWgProfileItem])
        for item in first.keys { XCTAssertNil(stored[item], item) }
        stored.merge(second) { _, new in new }

        XCTAssertNil(IdentityStore.switchAccount(to: "account-a", items: items))
        for (item, data) in first {
            XCTAssertEqual(stored[item], data, item)
            XCTAssertNil(stored[IdentityStore.keptItem(item, of: "account-a")], item)
        }
        // Signing in again with the same account changes nothing.
        let settled = stored
        XCTAssertNil(IdentityStore.switchAccount(to: "account-a", items: items))
        XCTAssertEqual(stored, settled)

        // The keys that an account erased do not come back; the others do.
        for item in first.keys { stored.removeValue(forKey: item) }
        XCTAssertNil(IdentityStore.switchAccount(to: "account-b", items: items))
        XCTAssertEqual(stored, second)
        XCTAssertNil(IdentityStore.switchAccount(to: "account-a", items: items))
        for item in first.keys { XCTAssertNil(stored[item], item) }
    }

    func testAChangeOfAccountThatFailsLosesNoKey() throws {
        let first = try identityRecords(of: "account-a")
        for refused in 0..<4 {
            var stored = first
            var writes = 0
            var refuses = true
            let items = IdentityItems(
                read: { item in
                    guard let data = stored[item] else { return .missing }
                    return .found(data)
                },
                write: { item, data in
                    defer { writes += 1 }
                    if refuses, writes == refused { return errSecInteractionNotAllowed }
                    stored[item] = data
                    return errSecSuccess
                },
                delete: { item in
                    stored.removeValue(forKey: item)
                    return errSecSuccess
                }
            )
            XCTAssertNotNil(IdentityStore.switchAccount(to: "account-b", items: items))
            // The account in use has not changed, so the sign-in starts over.
            XCTAssertEqual(stored[IdentityStore.wireGuardItem], first[IdentityStore.wireGuardItem])
            for (item, data) in first {
                XCTAssertEqual(stored[item] ?? stored[IdentityStore.keptItem(item, of: "account-a")], data, item)
            }
            refuses = false
            XCTAssertNil(IdentityStore.switchAccount(to: "account-b", items: items))
            XCTAssertNil(IdentityStore.switchAccount(to: "account-a", items: items))
            XCTAssertEqual(stored, first)
        }
    }

    func testTheFirstAccountFindsItsKeysAfterAnInterruptedChange() throws {
        let first = try identityRecords(of: "account-a")
        let second = try identityRecords(of: "account-b")
        var before = first
        for (item, data) in second { before[IdentityStore.keptItem(item, of: "account-b")] = data }
        // Two writes for each item: the key that leaves, and the one that
        // comes back.
        for refused in 0..<(2 * first.count) {
            var stored = before
            var writes = 0
            let items = IdentityItems(
                read: { item in
                    guard let data = stored[item] else { return .missing }
                    return .found(data)
                },
                write: { item, data in
                    defer { writes += 1 }
                    if writes == refused { return errSecInteractionNotAllowed }
                    stored[item] = data
                    return errSecSuccess
                },
                delete: { item in
                    stored.removeValue(forKey: item)
                    return errSecSuccess
                }
            )
            XCTAssertNotNil(IdentityStore.switchAccount(to: "account-b", items: items))
            // The first account signs in again, not the second.
            XCTAssertNil(IdentityStore.switchAccount(to: "account-a", items: items))
            XCTAssertEqual(stored, before, "write \(refused)")
        }
    }

    func testANewAmneziaWgKeyReplacesNoKeyOfAnotherAccount() throws {
        let item = IdentityStore.amneziaWgIdentityItem
        let keptFirst = IdentityStore.keptItem(item, of: "account-a")
        let keptSecond = IdentityStore.keptItem(item, of: "account-b")
        let first = try XCTUnwrap(identityRecords(of: "account-a")[item])
        let second = try XCTUnwrap(identityRecords(of: "account-b")[item])
        var stored = [item: first, keptSecond: second]
        var writable = false
        let items = IdentityItems(
            read: { item in
                guard let data = stored[item] else { return .missing }
                return .found(data)
            },
            write: { item, data in
                guard writable else { return errSecInteractionNotAllowed }
                stored[item] = data
                return errSecSuccess
            },
            delete: { item in
                stored.removeValue(forKey: item)
                return errSecSuccess
            }
        )
        func publicKey(of account: String, engineRunning: Bool = false) -> String? {
            IdentityStore.amneziaWgIdentity(
                account: account, create: true, engineRunning: engineRunning, items: items
            )?.publicKey
        }

        // The key in use cannot be kept: no other one takes its place.
        XCTAssertNil(publicKey(of: "account-b"))
        XCTAssertEqual(stored, [item: first, keptSecond: second])
        writable = true
        XCTAssertNil(publicKey(of: "account-b", engineRunning: true))
        XCTAssertEqual(stored, [item: first, keptSecond: second])

        XCTAssertNotNil(publicKey(of: "account-b"))
        XCTAssertEqual(stored, [item: second, keptFirst: first])
        // An account without any key gets a new one.
        XCTAssertNotNil(publicKey(of: "account-c"))
        XCTAssertNotNil(stored[item])
        XCTAssertEqual(stored[keptFirst], first)
        XCTAssertEqual(stored[keptSecond], second)
    }

    func testADamagedWireGuardIdentityIsToldApartFromAKeychainError() throws {
        func read(_ answer: IdentityKeychain.ReadResult) -> Result<WireGuardIdentity?, TunnelError> {
            IdentityStore.readWireGuard(items: IdentityItems(read: { _ in answer }))
        }
        let record = try XCTUnwrap(identityRecords(of: "account-a")[IdentityStore.wireGuardItem])
        guard case .success(let identity?) = read(.found(record)) else {
            XCTFail("a usable identity is not read")
            return
        }
        XCTAssertEqual(identity.account, "account-a")
        guard case .success(.none) = read(.missing) else {
            XCTFail("a missing identity is not one to replace")
            return
        }

        // The keys of two pairs.
        var mixed = try XCTUnwrap(JSONSerialization.jsonObject(with: record) as? [String: Any])
        mixed["publicKey"] = try XCTUnwrap(WireGuardKeys.generate()).publicKey
        for damaged in [Data("damaged".utf8), try JSONSerialization.data(withJSONObject: mixed)] {
            guard case .failure(let error) = read(.found(damaged)) else {
                XCTFail("a damaged identity is read")
                return
            }
            XCTAssertEqual(error.code, "key_unavailable")
        }
        // A new identity would need the same Keychain.
        guard case .failure(let error) = read(.failure(errSecInteractionNotAllowed)) else {
            XCTFail("a Keychain error is an identity")
            return
        }
        XCTAssertEqual(error.code, "storage_failure")
    }

    /// The key may still be whole: no new one takes its place, and a reset
    /// for an account deletes nothing.
    func testAnAmneziaWgKeyThatCannotBeReadIsNotReplaced() throws {
        let item = IdentityStore.amneziaWgIdentityItem
        let record = try XCTUnwrap(identityRecords(of: "account-a")[item])
        var later = try XCTUnwrap(JSONSerialization.jsonObject(with: record) as? [String: Any])
        later["v"] = 2
        let answers: [(String, IdentityKeychain.ReadResult)] = [
            ("Keychain error", .failure(errSecInteractionNotAllowed)),
            ("later version", .found(try JSONSerialization.data(withJSONObject: later))),
        ]
        for (label, answer) in answers {
            for account in ["account-a", "account-b"] {
                var changed: [String] = []
                let items = IdentityItems(
                    read: { $0 == item ? answer : .missing },
                    write: { item, _ in
                        changed.append(item)
                        return errSecSuccess
                    },
                    delete: { item in
                        changed.append(item)
                        return errSecSuccess
                    }
                )
                let keys = IdentityStore.amneziaWgIdentity(
                    account: account, create: true, engineRunning: false, items: items)
                XCTAssertNil(keys?.publicKey, label)
                XCTAssertFalse(IdentityStore.resetAmneziaWg(account: account, items: items), label)
                XCTAssertEqual(changed, [], label)
            }
        }
    }

    /// No account can use it any more: a new identity or a reset goes over
    /// it, and every other key stays.
    func testADamagedAmneziaWgKeyIsReplaced() throws {
        let item = IdentityStore.amneziaWgIdentityItem
        let keptFirst = IdentityStore.keptItem(item, of: "account-a")
        let keptSecond = IdentityStore.keptItem(item, of: "account-b")
        let first = try XCTUnwrap(identityRecords(of: "account-a")[item])
        let second = try XCTUnwrap(identityRecords(of: "account-b")[item])
        var broken = try XCTUnwrap(JSONSerialization.jsonObject(with: first) as? [String: Any])
        broken["privateKey"] = "damaged"
        for damaged in [Data("damaged".utf8), try JSONSerialization.data(withJSONObject: broken)] {
            var stored = [item: damaged, keptSecond: second]
            let items = IdentityItems(
                read: { item in
                    guard let data = stored[item] else { return .missing }
                    return .found(data)
                },
                write: { item, data in
                    stored[item] = data
                    return errSecSuccess
                },
                delete: { item in
                    stored.removeValue(forKey: item)
                    return errSecSuccess
                }
            )
            func publicKey(create: Bool = true, engineRunning: Bool = false) -> String? {
                IdentityStore.amneziaWgIdentity(
                    account: "account-a", create: create, engineRunning: engineRunning, items: items
                )?.publicKey
            }

            // Only when a new identity is asked for, and nothing runs.
            XCTAssertNil(publicKey(create: false))
            XCTAssertNil(publicKey(engineRunning: true))
            XCTAssertEqual(stored, [item: damaged, keptSecond: second])
            let created = try XCTUnwrap(publicKey())
            XCTAssertEqual(publicKey(create: false), created)
            XCTAssertEqual(stored[keptSecond], second)

            // The key kept for the account comes before a new one.
            stored = [item: damaged, keptFirst: first, keptSecond: second]
            XCTAssertNotNil(publicKey())
            XCTAssertEqual(stored, [item: first, keptSecond: second])

            stored = [item: damaged, keptSecond: second]
            XCTAssertTrue(IdentityStore.resetAmneziaWg(account: "account-a", items: items))
            XCTAssertEqual(stored, [keptSecond: second])
        }
    }

    func testADamagedIdentityStaysForItsReader() {
        let damaged = Data("damaged".utf8)
        var stored = [IdentityStore.openVpnActiveItem: damaged]
        let items = IdentityItems(
            read: { item in
                guard let data = stored[item] else { return .missing }
                return .found(data)
            },
            write: { item, data in
                stored[item] = data
                return errSecSuccess
            },
            delete: { item in
                stored.removeValue(forKey: item)
                return errSecSuccess
            }
        )
        XCTAssertNil(IdentityStore.switchAccount(to: "account-b", items: items))
        XCTAssertEqual(stored, [IdentityStore.openVpnActiveItem: damaged])
    }
}

// MARK: Desktop lifecycle

extension RunnerTests {
    func testClearCancelsAPendingNotificationPermission() throws {
        var permission: StatusNotificationQueue.Completion?
        var results: [Bool] = []
        var removals = 0
        let queue = StatusNotificationQueue { removals += 1 }
        queue.show(authorize: { permission = $0 }, post: { _ in
            XCTFail("a disconnected VPN must not be announced as connected")
        }, completion: { results.append($0) })
        queue.clear()
        let grant = try XCTUnwrap(permission)
        grant(true)
        XCTAssertEqual(removals, 1)
        XCTAssertEqual(results, [false])
    }

    func testNotificationPermissionsAnsweredInReverseOrder() {
        var permissions: [StatusNotificationQueue.Completion] = []
        var posted: [String] = []
        var results: [Bool] = []
        let queue = StatusNotificationQueue { XCTFail("the latest status should remain") }
        for status in ["connected", "blocked"] {
            queue.show(authorize: { permissions.append($0) }, post: { done in
                posted.append(status)
                done(true)
            }, completion: { results.append($0) })
        }
        for grant in permissions.reversed() { grant(true) }
        XCTAssertEqual(posted, ["blocked"])
        XCTAssertEqual(results, [true, false])
    }

    func testClearWhilePostingRemovesTheLateDeliveryBeforePostingAgain() throws {
        var finish: StatusNotificationQueue.Completion?
        var operations: [String] = []
        var results: [Bool] = []
        let queue = StatusNotificationQueue { operations.append("remove") }
        queue.show(authorize: { $0(true) }, post: { done in
            operations.append("connected")
            finish = done
        }, completion: { results.append($0) })
        let first = queue.generation
        queue.clear()
        XCTAssertNotEqual(queue.generation, first)
        for status in ["error", "blocked"] {
            queue.show(authorize: { $0(true) }, post: { done in
                operations.append(status)
                done(true)
            }, completion: { results.append($0) })
        }
        XCTAssertEqual(operations, ["connected", "remove"])
        let delivered = try XCTUnwrap(finish)
        delivered(true)
        XCTAssertEqual(operations, ["connected", "remove", "remove", "blocked"])
        XCTAssertEqual(results, [false, false, true])
    }

    func testQuitAfterCancelledLogoutAsksDartAgain() {
        var confirmations = 0
        func quit(_ now: TimeInterval, system: Bool = false, confirmed: Bool = false)
            -> NSApplication.TerminateReply {
            SessionEndWindow.shouldTerminate(
                since: 100, now: now, confirmed: confirmed, systemQuit: system, canAsk: true
            ) {
                confirmations += 1
            }
        }
        XCTAssertEqual(quit(101), .terminateNow)
        // Another application stopped the logout. The next Cmd+Q waits
        // for Dart to finish its Disconnect and call quit.
        XCTAssertEqual(quit(221), .terminateCancel)
        XCTAssertEqual(quit(222, confirmed: true), .terminateNow)
        XCTAssertEqual(quit(223, system: true), .terminateNow)
        XCTAssertEqual(confirmations, 1)
    }

    func testUnregisterEvenWhenALoginItemIsAwaitingApproval() {
        var status = SMAppService.Status.requiresApproval
        var removals = 0
        func remove() -> LaunchAtLogin.Outcome {
            LaunchAtLogin.remove(status: { status }, unregister: {
                removals += 1
                status = .notRegistered
            })
        }
        XCTAssertEqual(remove(), .applied)
        XCTAssertEqual(status, .notRegistered)
        XCTAssertEqual(remove(), .applied)
        XCTAssertEqual(removals, 1)
        XCTAssertEqual(LaunchAtLogin.remove(status: { .requiresApproval }, unregister: {}), .failed)
        XCTAssertEqual(LaunchAtLogin.remove(status: { .enabled }, unregister: {
            throw NSError(domain: "test", code: 1)
        }), .failed)
    }
}

/// Real controller and operation queue, with only system calls replaced.
private final class RunnerSessionFixture {
    let suite: String
    let defaults: UserDefaults
    let plan: SessionPlan
    var manager = NETunnelProviderManager()
    var status = NEVPNStatus.connected
    var date = Date(timeIntervalSinceReferenceDate: 100)
    var generation = "original"
    var sessionGeneration = "displayed"
    var liveOwner = TunnelOwner.wireguard
    var engineRunning = false
    var installed = true
    var extra: NETunnelProviderManager?
    var reverseOrder = false
    var extensionRemoved = false
    var refuseExtraRemoval = false
    var refuseExtraSave = false
    var unreadable = false
    var saves = 0
    var submittedUsers: [String?] = []
    var confirmStop = true
    var starts = 0
    var stops = 0
    var removals = 0
    var deactivations = 0
    var requests: [String] = []
    var stale = false
    var refuseRemoval = false
    var reloadFails = false
    var onReload: ((RunnerSessionFixture) -> Void)?
    var onTrace: ((RunnerSessionFixture) -> Void)?
    var onStatus: ((RunnerSessionFixture) -> Void)?
    var onStartFailure: ((RunnerSessionFixture) -> Void)?
    var afterRead: ((Bool) -> Void)?
    var command = Result<JSONValue, TunnelError>.failure(TunnelError("tunnel_failure"))
    var reads = 0
    var beforeRead: ((RunnerSessionFixture) -> Void)?
    var deferFirst = false
    var answerFirst: (() -> Void)?

    init(killSwitch: Bool = false) throws {
        let name = "RunnerSessionFixture." + UUID().uuidString
        suite = name
        defaults = try XCTUnwrap(UserDefaults(suiteName: name))
        plan = SessionPlan(owner: .wireguard, protection: try XCTUnwrap(
            ProtectionOptions.decode(["killSwitch": .bool(killSwitch)])))
        let configuration = NETunnelProviderProtocol()
        configuration.providerBundleIdentifier = TunnelController.providerBundleIdentifier
        configuration.providerConfiguration = plan.providerConfiguration(over: nil)
        configuration.includeAllNetworks = plan.includeAllNetworks
        configuration.enforceRoutes = plan.enforceRoutes
        configuration.excludeLocalNetworks = plan.excludeLocalNetworks
        manager.protocolConfiguration = configuration
        manager.isEnabled = true
        manager.onDemandRules = [NEOnDemandRuleConnect()]
        manager.isOnDemandEnabled = killSwitch
    }

    deinit { defaults.removePersistentDomain(forName: suite) }

    func change(_ key: String, to value: Any?) {
        let configuration = manager.protocolConfiguration as! NETunnelProviderProtocol
        var saved = configuration.providerConfiguration!
        saved[key] = value
        configuration.providerConfiguration = saved
        manager.protocolConfiguration = configuration
    }

    var epoch: String? {
        SavedEpoch.of((manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration)
    }

    func controller(
        observeChanges: Bool = false, configure: (inout TunnelEnvironment) -> Void = { _ in }
    ) -> TunnelController {
        var environment = TunnelEnvironment()
        let refused = NSError(domain: "NEVPNErrorDomain", code: 5)
        environment.defaults = defaults
        environment.isRemoved = { self.extensionRemoved }
        environment.activate = { $0(nil) }
        environment.activateAgain = { $0(nil) }
        environment.deactivate = { done in self.deactivations += 1; done(.success(.done)) }
        environment.status = { _ in self.status }
        environment.connectedAt = { _ in self.status == .connected ? self.date : nil }
        environment.start = { _, _ in
            self.starts += 1
            self.status = self.starts == 1 && self.onStartFailure != nil ? .disconnected : .connected
        }
        environment.startFailure = { _, done in
            self.onStartFailure?(self)
            done(TunnelError(RestorePolicy.startRequiresApp).nsError)
        }
        environment.sessionStopTimeout = 0
        environment.stop = { _ in
            self.stops += 1
            if self.confirmStop { self.status = .disconnected }
        }
        environment.loadAll = { done in
            self.reads += 1
            if self.deferFirst && self.reads == 1 {
                self.answerFirst = { done([], nil) }
                return
            }
            self.beforeRead?(self)
            let managers = [self.extra, self.installed ? self.manager : nil].compactMap { $0 }
            if self.unreadable { done(nil, refused) }
            else { done(self.reverseOrder ? Array(managers.reversed()) : managers, nil) }
            if let afterRead = self.afterRead {
                let present = self.installed
                DispatchQueue.main.async { afterRead(present) }
            }
        }
        environment.save = { manager, done in
            self.saves += 1
            let settings = manager.protocolConfiguration as? NETunnelProviderProtocol
            self.submittedUsers.append(settings?.providerConfiguration?[TunnelIPC.configurationUserKey] as? String)
            if self.refuseRemoval || (self.refuseExtraSave && manager === self.extra) { done(refused) }
            else if self.stale && self.saves == 1 { done(NSError(domain: "NEVPNErrorDomain", code: 4)) }
            else { done(nil) }
        }
        environment.reload = { _, done in
            if self.reloadFails { done(refused); return }
            self.onReload?(self)
            done(nil)
        }
        environment.remove = { manager, done in
            self.removals += 1
            if manager === self.extra && self.refuseExtraRemoval { done(refused) }
            else if manager === self.extra { self.extra = nil; done(nil) }
            else if self.refuseRemoval { done(refused) }
            else { self.installed = false; done(nil) }
        }
        environment.trace = { _, done in self.onTrace?(self); done() }
        environment.send = { method, done in
            if method == TunnelMethod.sessionStatus {
                self.onStatus?(self)
                done(.success(.object([
                    "owner": .string(self.liveOwner.rawValue), "phase": .string("standby"),
                    "killSwitch": .bool(false), "ipv4Only": .bool(false),
                    "engineRunning": .bool(self.engineRunning), "connectInFlight": .bool(false),
                    "mutationGeneration": .string(self.generation),
                    "sessionGeneration": .string(self.sessionGeneration),
                ])))
            } else {
                self.requests.append(method)
                done(self.command)
            }
        }
        configure(&environment)
        return TunnelController(environment: environment, observeChanges: observeChanges)
    }
}

/// The connection that a notification carries while its session runs.
private final class RunningConnection: NEVPNConnection {
    override var status: NEVPNStatus { .connected }
}

extension RunnerTests {
    private func automaticConnection(_ fixture: RunnerSessionFixture) -> String? {
        connection(fixture, automaticResume: true)
    }

    private func connection(
        _ fixture: RunnerSessionFixture,
        automaticResume: Bool,
        configure: (inout TunnelEnvironment) -> Void = { _ in }
    ) -> String? {
        let controller = fixture.controller(configure: configure)
        let completed = expectation(description: "connection")
        let request = ConnectRequest(
            plan: fixture.plan, prepare: TunnelRequest(method: "wireguard.prepareConnection", args: .object([:])),
            method: "wireguard.connect", arguments: .object([:]), secret: nil)
        var failure: String?
        XCTAssertTrue(controller.enqueue { done in
            let attempt = controller.beginAttempt(.wireguard)
            controller.connect(request, automaticResume: automaticResume, attempt: attempt) { result in
                if case .failure(let error) = result { failure = error.code }
                controller.endAttempt(attempt)
                done()
                completed.fulfill()
            }
        })
        wait(for: [completed], timeout: fixture.onStartFailure == nil ? 3 : 8)
        return failure
    }

    func testRefusedAutomaticConnectionDoesNotTouchTheOtherSession() throws {
        let fixture = try RunnerSessionFixture()
        fixture.change(TunnelIPC.configurationUserKey, to: "other")
        XCTAssertEqual(automaticConnection(fixture), "runtime_owned_by_another_user")
        XCTAssertEqual(fixture.requests, [])
        XCTAssertEqual(fixture.starts + fixture.stops + fixture.saves + fixture.removals, 0)
        XCTAssertEqual(fixture.status, .connected)
    }

    func testAutomaticConnectionNeverReenablesADisabledLiveProfile() throws {
        for status in [NEVPNStatus.connected, .reasserting] {
            let fixture = try RunnerSessionFixture()
            fixture.command = .success(.null)
            fixture.status = status
            fixture.manager.isEnabled = false
            XCTAssertEqual(automaticConnection(fixture), "connection_cancelled")
            XCTAssertFalse(fixture.manager.isEnabled)
            XCTAssertEqual(fixture.saves + fixture.stops + fixture.starts + fixture.requests.count, 0)
        }
    }

    func testAutomaticConnectionRechecksEnablementAfterAProviderProbe() throws {
        for restart in [false, true] {
            let fixture = try RunnerSessionFixture()
            if restart {
                let config = try XCTUnwrap(fixture.manager.protocolConfiguration as? NETunnelProviderProtocol)
                config.enforceRoutes = !fixture.plan.enforceRoutes
                fixture.manager.protocolConfiguration = config
            }
            fixture.command = .success(.null)
            fixture.onStatus = { $0.manager.isEnabled = false }
            XCTAssertEqual(automaticConnection(fixture), "connection_cancelled")
            XCTAssertFalse(fixture.manager.isEnabled)
            XCTAssertEqual(fixture.saves + fixture.stops + fixture.starts + fixture.requests.count, 0)
        }
    }

    func testRestartRejectsAProfileReplacedDuringTheOwnerProbe() throws {
        for automatic in [false, true] {
            let fixture = try RunnerSessionFixture()
            let config = try XCTUnwrap(fixture.manager.protocolConfiguration as? NETunnelProviderProtocol)
            config.enforceRoutes = !fixture.plan.enforceRoutes
            fixture.manager.protocolConfiguration = config
            fixture.command = .success(.null)
            fixture.onStatus = {
                $0.change(TunnelIPC.configurationUserKey, to: "other")
                $0.change(TunnelIPC.configurationEpochKey, to: "replacement")
            }
            let result = automatic ? automaticConnection(fixture) :
                explicitPrepare(fixture.controller(), plan: fixture.plan)?.code
            XCTAssertEqual(result, "runtime_owned_by_another_user")
            XCTAssertEqual(fixture.epoch, "replacement")
            XCTAssertEqual(fixture.saves + fixture.stops + fixture.starts + fixture.requests.count, 0)
        }
    }

    func testAutomaticConnectionRechecksOwnerAfterAStatusTransition() throws {
        let fixture = try RunnerSessionFixture()
        fixture.status = .connecting
        fixture.afterRead = { [weak fixture] _ in fixture?.status = .connected }
        fixture.beforeRead = {
            if $0.reads == 2 { $0.change(TunnelIPC.configurationUserKey, to: "other") }
        }
        XCTAssertEqual(automaticConnection(fixture), "runtime_owned_by_another_user")
        XCTAssertGreaterThanOrEqual(fixture.reads, 2)
        XCTAssertEqual(fixture.requests, [])
        XCTAssertEqual(fixture.starts + fixture.stops + fixture.saves, 0)
    }

    /// The rule can start the session again before the configuration is read:
    /// a cancellation would tell the window that the user stopped the VPN.
    func testARestartOnDemandDuringTheWaitIsNotAStop() throws {
        for removed in [false, true] {
            let fixture = try RunnerSessionFixture(killSwitch: true)
            fixture.status = .connecting
            fixture.afterRead = { [weak fixture] _ in fixture?.status = .disconnected }
            fixture.beforeRead = {
                guard $0.reads == 2 else { return }
                if removed { $0.installed = false } else { $0.status = .connecting }
            }
            XCTAssertEqual(
                automaticConnection(fixture), removed ? "connection_cancelled" : "network_protection_failed")
            XCTAssertEqual(fixture.reads, 2)
            XCTAssertEqual(fixture.starts + fixture.stops + fixture.saves, 0)
            XCTAssertTrue(fixture.manager.isOnDemandEnabled)
        }
    }

    func testTheAttemptsOnDemandDoNotHideThatNoSessionAnswers() throws {
        for silent in [false, true] {
            let fixture = try RunnerSessionFixture(killSwitch: true)
            fixture.status = .disconnected
            let controller = fixture.controller { environment in
                environment.start = { _, _ in throw TunnelError("tunnel_failure").nsError }
                if silent {
                    environment.send = { _, done in done(.failure(TunnelError("runtime_status_unavailable"))) }
                }
            }
            XCTAssertNotNil(explicitPrepare(controller, plan: fixture.plan))
            for status in [NEVPNStatus.disconnected, .connecting, .disconnected, .connected] {
                fixture.status = status
                let read = expectation(description: "status read")
                // As the window does, once the failed command has ended.
                DispatchQueue.main.async {
                    controller.networkProtectionStatus(family: .wireguard) { result in
                        let reply = try? result.get()
                        XCTAssertEqual(reply?["active"]?.boolValue, true)
                        XCTAssertEqual(reply?["blockedWithoutSession"]?.boolValue, status != .connected)
                        read.fulfill()
                    }
                }
                wait(for: [read], timeout: 5)
            }
        }
    }

    private func explicitPrepare(_ controller: TunnelController, plan: SessionPlan) -> TunnelError? {
        let prepared = expectation(description: "explicit prepare settled")
        var failure: TunnelError?
        XCTAssertTrue(controller.enqueue { done in
            let attempt = controller.beginAttempt(.wireguard)
            controller.admitRequest(automaticResume: false) { refusal in
                XCTAssertNil(refusal)
                controller.prepare(
                    plan: plan, request: TunnelRequest(
                        method: "wireguard.prepareConnection", args: .object([:])), attempt: attempt
                ) { result in
                    if case .failure(let error) = result { failure = error }
                    controller.endAttempt(attempt)
                    done()
                    prepared.fulfill()
                }
            }
        })
        wait(for: [prepared], timeout: 5)
        return failure
    }

    func testExplicitPrepareReplacesTheForeignEngineEvenWithMatchingRoutes() throws {
        let fixture = try RunnerSessionFixture()
        fixture.change(TunnelIPC.configurationUserKey, to: "other")
        fixture.command = .success(.null)
        let controller = fixture.controller()
        XCTAssertNil(explicitPrepare(controller, plan: fixture.plan))
        XCTAssertEqual(fixture.stops, 1)
        XCTAssertEqual(fixture.starts, 1)
        XCTAssertEqual(fixture.requests, [])
        XCTAssertEqual(fixture.submittedUsers, ["other", AutomaticResume.currentUser])
        XCTAssertFalse(controller.sessionOfAnotherUser)
    }

    func testFailedTakeoverKeepsForeignUserUntilStopIsConfirmed() throws {
        for killSwitch in [false, true] {
            for failure in ["reload", "verification", "timeout"] {
                let fixture = try RunnerSessionFixture(killSwitch: killSwitch)
                fixture.change(TunnelIPC.configurationUserKey, to: "other")
                fixture.command = .success(.null)
                fixture.reloadFails = failure == "reload"
                if failure == "verification" { fixture.onReload = { $0.reloadFails = true } }
                fixture.confirmStop = false
                let controller = fixture.controller()
                XCTAssertNotNil(explicitPrepare(controller, plan: fixture.plan))
                fixture.reloadFails = false
                let checked = expectation(description: "foreign engine still owned by the original user")
                controller.networkProtectionStatus(family: .wireguard) { state in
                    XCTAssertEqual((try? state.get())?["ownedByAnotherUser"]?.boolValue, true)
                    controller.disconnect(
                        family: .wireguard, stopTimeoutCode: "tunnel_failure", onlyCurrentUser: true
                    ) { error in
                        XCTAssertEqual(error?.code, "runtime_owned_by_another_user")
                        checked.fulfill()
                    }
                }
                wait(for: [checked], timeout: 5)
                XCTAssertEqual(fixture.submittedUsers, ["other"])
                XCTAssertEqual(fixture.stops, failure == "timeout" ? 1 : 0)
                XCTAssertEqual(fixture.starts, 0)
                XCTAssertEqual(fixture.status, .connected)
                XCTAssertTrue(fixture.requests.allSatisfy { $0 == TunnelMethod.sessionRestarting })
            }
        }
    }

    /// Between the stop of a takeover and the save of our user, on-demand can
    /// start the session again for the former one. The provider then refuses
    /// the prepare, although the configuration names us.
    func testPrepareReplacesASessionThatOnDemandStartedForTheFormerUser() throws {
        let me = AutomaticResume.currentUser
        let refused = "runtime_owned_by_another_user"
        for scenario in ["takeover", "takeover without a rule", "left behind", "always refused"] {
            let fixture = try RunnerSessionFixture(killSwitch: true)
            let takeover = scenario.hasPrefix("takeover")
            if scenario == "takeover without a rule" {
                // The former user had no kill switch: ours arms the rule.
                let former = try RunnerSessionFixture()
                fixture.manager.protocolConfiguration = former.manager.protocolConfiguration
                fixture.manager.isOnDemandEnabled = false
            }
            if takeover { fixture.change(TunnelIPC.configurationUserKey, to: "other") }
            fixture.command = .success(.null)
            var liveUser: String? = "other"
            let controller = fixture.controller { environment in
                // The rule brings the session back at once, for the user
                // that the configuration names at that moment.
                environment.stop = { manager in
                    fixture.stops += 1
                    fixture.date += 1
                    XCTAssertTrue(manager.isOnDemandEnabled, scenario)
                    guard scenario != "always refused" else { return }
                    liveUser = (manager.protocolConfiguration as? NETunnelProviderProtocol)?
                        .providerConfiguration?[TunnelIPC.configurationUserKey] as? String
                }
                let send = environment.send
                environment.send = { method, done in
                    guard method == "wireguard.prepareConnection", liveUser != me else {
                        send?(method, done)
                        return
                    }
                    fixture.requests.append(method)
                    done(.failure(TunnelError(refused)))
                }
            }
            let error = explicitPrepare(controller, plan: fixture.plan)
            XCTAssertEqual(error?.code, scenario == "always refused" ? refused : nil, scenario)
            XCTAssertEqual(liveUser, scenario == "always refused" ? "other" : me, scenario)
            XCTAssertEqual(fixture.submittedUsers, takeover ? ["other", me, me] : [me], scenario)
            XCTAssertEqual(fixture.stops, takeover ? 2 : 1, scenario)
            XCTAssertEqual(fixture.requests.filter { $0 == "wireguard.prepareConnection" }.count, 2, scenario)
            XCTAssertTrue(fixture.manager.isOnDemandEnabled, scenario)
        }
    }

    func testFailureStopsOnlyTheSameIdleSessionAfterTheTrace() throws {
        let changes: [(RunnerSessionFixture) -> Void] = [
            { $0.change(TunnelIPC.configurationUserKey, to: "other") },
            { $0.change(TunnelIPC.configurationEpochKey, to: "another-configuration") },
            { $0.date = Date(timeIntervalSinceReferenceDate: 160) },
            { $0.generation = "later" },
            { $0.unreadable = true },
        ]
        for change in changes {
            let fixture = try RunnerSessionFixture()
            fixture.onTrace = change
            XCTAssertEqual(automaticConnection(fixture), "tunnel_failure")
            XCTAssertEqual(fixture.requests, ["wireguard.connect"])
            XCTAssertEqual(fixture.stops + fixture.saves, 0)
            XCTAssertEqual(fixture.status, .connected)
        }
        let unchanged = try RunnerSessionFixture()
        XCTAssertEqual(automaticConnection(unchanged), "tunnel_failure")
        XCTAssertEqual(unchanged.stops, 1)
        XCTAssertEqual(unchanged.status, .disconnected)
    }

    /// What a request gives for the session that it was made for, then when
    /// another one took its place: error, starts, stops and last message.
    private static let dateOutcomes = [
        ("connect", "done 1 0 wireguard.connect", "connection_cancelled 1 0 none"),
        ("disconnect", "done 0 1 wireguard.disconnect", "connection_cancelled 0 0 none"),
        ("restart", "done 1 1 wireguard.connect", "connection_cancelled 0 0 none"),
        ("stale", "done 1 1 wireguard.connect", "network_protection_failed 0 0 session.restarting"),
        ("resume", "done 0 0 wireguard.connect", "connection_cancelled 0 0 none"),
        ("failure", "tunnel_failure 0 1 wireguard.connect", "tunnel_failure 0 0 wireguard.connect"),
        ("rule", "network_protection_failed 1 1 none", "network_protection_failed 1 0 none"),
        ("window", "done 0 0 none", "runtime_status_unavailable 0 0 none"),
    ]

    func testEachLoadedManagerMayHaveItsOwnConnectionDate() throws {
        for shift in [0, 0.000_003, 1] {
            for (path, same, _) in RunnerTests.dateOutcomes {
                XCTAssertEqual(try outcome(of: path, shift: shift), same, "\(path), \(shift) s")
            }
        }
        // Neither object has a date while the session comes up.
        XCTAssertEqual(try outcome(of: "starting"), "done 0 0 none")
    }

    func testASessionThatCameUpAMinuteLaterIsAnotherOne() throws {
        for (path, _, replaced) in RunnerTests.dateOutcomes {
            XCTAssertEqual(try outcome(of: path, replaced: true), replaced, path)
        }
        // Nor is it the same one 3 seconds apart, or when only one of the two
        // objects has a date.
        for (path, _, replaced) in RunnerTests.dateOutcomes where ["failure", "rule", "window"].contains(path) {
            XCTAssertEqual(try outcome(of: path, shift: 3), replaced, "\(path), 3 s")
            XCTAssertEqual(try outcome(of: path, shift: nil), replaced, "\(path), no date")
        }
    }

    private func outcome(of path: String, replaced: Bool = false, shift: TimeInterval? = 0) throws -> String {
        let fixture = try RunnerSessionFixture(killSwitch: path != "failure")
        if path != "failure" { fixture.command = .success(.null) }
        if ["connect", "rule"].contains(path) {
            // A first connection: the rule goes on once its session is up.
            fixture.status = .disconnected
            fixture.manager.isOnDemandEnabled = false
        }
        if path == "starting" { fixture.status = .connecting }
        if ["restart", "stale"].contains(path) {
            // The new server needs settings that apply at a session start.
            let running = try XCTUnwrap(fixture.manager.protocolConfiguration as? NETunnelProviderProtocol)
            running.enforceRoutes = !fixture.plan.enforceRoutes
            fixture.manager.protocolConfiguration = running
            fixture.stale = path == "stale"
        }
        let replace: (RunnerSessionFixture) -> Void = { if replaced { $0.date += 60 } }
        switch path {
        case "connect", "stale": fixture.onReload = replace
        case "failure": fixture.onTrace = replace
        case "rule":
            fixture.onReload = {
                // macOS refuses to save the rule on.
                if $0.refuseRemoval { replace($0) }
                $0.refuseRemoval = $0.starts == 1
            }
        default: fixture.onStatus = replace
        }
        var controller: TunnelController!
        controller = fixture.controller { environment in
            // A load makes a new object, which may give its own date.
            let (load, connectedAt, send) = (environment.loadAll, environment.connectedAt, environment.send)
            var loaded = [fixture.manager]
            environment.loadAll = { done in
                let next = NETunnelProviderManager()
                next.protocolConfiguration = fixture.manager.protocolConfiguration?.copy() as? NEVPNProtocol
                next.isEnabled = fixture.manager.isEnabled
                next.onDemandRules = fixture.manager.onDemandRules
                next.isOnDemandEnabled = fixture.manager.isOnDemandEnabled
                loaded.append(next)
                fixture.manager = next
                load(done)
            }
            environment.connectedAt = { manager in
                let index = loaded.firstIndex { $0 === manager } ?? 0
                guard index % 2 == 1, let date = connectedAt(manager) else { return connectedAt(manager) }
                return shift.map { date + $0 }
            }
            guard ["window", "starting"].contains(path) else { return }
            // The launch reads the preferences before the extension answers.
            environment.send = { method, done in
                controller.start()
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) { send?(method, done) }
            }
        }
        let settled = expectation(description: path)
        var failure: TunnelError?
        let end: (TunnelError?) -> Void = { failure = $0; settled.fulfill() }
        switch path {
        case "window", "starting":
            controller.networkProtectionStatus(family: .wireguard) { result in
                if case .failure(let error) = result { end(error) } else { end(nil) }
            }
        case "disconnect":
            controller.disconnect(family: .wireguard, stopTimeoutCode: "tunnel_failure", completion: end)
        default:
            let request = ConnectRequest(
                plan: fixture.plan, prepare: TunnelRequest(method: "wireguard.prepareConnection", args: .object([:])),
                method: "wireguard.connect", arguments: .object([:]), secret: nil)
            XCTAssertTrue(controller.enqueue { done in
                let attempt = controller.beginAttempt(.wireguard)
                controller.connect(request, automaticResume: path == "resume", attempt: attempt) { result in
                    controller.endAttempt(attempt)
                    done()
                    if case .failure(let error) = result { end(error) } else { end(nil) }
                }
            })
        }
        wait(for: [settled], timeout: 5)
        return "\(failure?.code ?? "done") \(fixture.starts) \(fixture.stops) \(fixture.requests.last ?? "none")"
    }

    func testStaleAutomaticWriteRequiresUnchangedAdmissionAndSuccessfulReload() throws {
        let changes: [(RunnerSessionFixture) -> Void] = [
            { $0.manager.isEnabled = false },
            { $0.change(TunnelIPC.configurationUserKey, to: "other") },
            { $0.change(TunnelIPC.configurationEpochKey, to: "new") },
            { $0.change(TunnelIPC.configurationReleasedKey, to: true) },
            { $0.status = .connected },
        ]
        for change in changes {
            let fixture = try RunnerSessionFixture()
            fixture.status = .disconnected
            fixture.stale = true
            fixture.onReload = change
            XCTAssertNotNil(automaticConnection(fixture))
            XCTAssertEqual(fixture.saves, 1)
            XCTAssertEqual(fixture.starts + fixture.stops + fixture.requests.count, 0)
        }
        for fails in [false, true] {
            let fixture = try RunnerSessionFixture()
            fixture.status = .disconnected
            fixture.stale = true
            fixture.reloadFails = fails
            fixture.command = .success(.null)
            XCTAssertEqual(automaticConnection(fixture) == nil, !fails)
            XCTAssertEqual(fixture.saves, fails ? 1 : 2)
            XCTAssertEqual(fixture.starts, fails ? 0 : 1)
        }
    }

    func testUnreadablePreferencesNeverConfirmAnAbsentVPNOrAuthorizeReconnect() throws {
        let fixture = try RunnerSessionFixture()
        fixture.unreadable = true
        let controller = fixture.controller()
        let failed = expectation(description: "all observations unavailable")
        failed.expectedFulfillmentCount = 5
        for family in [TunnelFamily.wireguard, .openvpn] {
            controller.isConnected(family: family) { result in
                guard case .failure(let error) = result else { XCTFail("reported offline"); return }
                XCTAssertEqual(error.code, "runtime_status_unavailable")
                failed.fulfill()
            }
            controller.networkProtectionStatus(family: family) { result in
                guard case .failure(let error) = result else { XCTFail("reported disconnected"); return }
                XCTAssertEqual(error.code, "runtime_status_unavailable")
                failed.fulfill()
            }
        }
        let attempt = controller.beginAttempt(.wireguard)
        controller.reconnect(
            family: .wireguard, arguments: .object([:]), secret: nil,
            requiresConnectedStatus: false, attempt: attempt
        ) { result in
            guard case .failure(let error) = result else { XCTFail("unexpected reconnect"); return }
            XCTAssertEqual(error.code, "runtime_status_unavailable")
            controller.endAttempt(attempt)
            failed.fulfill()
        }
        wait(for: [failed], timeout: 3)
        fixture.unreadable = false
        let recovered = expectation(description: "a fresh read sees the session")
        controller.networkProtectionStatus(family: .wireguard) { result in
            let state = try? result.get()
            XCTAssertEqual(state?["active"]?.boolValue, true)
            recovered.fulfill()
        }
        wait(for: [recovered], timeout: 3)
        // A later failure must not turn a previously verified manager into
        // permission to reconnect on whatever session is now running.
        fixture.unreadable = true
        let refused = expectation(description: "cached session is not authority")
        let retry = controller.beginAttempt(.wireguard)
        controller.reconnect(
            family: .wireguard, arguments: .object([:]), secret: nil,
            requiresConnectedStatus: false, attempt: retry
        ) { result in
            guard case .failure(let error) = result else { XCTFail("reconnected using cache"); return }
            XCTAssertEqual(error.code, "runtime_status_unavailable")
            controller.endAttempt(retry)
            refused.fulfill()
        }
        wait(for: [refused], timeout: 3)
        XCTAssertEqual(fixture.saves + fixture.stops + fixture.starts + fixture.requests.count, 0)
    }

    private func controllerTold(
        _ session: TunnelSessionStatus, by fixture: RunnerSessionFixture
    ) throws -> TunnelController {
        let answer = try JSONDecoder().decode(JSONValue.self, from: JSONEncoder().encode(session))
        return fixture.controller { environment in
            environment.send = { _, done in done(.success(answer)) }
        }
    }

    /// The window says that all the traffic is blocked, or that a part leaves
    /// directly, from these fields.
    func testTheWindowIsToldOnlyTheProtectionThatTheExtensionConfirmed() throws {
        func applied(_ splitMode: String, exceptions: Bool, verified: Bool) -> TunnelAppliedProtection {
            TunnelAppliedProtection(
                splitMode: splitMode, hasRouteExceptions: exceptions, killSwitchVerified: verified)
        }
        let full = applied("off", exceptions: false, verified: true)
        let direct = applied("exclude", exceptions: true, verified: true)
        let failed = applied("off", exceptions: false, verified: false)
        // The session, then the route exceptions (nil: unknown) and the kill
        // switch that are reported.
        let cases: [(
            label: String, status: NEVPNStatus, phase: TunnelPhase, engine: Bool, killSwitch: Bool,
            applied: TunnelAppliedProtection?, exceptions: Bool?, verified: Bool
        )] = [
            ("standby", .connected, .standby, false, true, full, false, true),
            ("standby with direct routes", .connected, .standby, false, true, direct, true, true),
            ("standby not confirmed", .connected, .standby, false, true, failed, false, false),
            ("standby without the kill switch", .connected, .standby, false, false, full, false, false),
            ("no plan yet", .connected, .standby, false, true, nil, nil, false),
            ("standby whose engine still runs", .connected, .standby, true, true, full, nil, false),
            ("starting", .connecting, .standby, false, true, full, nil, false),
            ("tunnel", .connected, .tunnel, true, true, full, false, true),
            ("tunnel with direct routes", .connected, .tunnel, true, true, direct, true, true),
            ("tunnel whose engine has stopped", .connected, .tunnel, false, true, full, nil, false),
        ]
        for entry in cases {
            let fixture = try RunnerSessionFixture(killSwitch: true)
            fixture.status = entry.status
            let session = TunnelSessionStatus(
                owner: .wireguard, phase: entry.phase, killSwitch: entry.killSwitch, ipv4Only: false,
                engineRunning: entry.engine, connectInFlight: false, sessionGeneration: "displayed",
                appliedProtection: entry.applied)
            let controller = try controllerTold(session, by: fixture)
            let read = expectation(description: entry.label)
            controller.networkProtectionStatus(family: .wireguard) { result in
                let state = try? result.get()
                let known = entry.exceptions != nil
                XCTAssertEqual(state?["active"]?.boolValue, true, entry.label)
                XCTAssertEqual(state?["hasRouteExceptions"]?.boolValue, entry.exceptions, entry.label)
                XCTAssertEqual(state?["killSwitchVerified"]?.boolValue, entry.verified, entry.label)
                XCTAssertEqual(
                    state?["appliedSplitMode"]?.stringValue, known ? entry.applied?.splitMode : nil, entry.label)
                XCTAssertEqual(state?["appliedIpv4Only"]?.boolValue, known ? false : nil, entry.label)
                read.fulfill()
            }
            wait(for: [read], timeout: 5)
        }
    }

    /// A WireGuard server that never answered is not connected. OpenVPN is up
    /// only once its server answered, and then says when it no longer does.
    func testOnlyATunnelWhoseServerAnswersIsConnected() throws {
        let cases: [(owner: TunnelOwner, phase: TunnelPhase, peerHealthy: Bool?, connected: Bool)] = [
            (.wireguard, .tunnel, true, true),
            (.wireguard, .tunnel, false, false),
            (.wireguard, .tunnel, nil, false),
            (.wireguard, .standby, true, false),
            (.openvpn, .tunnel, true, true),
            (.openvpn, .tunnel, false, false),
            (.openvpn, .tunnel, nil, true),
        ]
        for entry in cases {
            let fixture = try RunnerSessionFixture()
            let session = TunnelSessionStatus(
                owner: entry.owner, phase: entry.phase, killSwitch: false, ipv4Only: false,
                engineRunning: entry.phase == .tunnel, peerHealthy: entry.peerHealthy, connectInFlight: false)
            let controller = try controllerTold(session, by: fixture)
            let read = expectation(description: "\(entry)")
            controller.isConnected(family: TunnelFamily.of(entry.owner)) { result in
                XCTAssertEqual(try? result.get(), entry.connected, "\(entry)")
                read.fulfill()
            }
            wait(for: [read], timeout: 5)
        }
    }

    /// What the window reads.
    private func protectionState(_ controller: TunnelController) -> [String: JSONValue]? {
        let read = expectation(description: "status read")
        var state: [String: JSONValue]?
        controller.networkProtectionStatus(family: .wireguard) { result in
            state = try? result.get()
            read.fulfill()
        }
        wait(for: [read], timeout: 5)
        return state
    }

    /// Posts what macOS announces, and waits until the controller has read
    /// what it reads then (`answered`) and has saved the release that a stop
    /// owes.
    private func announce(
        _ notification: Notification.Name, to controller: TunnelController, answered: XCTestExpectation
    ) {
        // Saving the release reads the preferences again.
        answered.assertForOverFulfill = false
        NotificationCenter.default.post(name: notification, object: nil)
        wait(for: [answered], timeout: 5)
        let drained = expectation(description: "operations done")
        XCTAssertTrue(controller.enqueue { done in done(); drained.fulfill() })
        wait(for: [drained], timeout: 5)
    }

    /// In System Settings, or by another VPN that takes its place. The rule
    /// and includeAllNetworks must not go on blocking the network then.
    func testAConfigurationChangedOutsideTheApplicationIsAStop() throws {
        for change in ["none", "disabled", "rule off", "removed"] {
            let fixture = try RunnerSessionFixture(killSwitch: true)
            let controller = fixture.controller(observeChanges: true) { environment in
                // The end of the session alone says nothing here.
                environment.extensionActivated = { false }
            }
            XCTAssertEqual(protectionState(controller)?["active"]?.boolValue, true, change)
            // Every read of the preferences makes new objects.
            let next = NETunnelProviderManager()
            next.protocolConfiguration = fixture.manager.protocolConfiguration?.copy() as? NEVPNProtocol
            next.isEnabled = change != "disabled"
            next.onDemandRules = fixture.manager.onDemandRules
            next.isOnDemandEnabled = change != "rule off"
            fixture.manager = next
            fixture.installed = change != "removed"
            fixture.status = .disconnected
            let answered = expectation(description: change)
            fixture.afterRead = { _ in answered.fulfill() }
            announce(.NEVPNConfigurationChange, to: controller, answered: answered)

            let state = protectionState(controller)
            XCTAssertEqual(state?["active"]?.boolValue, false, change)
            XCTAssertEqual(state?["stoppedOutsideApp"]?.boolValue, change != "none", change)
            let released = ["disabled", "rule off"].contains(change)
            XCTAssertEqual(fixture.saves, released ? 1 : 0, change)
            XCTAssertEqual(next.isOnDemandEnabled, !released, change)
            XCTAssertEqual(next.protocolConfiguration?.includeAllNetworks, !released, change)
            XCTAssertEqual(fixture.starts + fixture.stops + fixture.requests.count, 0, change)
        }
    }

    /// A session that ends without an error was stopped by the user, unless
    /// the rule restarts it, or the extension is being replaced: an update
    /// ends the session in the same way.
    func testOnlyAnEndThatTheUserCausedIsAStop() throws {
        let refusal = TunnelError(RestorePolicy.stoppedOutsideApp).nsError
        // Whether the extension is activated at the end, then once the error
        // is read.
        let cases: [(
            label: String, killSwitch: Bool, before: NEVPNStatus, error: NSError?,
            atTheEnd: Bool, atTheAnswer: Bool, stop: Bool
        )] = [
            ("stopped by the user", false, .connected, nil, true, true, true),
            ("extension being replaced", false, .connected, nil, false, false, false),
            ("extension replaced meanwhile", false, .connected, nil, false, true, false),
            ("replacement just begun", false, .connected, nil, true, false, false),
            ("restarted by the rule", true, .connected, nil, true, true, false),
            ("restart refused by the extension", true, .connecting, refusal, true, true, true),
        ]
        for entry in cases {
            let fixture = try RunnerSessionFixture(killSwitch: entry.killSwitch)
            fixture.status = entry.before
            var activated = true
            let answered = expectation(description: entry.label)
            let controller = fixture.controller(observeChanges: true) { environment in
                environment.extensionActivated = { activated }
                environment.startFailure = { _, done in
                    activated = entry.atTheAnswer
                    done(entry.error)
                    // The controller handles it in the next turn.
                    DispatchQueue.main.async { answered.fulfill() }
                }
            }
            XCTAssertEqual(protectionState(controller)?["active"]?.boolValue, true, entry.label)
            fixture.status = .disconnected
            activated = entry.atTheEnd
            announce(.NEVPNStatusDidChange, to: controller, answered: answered)

            let state = protectionState(controller)
            XCTAssertEqual(state?["active"]?.boolValue, false, entry.label)
            XCTAssertEqual(state?["stoppedOutsideApp"]?.boolValue, entry.stop, entry.label)
            XCTAssertEqual(fixture.saves, entry.stop ? 1 : 0, entry.label)
            XCTAssertEqual(fixture.manager.isOnDemandEnabled, entry.killSwitch && !entry.stop, entry.label)
            XCTAssertEqual(fixture.starts + fixture.stops + fixture.requests.count, 0, entry.label)
        }
    }

    func testAutomaticWriteCannotUseAnotherConfigurationOnSuccessfulReload() throws {
        let fixture = try RunnerSessionFixture()
        fixture.status = .disconnected
        fixture.onReload = { $0.change(TunnelIPC.configurationUserKey, to: "other") }
        XCTAssertEqual(automaticConnection(fixture), "connection_cancelled")
        XCTAssertEqual(fixture.saves, 1)
        XCTAssertEqual(fixture.starts + fixture.stops + fixture.requests.count, 0)
    }

    func testRetryAfterProviderRefusalRequiresFreshPreferencesForTheSameProfile() throws {
        for scenario in ["same", "other", "unreadable"] {
            let fixture = try RunnerSessionFixture()
            fixture.status = .disconnected
            fixture.command = .success(.null)
            fixture.onStartFailure = {
                if scenario == "other" {
                    $0.change(TunnelIPC.configurationUserKey, to: "other")
                    $0.change(TunnelIPC.configurationEpochKey, to: "replacement")
                }
                if scenario == "unreadable" { $0.reloadFails = true }
            }
            let result = automaticConnection(fixture)
            if scenario == "same" { XCTAssertNil(result) }
            else { XCTAssertNotNil(result, scenario) }
            XCTAssertEqual(fixture.starts, scenario == "same" ? 2 : 1, scenario)
            XCTAssertEqual(fixture.saves, 1, scenario)
            XCTAssertEqual(fixture.requests, scenario == "same" ? ["wireguard.connect"] : [], scenario)
            XCTAssertEqual(fixture.stops, 0)
        }
    }

    func testSessionReplacedDuringStartReceivesNoCommandOrRelease() throws {
        let fixture = try RunnerSessionFixture()
        fixture.status = .disconnected
        fixture.onReload = {
            if $0.starts == 1 { $0.change(TunnelIPC.configurationUserKey, to: "other") }
        }
        XCTAssertEqual(automaticConnection(fixture), "runtime_owned_by_another_user")
        XCTAssertEqual(fixture.starts, 1)
        XCTAssertEqual(fixture.saves, 1)
        XCTAssertEqual(fixture.stops + fixture.requests.count, 0)
    }

    /// Without the kill switch, when the extension does not answer the status
    /// read that precedes the command: the session that the request started
    /// ends, since macOS would show a connected VPN over clear traffic.
    func testUnansweredStatusEndsOnlyTheIdleSessionThatTheRequestStarted() throws {
        for automaticResume in [false, true] {
            for (scenario, starts, stops) in [
                ("started", 1, 1), ("already running", 0, 0), ("engine", 1, 0), ("successor", 1, 0),
            ] {
                let label = "\(scenario), automatic \(automaticResume)"
                let fixture = try RunnerSessionFixture()
                fixture.command = .success(.null)
                if scenario != "already running" { fixture.status = .disconnected }
                var reads = 0
                let failure = connection(fixture, automaticResume: automaticResume) { environment in
                    let send = environment.send
                    environment.send = { method, done in
                        if method == TunnelMethod.sessionStatus {
                            reads += 1
                            if reads == 1 {
                                done(.failure(TunnelError("runtime_status_unavailable")))
                                return
                            }
                            fixture.engineRunning = scenario == "engine"
                            if scenario == "successor" { fixture.generation = "read \(reads)" }
                        }
                        send?(method, done)
                    }
                }
                XCTAssertEqual(failure, "runtime_status_unavailable", label)
                XCTAssertEqual(fixture.requests, [], label)
                XCTAssertEqual(fixture.starts, starts, label)
                XCTAssertEqual(fixture.stops, stops, label)
                XCTAssertEqual(fixture.status, stops == 1 ? .disconnected : .connected, label)
            }
        }
    }

    func testPartialRemovalRemainsVisibleAndIsReconciledAtLaunch() throws {
        for (replaced, duplicate) in [(false, false), (true, false), (false, true)] {
            let fixture = try RunnerSessionFixture(killSwitch: true)
            if duplicate { fixture.extra = try RunnerSessionFixture().manager }
            fixture.status = .disconnected
            fixture.refuseRemoval = true
            let controller = fixture.controller()
            let failed = expectation(description: "unfinished uninstall")
            controller.uninstall { result in
                if case .success = result { XCTFail("reported success") }
                controller.networkProtectionStatus(family: .wireguard) { state in
                    let reply = try? state.get()
                    XCTAssertEqual(reply?["onDemandArmed"]?.boolValue, true)
                    failed.fulfill()
                }
            }
            wait(for: [failed], timeout: 3)
            XCTAssertEqual(fixture.saves, 1)
            XCTAssertEqual(fixture.removals, duplicate ? 2 : 1)
            XCTAssertEqual(fixture.deactivations, 0)
            fixture.refuseRemoval = false
            if replaced { fixture.change(TunnelIPC.configurationUserKey, to: "other") }
            let reopened = fixture.controller()
            let read = expectation(description: "reconciled without notifications")
            fixture.afterRead = { present in
                if replaced || !present { read.fulfill() }
            }
            reopened.start()
            wait(for: [read], timeout: 3)
            XCTAssertEqual(fixture.removals, (replaced ? 1 : 2) + (duplicate ? 1 : 0))
            XCTAssertEqual(reopened.hasArmedRule, replaced)
            XCTAssertEqual(fixture.deactivations, 0)
        }
    }

    func testAnOfflineRuleOfAnotherUserIsNotReplacedByALaunchConnection() throws {
        let fixture = try RunnerSessionFixture()
        fixture.status = .disconnected
        fixture.manager.isOnDemandEnabled = true
        fixture.change(TunnelIPC.configurationUserKey, to: "other")
        XCTAssertEqual(automaticConnection(fixture), "runtime_owned_by_another_user")
        XCTAssertTrue(fixture.manager.isOnDemandEnabled)
        XCTAssertEqual(fixture.saves + fixture.starts + fixture.stops + fixture.requests.count, 0)
    }

    func testDeferredOfflineReleaseOnlyAppliesToItsOriginalProfile() throws {
        for timing in ["same", "otherUser", "otherEpoch", "queued"] {
            let fixture = try RunnerSessionFixture(killSwitch: true)
            fixture.extensionRemoved = true
            fixture.status = .disconnected
            let controller = fixture.controller()
            let drained = expectation(description: "deferred release settled")
            var resume: (() -> Void)?
            if timing == "queued" { XCTAssertTrue(controller.enqueue { resume = $0 }) }
            fixture.beforeRead = {
                if $0.reads == 2 && timing == "otherUser" { $0.change(TunnelIPC.configurationUserKey, to: "other") }
                if $0.reads == 2 && timing == "otherEpoch" { $0.change(TunnelIPC.configurationEpochKey, to: "other") }
            }
            var queued = false
            fixture.afterRead = { [weak controller, weak fixture] _ in
                guard !queued, let controller = controller else { return }
                queued = true
                if timing == "queued" {
                    fixture?.change(TunnelIPC.configurationUserKey, to: "other")
                    fixture?.change(TunnelIPC.configurationEpochKey, to: "queued")
                    resume?()
                }
                XCTAssertTrue(controller.enqueue { done in done(); drained.fulfill() })
            }
            controller.start()
            wait(for: [drained], timeout: 5)
            XCTAssertEqual(fixture.saves, timing == "same" ? 1 : 0, timing)
            XCTAssertEqual(fixture.manager.isOnDemandEnabled, timing != "same", timing)
            XCTAssertEqual(fixture.stops + fixture.requests.count, 0)
            XCTAssertEqual(controller.stoppedOutsideApp, timing == "same", timing)
        }
    }

    func testExplicitDisconnectStillReleasesTheForeignOfflineRule() throws {
        let fixture = try RunnerSessionFixture(killSwitch: true)
        fixture.status = .disconnected
        fixture.change(TunnelIPC.configurationUserKey, to: "other")
        let controller = fixture.controller()
        let released = expectation(description: "explicit release")
        controller.disconnect(family: .wireguard, stopTimeoutCode: "tunnel_failure") { error in
            XCTAssertNil(error)
            released.fulfill()
        }
        wait(for: [released], timeout: 5)
        XCTAssertEqual(fixture.saves, 1)
        XCTAssertFalse(fixture.manager.isOnDemandEnabled)
    }

    func testTwoRefusedRemovalsKeepTheArmedRuleVisibleAndItsRecordInvalidatable() throws {
        for (reverse, reloadFails) in [(false, false), (true, false), (false, true)] {
            let fixture = try RunnerSessionFixture(killSwitch: true)
            let released = try RunnerSessionFixture()
            released.change(TunnelIPC.configurationReleasedKey, to: true)
            let old = try XCTUnwrap(fixture.epoch)
            let ignored = try XCTUnwrap(released.epoch)
            fixture.extra = released.manager
            fixture.reverseOrder = reverse
            fixture.refuseRemoval = true
            fixture.refuseExtraRemoval = true
            fixture.status = .disconnected
            let controller = fixture.controller()
            let checked = expectation(description: "armed profile still visible")
            controller.uninstall { result in
                if case .success = result { XCTFail("uninstalled") }
                controller.networkProtectionStatus(family: .wireguard) { state in
                    XCTAssertEqual((try? state.get())?["onDemandArmed"]?.boolValue, true)
                    fixture.refuseRemoval = false
                    fixture.reloadFails = reloadFails
                    controller.forgetRestoreRecord { error in
                        XCTAssertEqual(error != nil, reloadFails)
                        fixture.reloadFails = false
                        checked.fulfill()
                    }
                }
            }
            wait(for: [checked], timeout: 5)
            XCTAssertEqual(fixture.removals, 2)
            XCTAssertEqual(fixture.deactivations, 0)
            XCTAssertEqual(fixture.saves, 2)
            XCTAssertNotEqual(fixture.epoch, old)
            XCTAssertEqual(released.epoch, ignored)
            XCTAssertTrue(fixture.manager.isOnDemandEnabled)
            fixture.refuseExtraRemoval = false
            let reopened = fixture.controller()
            let removed = expectation(description: "both pending identities still match")
            fixture.afterRead = { present in if !present { removed.fulfill() } }
            reopened.start()
            wait(for: [removed], timeout: 5)
            XCTAssertEqual(fixture.removals, 4)
            XCTAssertNil(fixture.extra)
            XCTAssertFalse(fixture.installed)
        }
    }

    func testInvalidationIgnoresAForeignDuplicateAndVerifiesNewlyDiscoveredProfiles() throws {
        for foreign in [false, true] {
            let fixture = try RunnerSessionFixture(killSwitch: true)
            let other = try RunnerSessionFixture(killSwitch: true)
            if foreign { other.change(TunnelIPC.configurationUserKey, to: "other") }
            let old = try XCTUnwrap(fixture.epoch)
            let second = try XCTUnwrap(other.epoch)
            fixture.status = .disconnected
            if foreign { fixture.extra = other.manager }
            fixture.beforeRead = { if $0.reads == 2 { $0.extra = other.manager } }
            let controller = fixture.controller()
            let checked = expectation(description: "new profile cannot escape verification")
            controller.forgetRestoreRecord { error in
                XCTAssertEqual(error == nil, foreign)
                XCTAssertNotEqual(fixture.epoch, old)
                XCTAssertEqual(other.epoch, second)
                let renewed = fixture.epoch
                controller.admitRequest(automaticResume: false) { failure in
                    XCTAssertNil(failure)
                    XCTAssertEqual(fixture.epoch, renewed)
                    XCTAssertEqual(other.epoch == second, foreign)
                    checked.fulfill()
                }
            }
            wait(for: [checked], timeout: 5)
            XCTAssertEqual(fixture.saves, foreign ? 1 : 2)
        }
    }

    func testInvalidationCoversAllEligibleProfilesAndRetriesOnlyUnconfirmedWrites() throws {
        for reverse in [false, true] {
            let fixture = try RunnerSessionFixture(killSwitch: true)
            let extra = try RunnerSessionFixture(killSwitch: true)
            let old = try XCTUnwrap(fixture.epoch)
            let second = try XCTUnwrap(extra.epoch)
            fixture.extra = extra.manager
            fixture.reverseOrder = reverse
            fixture.status = .disconnected
            fixture.refuseExtraSave = true
            let controller = fixture.controller()
            let checked = expectation(description: "all profiles reconciled")
            controller.networkProtectionStatus(family: .wireguard) { state in
                if case .success = state { XCTFail("arbitrarily selected one of two armed rules") }
                controller.forgetRestoreRecord { error in
                    XCTAssertNotNil(error)
                    XCTAssertNotEqual(fixture.epoch, old)
                    XCTAssertEqual(extra.epoch, second)
                    let renewed = fixture.epoch
                    fixture.refuseExtraSave = false
                    fixture.reverseOrder.toggle()
                    let reopened = fixture.controller()
                    reopened.admitRequest(automaticResume: false) { failure in
                        XCTAssertNil(failure)
                        XCTAssertEqual(fixture.epoch, renewed)
                        XCTAssertNotEqual(extra.epoch, second)
                        XCTAssertNotEqual(extra.epoch, renewed)
                        checked.fulfill()
                    }
                }
            }
            wait(for: [checked], timeout: 5)
            XCTAssertEqual(fixture.saves, 3)
            XCTAssertEqual(fixture.removals + fixture.stops, 0)
        }
    }

    func testAnOlderLaunchReadCannotEraseTheSessionSeenByAProbe() throws {
        let fixture = try RunnerSessionFixture()
        fixture.deferFirst = true
        let controller = fixture.controller()
        controller.start()
        let verified = expectation(description: "late launch read ignored")
        controller.networkProtectionStatus(family: .wireguard) { result in
            XCTAssertEqual((try? result.get())?["active"]?.boolValue, true)
            XCTAssertNotNil(fixture.answerFirst)
            fixture.answerFirst?()
            fixture.answerFirst = nil
            DispatchQueue.main.async {
                controller.networkProtectionStatus(family: .wireguard) { state in
                    XCTAssertEqual((try? state.get())?["active"]?.boolValue, true)
                    XCTAssertFalse(controller.stoppedOutsideApp)
                    verified.fulfill()
                }
            }
        }
        wait(for: [verified], timeout: 5)
        XCTAssertEqual(fixture.reads, 2)
    }

    /// Nothing tells two configurations apart, and none is selected. Each read
    /// creates new connections, and macOS announces the first status of each.
    func testUndecidedConfigurationsAreReadAgainOnlyForASession() throws {
        let fixture = try RunnerSessionFixture()
        let duplicate = try RunnerSessionFixture()
        fixture.extra = duplicate.manager
        fixture.status = .disconnected
        let controller = fixture.controller(observeChanges: true) { environment in
            environment.status = { $0 === fixture.manager ? fixture.status : .disconnected }
        }
        let connections = [fixture.manager.connection, duplicate.manager.connection]
        func announce(_ connection: NEVPNConnection) {
            NotificationCenter.default.post(name: .NEVPNStatusDidChange, object: connection)
        }
        fixture.afterRead = { [weak fixture] _ in
            guard let fixture = fixture, fixture.reads < 20 else { return }
            connections.forEach { announce($0) }
        }
        controller.start()
        let settled = expectation(description: "no more reads")
        DispatchQueue.main.asyncAfter(deadline: .now() + 1) { settled.fulfill() }
        wait(for: [settled], timeout: 5)
        XCTAssertEqual(fixture.reads, 1)
        XCTAssertFalse(controller.isSessionRunning)
        // Started without this application, one of the two is the only one
        // that runs.
        let reads = fixture.reads
        let seen = expectation(description: "session seen")
        fixture.afterRead = { _ in seen.fulfill() }
        fixture.status = .connected
        announce(RunningConnection())
        wait(for: [seen], timeout: 5)
        XCTAssertEqual(fixture.reads, reads + 1)
        XCTAssertTrue(controller.isSessionRunning)
    }

    func testReleasedDuplicateProfilesReportInactiveWithoutAuthorizingAStart() throws {
        for outcome in ["idle", "unreadable", "returned"] {
            let fixture = try RunnerSessionFixture()
            let duplicate = try RunnerSessionFixture()
            for entry in [fixture, duplicate] { entry.change(TunnelIPC.configurationReleasedKey, to: true) }
            fixture.extra = duplicate.manager
            fixture.status = .disconnected
            let controller = fixture.controller()
            let statuses = expectation(description: "both channels agree on inactivity")
            statuses.expectedFulfillmentCount = 4
            for family in [TunnelFamily.wireguard, .openvpn] {
                controller.networkProtectionStatus(family: family) { result in
                    let state = try? result.get()
                    XCTAssertEqual(state?["active"]?.boolValue, false)
                    XCTAssertEqual(state?["onDemandArmed"]?.boolValue, false)
                    statuses.fulfill()
                }
                controller.isConnected(family: family) { result in
                    XCTAssertEqual(try? result.get(), false)
                    statuses.fulfill()
                }
            }
            wait(for: [statuses], timeout: 5)
            XCTAssertEqual(automaticConnection(fixture), "runtime_status_unavailable")
            XCTAssertEqual(fixture.saves + fixture.stops + fixture.starts + fixture.requests.count, 0)
            if outcome == "unreadable" { fixture.unreadable = true }
            if outcome == "returned" { fixture.status = .connected }
            let checked = expectation(description: "fresh uninstall decision")
            controller.uninstall { result in
                if case .failure = result { XCTAssertNotEqual(outcome, "idle") }
                else { XCTAssertEqual(outcome, "idle") }
                checked.fulfill()
            }
            wait(for: [checked], timeout: 5)
            XCTAssertEqual(fixture.removals, outcome == "idle" ? 2 : 0)
            XCTAssertEqual(fixture.deactivations, outcome == "idle" ? 1 : 0)
            XCTAssertEqual(fixture.saves + fixture.stops, 0)
        }
    }

    /// macOS enables one VPN configuration at a time. Nothing else tells these
    /// two apart, and their order in the preferences says nothing.
    func testTheEnabledOneOfTwoEqualConfigurationsConnects() throws {
        for released in [false, true] {
            for (first, second) in [(true, false), (false, true), (true, true), (false, false)] {
                let label = "released \(released), enabled \(first) \(second)"
                let fixture = try RunnerSessionFixture()
                let duplicate = try RunnerSessionFixture()
                for entry in [fixture, duplicate] { entry.change(TunnelIPC.configurationReleasedKey, to: released) }
                fixture.manager.isEnabled = first
                duplicate.manager.isEnabled = second
                fixture.extra = duplicate.manager
                fixture.command = .success(.null)
                let enabled = first ? fixture.manager : duplicate.manager
                var started: NETunnelProviderManager?
                let failure = connection(fixture, automaticResume: false) { environment in
                    environment.status = { $0 === started ? .connected : .disconnected }
                    environment.connectedAt = { $0 === started ? fixture.date : nil }
                    environment.start = { manager, _ in started = manager }
                }
                if first == second {
                    XCTAssertEqual(failure, "runtime_status_unavailable", label)
                    XCTAssertNil(started, label)
                    XCTAssertEqual(fixture.saves, 0, label)
                } else {
                    XCTAssertNil(failure, label)
                    XCTAssertTrue(started === enabled, label)
                    XCTAssertEqual(fixture.saves, 1, label)
                    XCTAssertEqual(fixture.requests, ["wireguard.connect"], label)
                }
                XCTAssertEqual(fixture.manager.isEnabled, first, label)
                XCTAssertEqual(duplicate.manager.isEnabled, second, label)
                XCTAssertEqual(fixture.removals, 0, label)
            }
        }
    }

    func testADisconnectNeverMovesToAnEqualConfigurationEnabledMeanwhile() throws {
        let fixture = try RunnerSessionFixture()
        let duplicate = try RunnerSessionFixture()
        duplicate.manager.isEnabled = false
        fixture.extra = duplicate.manager
        fixture.status = .disconnected
        // The release is refused, and read again before the second try.
        fixture.refuseRemoval = true
        fixture.beforeRead = {
            guard $0.reads == 2 else { return }
            $0.manager.isEnabled = false
            $0.extra?.isEnabled = true
        }
        let controller = fixture.controller()
        let settled = expectation(description: "disconnect given up")
        controller.disconnect(family: .wireguard, stopTimeoutCode: "tunnel_failure") { error in
            XCTAssertEqual(error?.code, "connection_cancelled")
            settled.fulfill()
        }
        wait(for: [settled], timeout: 5)
        XCTAssertEqual(fixture.reads, 2)
        XCTAssertEqual(fixture.saves, 1)
        XCTAssertEqual(fixture.stops + fixture.requests.count, 0)
    }

    func testUninstallNeverStopsASessionThatReturnedAfterTheWindowChecked() throws {
        let fixture = try RunnerSessionFixture(killSwitch: true)
        fixture.change(TunnelIPC.configurationUserKey, to: "other")
        let controller = fixture.controller()
        let refused = expectation(description: "disconnect required")
        controller.uninstall { result in
            guard case .failure(let error) = result else { XCTFail("uninstalled"); return }
            XCTAssertEqual(error.code, "tunnel_active")
            refused.fulfill()
        }
        wait(for: [refused], timeout: 5)
        XCTAssertEqual(fixture.saves + fixture.stops + fixture.removals + fixture.deactivations, 0)
        XCTAssertTrue(fixture.requests.isEmpty)
    }

    func testExplicitDisconnectFindsTheLiveFamilyFromEitherChannel() throws {
        for channel in [TunnelFamily.wireguard, .openvpn] {
            for implicit in [false, true] {
                let fixture = try RunnerSessionFixture()
                fixture.command = .success(.null)
                fixture.liveOwner = channel == .wireguard ? .openvpn : .wireguard
                if !implicit { fixture.change(TunnelIPC.configurationUserKey, to: "other") }
                let controller = fixture.controller()
                let checked = expectation(description: "single family decision")
                controller.disconnect(
                    family: channel, stopTimeoutCode: "tunnel_failure", onlyCurrentUser: implicit
                ) { error in
                    XCTAssertNil(error)
                    checked.fulfill()
                }
                wait(for: [checked], timeout: 5)
                let expected = TunnelFamily.of(fixture.liveOwner).method("disconnect")
                XCTAssertEqual(fixture.requests, implicit ? [] : [expected])
                XCTAssertEqual(fixture.saves, implicit ? 0 : 1)
                XCTAssertEqual(fixture.stops, implicit ? 0 : 1)
            }
        }
    }

    func testExplicitDisconnectNeverFollowsAFamilyChangeDuringTrace() throws {
        let fixture = try RunnerSessionFixture()
        fixture.command = .success(.null)
        fixture.onTrace = {
            $0.liveOwner = .openvpn
            $0.change(TunnelIPC.configurationUserKey, to: "other")
            $0.change(TunnelIPC.configurationEpochKey, to: "replacement")
            $0.change(TunnelIPC.configurationOwnerKey, to: TunnelOwner.openvpn.rawValue)
            $0.change(TunnelIPC.configurationReleasedKey, to: false)
        }
        let controller = fixture.controller()
        let checked = expectation(description: "new session left in place")
        controller.disconnect(family: .wireguard, stopTimeoutCode: "tunnel_failure") { error in
            XCTAssertEqual(error?.code, "runtime_owned_by_another_user")
            checked.fulfill()
        }
        wait(for: [checked], timeout: 5)
        XCTAssertEqual(fixture.requests, ["wireguard.disconnect"])
        XCTAssertEqual(fixture.stops, 0)
        XCTAssertEqual(fixture.saves, 1)
        XCTAssertEqual(fixture.epoch, "replacement")
        XCTAssertEqual(fixture.status, .connected)
    }

    func testDisconnectScopeNeverDowngradesInvalidRestrictions() throws {
        let legacy = try XCTUnwrap(DisconnectScope(.null))
        XCTAssertFalse(legacy.onlyCurrentUser)
        XCTAssertFalse(legacy.sharedSession)
        XCTAssertNil(legacy.expectedSessionGeneration)
        let scoped = try XCTUnwrap(DisconnectScope(.object([
            "onlyCurrentUser": .bool(true), "sharedSession": .bool(true),
            "expectedSessionGeneration": .string("displayed"),
        ])))
        XCTAssertTrue(scoped.onlyCurrentUser)
        XCTAssertTrue(scoped.sharedSession)
        XCTAssertEqual(scoped.expectedSessionGeneration, "displayed")
        for value in [JSONValue.null, .int(1), .string("true")] {
            XCTAssertNil(DisconnectScope(.object(["onlyCurrentUser": value])))
            XCTAssertNil(DisconnectScope(.object(["sharedSession": value])))
        }
        for value in [JSONValue.null, .bool(true), .string(""), .string(String(repeating: "x", count: 65))] {
            XCTAssertNil(DisconnectScope(.object(["expectedSessionGeneration": value])))
        }
    }

    func testSharedAccountStopResolvesTheActualFamilyEvenOffline() throws {
        for offline in [false, true] {
            for foreign in [false, true] {
                let fixture = try RunnerSessionFixture(killSwitch: true)
                fixture.command = .success(.null)
                if offline {
                    fixture.status = .disconnected
                    fixture.change(TunnelIPC.configurationOwnerKey, to: TunnelOwner.openvpn.rawValue)
                }
                fixture.liveOwner = .openvpn
                if foreign { fixture.change(TunnelIPC.configurationUserKey, to: "other") }
                let controller = fixture.controller()
                let checked = expectation(description: "cancel the connection of this desktop only")
                controller.disconnect(
                    family: .wireguard, stopTimeoutCode: "tunnel_failure", onlyCurrentUser: true, sharedSession: true
                ) { error in
                    XCTAssertEqual(error?.code, foreign ? "runtime_owned_by_another_user" : nil)
                    checked.fulfill()
                }
                wait(for: [checked], timeout: 5)
                XCTAssertEqual(fixture.saves, foreign ? 0 : 1)
                XCTAssertEqual(fixture.manager.isOnDemandEnabled, foreign)
                XCTAssertEqual(fixture.requests, offline || foreign ? [] : ["openvpn.disconnect"])
                XCTAssertEqual(fixture.stops, offline || foreign ? 0 : 1)
            }
        }
    }

    func testForgetAppliesOnlyToTheSessionTheWindowDisplayed() throws {
        for foreign in [false, true] {
            for change in ["none", "before", "offline", "save", "queue", "trace", "ownStop"] {
                let fixture = try RunnerSessionFixture(killSwitch: true)
                fixture.command = .success(.null)
                if foreign { fixture.change(TunnelIPC.configurationUserKey, to: "other") }
                switch change {
                case "before": fixture.sessionGeneration = "replacement"
                case "offline": fixture.status = .disconnected
                case "save": fixture.onReload = { $0.sessionGeneration = "replacement" }
                case "queue": fixture.onReload = { $0.generation = "replacement" }
                case "trace": fixture.onTrace = { $0.generation = "replacement" }
                case "ownStop": fixture.onTrace = { $0.sessionGeneration = "standby" }
                default: break
                }
                let controller = fixture.controller()
                let checked = expectation(description: change)
                // The session of this account can change by itself. The one of
                // another account must be the displayed one until its stop.
                let allowed = !foreign || ["none", "ownStop"].contains(change)
                let running = change != "offline"
                controller.disconnect(
                    family: .wireguard, stopTimeoutCode: "tunnel_failure",
                    onlyCurrentUser: !foreign, sharedSession: true, expectedSessionGeneration: "displayed"
                ) { error in
                    XCTAssertEqual(error?.code, allowed ? nil : "connection_cancelled", change)
                    checked.fulfill()
                }
                wait(for: [checked], timeout: 5)
                XCTAssertEqual(fixture.saves, foreign && ["before", "offline"].contains(change) ? 0 : 1, change)
                XCTAssertEqual(fixture.manager.isOnDemandEnabled, fixture.saves == 0, change)
                let asked = running && allowed || change == "trace"
                XCTAssertEqual(fixture.requests, asked ? ["wireguard.disconnect"] : [], change)
                XCTAssertEqual(fixture.stops, running && allowed ? 1 : 0, change)
            }
        }
    }

    /// The window can still show a session whose extension has just ended.
    /// The rule would bring the VPN back after a refused Disconnect.
    func testDisconnectTurnsTheRuleOffOnceTheDisplayedSessionHasEnded() throws {
        for change in ["ended", "restarted", "taken"] {
            let fixture = try RunnerSessionFixture(killSwitch: true)
            fixture.status = .disconnected
            fixture.command = .success(.null)
            fixture.onReload = {
                if change == "ended" { return }
                $0.status = .connected
                $0.generation = "started"
                $0.sessionGeneration = "another"
                if change == "taken" { $0.change(TunnelIPC.configurationUserKey, to: "other") }
            }
            let controller = fixture.controller()
            let checked = expectation(description: change)
            controller.disconnect(
                family: .wireguard, stopTimeoutCode: "tunnel_failure", onlyCurrentUser: true, sharedSession: true,
                expectedSessionGeneration: "displayed"
            ) { error in
                XCTAssertEqual(error?.code, change == "taken" ? "runtime_owned_by_another_user" : nil, change)
                checked.fulfill()
            }
            wait(for: [checked], timeout: 5)
            let saved = (fixture.manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
            XCTAssertEqual(saved?[TunnelIPC.configurationReleasedKey] as? Bool, true, change)
            XCTAssertFalse(fixture.manager.isOnDemandEnabled, change)
            XCTAssertEqual(fixture.saves, 1, change)
            XCTAssertEqual(fixture.requests, change == "restarted" ? ["wireguard.disconnect"] : [], change)
            XCTAssertEqual(fixture.stops, change == "restarted" ? 1 : 0, change)
        }
    }

    /// While macOS starts or ends the session, its extension may not answer,
    /// and the end of a start replaces its activation. An armed rule can also
    /// start a session once the Disconnect began.
    func testADisconnectEndsASessionThatStartsOrEnds() throws {
        for status in [NEVPNStatus.connecting, .disconnecting, .disconnected] {
            for (killSwitch, local) in [(false, true), (true, true), (true, false)] {
                for silent in [false, true] {
                    for comesUp in [false, true] where comesUp || status != .disconnected {
                        let fixture = try RunnerSessionFixture(killSwitch: killSwitch)
                        fixture.status = status
                        fixture.command = .success(.null)
                        if comesUp { fixture.onReload = { $0.status = .connected; $0.generation = "started" } }
                        let controller = fixture.controller { environment in
                            let send = environment.send
                            environment.send = { method, done in
                                if !silent || fixture.status == .connected { send?(method, done) }
                                else { done(.failure(TunnelError("broker_unavailable"))) }
                            }
                        }
                        let scenario = "\(status.rawValue) \(killSwitch) \(local) \(silent) \(comesUp)"
                        let stopped = expectation(description: scenario)
                        controller.disconnect(
                            family: .wireguard, stopTimeoutCode: "tunnel_failure",
                            onlyCurrentUser: local, sharedSession: true,
                            expectedSessionGeneration: local ? "previous" : nil
                        ) { error in
                            XCTAssertNil(error, scenario)
                            stopped.fulfill()
                        }
                        wait(for: [stopped], timeout: 5)
                        XCTAssertEqual(fixture.status, .disconnected, scenario)
                        XCTAssertEqual(fixture.stops, 1, scenario)
                        XCTAssertEqual(fixture.saves, 1, scenario)
                        XCTAssertFalse(fixture.manager.isOnDemandEnabled, scenario)
                        XCTAssertEqual(fixture.requests, comesUp ? ["wireguard.disconnect"] : [], scenario)
                    }
                }
            }
        }
    }

    func testAStartingSessionIsNotStoppedForAnotherOwnerOrDisplayedSession() throws {
        for change in ["foreign", "owner", "epoch", "displayed"] {
            let fixture = try RunnerSessionFixture(killSwitch: true)
            fixture.status = .connecting
            fixture.command = .success(.null)
            if change == "foreign" { fixture.change(TunnelIPC.configurationUserKey, to: "other") }
            fixture.onReload = {
                if change == "owner" { $0.change(TunnelIPC.configurationUserKey, to: "other") }
                $0.change(TunnelIPC.configurationEpochKey, to: "successor")
            }
            let controller = fixture.controller()
            let refused = expectation(description: change)
            controller.disconnect(
                family: .wireguard, stopTimeoutCode: "tunnel_failure", onlyCurrentUser: change != "displayed",
                sharedSession: true, expectedSessionGeneration: change == "displayed" ? "another" : nil
            ) { error in
                let foreign = ["foreign", "owner"].contains(change)
                XCTAssertEqual(error?.code, foreign ? "runtime_owned_by_another_user" : "connection_cancelled", change)
                refused.fulfill()
            }
            wait(for: [refused], timeout: 5)
            XCTAssertEqual(fixture.stops, 0, change)
            XCTAssertTrue(fixture.requests.isEmpty, change)
            XCTAssertEqual(fixture.saves, ["foreign", "displayed"].contains(change) ? 0 : 1, change)
        }
    }

    func testOnlyAStopLimitedToThisAccountFollowsAnotherActivation() throws {
        for cancel in [false, true] {
            for trace in [false, true] {
                let fixture = try RunnerSessionFixture(killSwitch: true)
                fixture.command = .success(.null)
                if trace { fixture.onTrace = { $0.generation = "successor" } }
                else { fixture.onReload = { $0.generation = "successor" } }
                let controller = fixture.controller()
                let checked = expectation(description: "an activation changed on the same desktop")
                controller.disconnect(
                    family: .openvpn, stopTimeoutCode: "openvpn_stop_timeout",
                    onlyCurrentUser: cancel, sharedSession: cancel
                ) { error in
                    XCTAssertEqual(error?.code, cancel ? nil : "connection_cancelled")
                    checked.fulfill()
                }
                wait(for: [checked], timeout: 5)
                XCTAssertEqual(fixture.requests, cancel || trace ? ["wireguard.disconnect"] : [])
                XCTAssertEqual(fixture.stops, cancel ? 1 : 0)
                XCTAssertEqual(fixture.status, cancel ? .disconnected : .connected)
            }
        }
    }

    func testDisconnectAuthorizationSurvivesOnlyItsOwnReleaseSave() throws {
        for foreign in [false, true] {
            for scenario in ["same", "former", "other", "noReply", "queued", "settings", "epoch", "stale"] {
                try exerciseScopedDisconnect(scenario, foreign: foreign)
            }
        }
        try exerciseScopedDisconnect("resumed", foreign: false)
    }

    private func exerciseScopedDisconnect(_ scenario: String, foreign: Bool) throws {
        let fixture = try RunnerSessionFixture(killSwitch: true)
        let user = foreign ? "other" : AutomaticResume.currentUser
        fixture.change(TunnelIPC.configurationUserKey, to: user)
        let saved = try XCTUnwrap((fixture.manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration)
        let plan = UUID()
        let activation = SessionMutation(user: user, generation: UUID().uuidString)
        let replacement = SessionMutation(user: user, generation: UUID().uuidString)
        let displayed = SessionMutation.displayedGeneration(plan: plan, live: activation)
        if scenario == "resumed" {
            fixture.manager.isOnDemandEnabled = false
            fixture.change(TunnelIPC.configurationReleasedKey, to: true)
            fixture.change(TunnelIPC.configurationReleasedGenerationKey, to: activation.generation)
            fixture.change(TunnelIPC.configurationReleasedEpochKey, to: fixture.epoch)
            fixture.change(TunnelIPC.configurationEpochKey, to: "release")
        }
        XCTAssertEqual(displayed.utf8.count, 64)
        XCTAssertNotEqual(displayed, SessionMutation.displayedGeneration(plan: plan, live: replacement))
        XCTAssertNotEqual(displayed, SessionMutation.displayedGeneration(plan: UUID(), live: activation))
        var live = scenario == "other" ? SessionMutation(user: "former", generation: UUID().uuidString) : activation
        // On-demand started the displayed session before this user was saved.
        if scenario == "former" { live = SessionMutation(user: "former", generation: activation.generation) }
        let admitted = SessionMutation(user: user, generation: live.generation)
        if scenario == "stale" {
            fixture.stale = true
            fixture.onReload = { _ in live = replacement }
        }
        var messages = 0
        let controller = fixture.controller { environment in
            environment.send = nil
            environment.sendProviderMessage = { _, data, respond in
                let request = try TunnelRequest.decode(data)
                if request.method == TunnelMethod.sessionStatus {
                    XCTAssertEqual(request.args?["mutationProbe"], .bool(true))
                    let expected = request.secret?["expectedUser"]?.stringValue
                    XCTAssertEqual(expected, user)
                    if scenario == "noReply" { respond(nil); return }
                    if let refusal = SessionMutation.probeRefusal(expectedUser: expected, live: live) {
                        respond(TunnelReply.failure(request.id, refusal).encoded())
                        return
                    }
                    respond(TunnelReply.success(request.id, .object([
                        "owner": .string("openvpn"), "phase": .string("tunnel"),
                        "killSwitch": .bool(true), "ipv4Only": .bool(false),
                        "engineRunning": .bool(true), "connectInFlight": .bool(false),
                        "mutationGeneration": .string(live.generation),
                        "sessionGeneration": .string(SessionMutation.displayedGeneration(plan: plan, live: live)),
                    ])).encoded())
                    return
                }
                messages += 1
                XCTAssertEqual(request.method, "openvpn.disconnect")
                XCTAssertEqual(request.mutation, admitted)
                XCTAssertTrue(SessionMutation.protects(request))
                XCTAssertEqual(request.args?["expectedSessionGeneration"], foreign ? .string(displayed) : nil)
                XCTAssertEqual(request.epoch, fixture.epoch)
                if scenario == "stale" {
                    // Its release is only saved after the stop.
                    XCTAssertEqual(request.epoch, SavedEpoch.of(saved))
                    let error = try XCTUnwrap(SessionMutation.refusal(request, live: live, saved: saved, plan: plan))
                    respond(TunnelReply.failure(request.id, error).encoded())
                    return
                }
                XCTAssertNotEqual(request.epoch, SavedEpoch.of(saved))
                XCTAssertNil(SessionMutation.refusal(request, live: live, saved: saved, plan: plan))
                let config = fixture.manager.protocolConfiguration as? NETunnelProviderProtocol
                let current = try XCTUnwrap(config?.providerConfiguration)
                XCTAssertEqual(current[TunnelIPC.configurationReleasedGenerationKey] as? String, admitted.generation)
                XCTAssertEqual(current[TunnelIPC.configurationReleasedEpochKey] as? String, SavedEpoch.of(saved))
                XCTAssertNil(SessionMutation.refusal(request, live: live, saved: current, plan: plan))
                if scenario == "queued" { live = replacement }
                if scenario == "epoch" { fixture.change(TunnelIPC.configurationEpochKey, to: "successor") }
                let latest = (fixture.manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
                let error = SessionMutation.refusal(
                    request, live: live, saved: latest, plan: scenario == "settings" ? UUID() : plan)
                if let error = error { respond(TunnelReply.failure(request.id, error).encoded()) }
                else { respond(TunnelReply.success(request.id).encoded()) }
            }
        }
        let complete = expectation(description: scenario)
        let allowed = ["same", "former", "resumed"].contains(scenario) ||
            (!foreign && ["other", "queued", "settings", "stale"].contains(scenario))
        if scenario == "resumed" {
            // Launch completes its recorded release before any channel call.
            var queued = false
            fixture.afterRead = { [weak controller] _ in
                guard !queued, let controller = controller else { return }
                queued = true
                XCTAssertTrue(controller.enqueue { done in done(); complete.fulfill() })
            }
            controller.start()
        } else {
            XCTAssertTrue(controller.enqueue { done in
                controller.disconnect(
                    family: .wireguard, stopTimeoutCode: "tunnel_failure", onlyCurrentUser: !foreign,
                    sharedSession: true, expectedSessionGeneration: displayed
                ) { error in
                    if scenario == "noReply" { XCTAssertEqual(error?.code, "runtime_status_unavailable") }
                    else { XCTAssertEqual(error?.code, allowed ? nil : "connection_cancelled", scenario) }
                    done()
                    complete.fulfill()
                }
            })
        }
        wait(for: [complete], timeout: 5)
        let refusedFirst = scenario == "noReply" || (foreign && scenario == "other")
        let refusedUnsent = refusedFirst || (foreign && scenario == "stale")
        let retried = !foreign && scenario == "stale"
        XCTAssertEqual(fixture.saves, refusedFirst || scenario == "resumed" ? 0 : retried ? 2 : 1, scenario)
        XCTAssertEqual(fixture.manager.isOnDemandEnabled, refusedUnsent, scenario)
        XCTAssertEqual(messages, refusedUnsent ? 0 : 1, scenario)
        XCTAssertEqual(fixture.stops, allowed ? 1 : 0, scenario)
    }

    func testReleaseRefusalSurvivesOnlyAnUnresolvedRuleOnItsOriginalProfile() throws {
        for scenario in [
            "offline", "beforeSend", "beforeStop", "afterStop", "timeout", "bothRefused",
            "alreadyOff", "firstRead", "newOwner", "newProfile", "retry", "saved", "reloadOnly",
            "providerUnavailable", "providerOwner", "timeoutRetry", "refusedThenReloadFailed",
        ] {
            try exerciseUnresolvedRule(scenario)
        }
    }

    private func exerciseUnresolvedRule(_ scenario: String) throws {
        let fixture = try RunnerSessionFixture(killSwitch: scenario != "alreadyOff")
        let original = fixture.epoch
        let running = [
            "beforeSend", "beforeStop", "afterStop", "timeout", "saved",
            "providerUnavailable", "providerOwner", "timeoutRetry",
        ].contains(scenario)
        if !running { fixture.status = .disconnected }
        fixture.command = .success(.null)
        if scenario == "providerUnavailable" { fixture.command = .failure(TunnelError("runtime_status_unavailable")) }
        if scenario == "providerOwner" { fixture.command = .failure(TunnelError("runtime_owned_by_another_user")) }
        fixture.refuseRemoval = !["saved", "reloadOnly"].contains(scenario)
        fixture.reloadFails = ["reloadOnly", "refusedThenReloadFailed"].contains(scenario)
        fixture.confirmStop = !["timeout", "timeoutRetry"].contains(scenario)
        let denied = [
            "firstRead": 1, "offline": 2, "alreadyOff": 2, "beforeSend": 2, "beforeStop": 3,
            "afterStop": 4, "saved": 2, "reloadOnly": 2,
            "refusedThenReloadFailed": 2,
        ][scenario]
        fixture.beforeRead = {
            $0.unreadable = $0.reads == denied
            if $0.reads == 4 && scenario == "timeoutRetry" { $0.refuseRemoval = false }
            if $0.reads == 2 {
                if scenario == "newOwner" { $0.change(TunnelIPC.configurationUserKey, to: "other") }
                if scenario == "newProfile" { $0.change(TunnelIPC.configurationEpochKey, to: "successor") }
                if scenario == "retry" { $0.refuseRemoval = false }
            }
        }
        let controller = fixture.controller()
        let checked = expectation(description: scenario)
        XCTAssertTrue(controller.enqueue { done in
            controller.disconnect(
                family: .openvpn, stopTimeoutCode: "openvpn_stop_timeout",
                onlyCurrentUser: true, sharedSession: true
            ) { error in
                let expected = [
                    "newOwner": "runtime_owned_by_another_user", "newProfile": "connection_cancelled",
                    "timeout": "openvpn_stop_timeout", "bothRefused": "network_protection_failed",
                    "providerOwner": "runtime_owned_by_another_user", "timeoutRetry": "openvpn_stop_timeout",
                ][scenario] ?? "runtime_status_unavailable"
                XCTAssertEqual(error?.code, scenario == "retry" ? nil : expected, scenario)
                let warning = [
                    "offline", "beforeSend", "beforeStop", "afterStop", "timeout", "bothRefused",
                    "providerUnavailable", "refusedThenReloadFailed",
                ].contains(scenario)
                XCTAssertEqual(error?.details?["stage"], warning ? .string("on_demand_disable") : nil, scenario)
                XCTAssertEqual(error?.details?["os_error"], warning ? .int(5) : nil, scenario)
                done()
                checked.fulfill()
            }
        })
        wait(for: [checked], timeout: 5)
        let retry = ["retry", "timeout", "bothRefused", "timeoutRetry"].contains(scenario)
        XCTAssertEqual(fixture.saves, retry ? 2 : scenario == "firstRead" ? 0 : 1, scenario)
        XCTAssertEqual(fixture.stops, ["afterStop", "timeout", "timeoutRetry"].contains(scenario) ? 1 : 0, scenario)
        if scenario == "offline" {
            let recovered = expectation(description: "read the same rule again")
            controller.networkProtectionStatus(family: .wireguard) { result in
                XCTAssertEqual((try? result.get())?["active"], .bool(false))
                recovered.fulfill()
            }
            wait(for: [recovered], timeout: 5)
            XCTAssertEqual(fixture.reads, 3)
            XCTAssertEqual(fixture.epoch, original)
            XCTAssertTrue(fixture.manager.isOnDemandEnabled)
            XCTAssertEqual(fixture.saves, 1)
            XCTAssertTrue(fixture.requests.isEmpty)
        }
    }

    func testEncodedDisconnectRequiresAVerifiedTargetAtEveryTransition() throws {
        // The second read is just before sending, the third just before
        // stopping, and the fourth precedes retrying a refused release.
        for scenario in [
            "first", "owner", "send", "refused", "stop", "lost", "retry",
            "beforeSend", "beforeStop", "beforeRetry", "initialForeign", "signOut", "same",
        ] {
            try exerciseEncodedDisconnect(scenario)
        }
    }

    private func exerciseEncodedDisconnect(_ scenario: String) throws {
        let a = try RunnerSessionFixture(killSwitch: true)
        let b = try RunnerSessionFixture(killSwitch: true)
        b.change(TunnelIPC.configurationUserKey, to: "other")
        b.date = Date(timeIntervalSinceReferenceDate: 200)
        let denied = ["first": 2, "send": 2, "refused": 2, "stop": 3, "lost": 3, "retry": 4][scenario]
        let replaced = [
            "owner": 2, "beforeSend": 2, "beforeStop": 3, "beforeRetry": 4,
            "initialForeign": 1, "signOut": 1,
        ][scenario]
        let refused = NSError(domain: "NEVPNErrorDomain", code: 5)
        var reads = 0
        var writes: [String] = []
        var releases: [String] = []
        var stops: [String] = []
        var environment = TunnelEnvironment()
        environment.defaults = a.defaults
        environment.isRemoved = { false }
        environment.activate = { $0(nil) }
        environment.sessionStopTimeout = 0
        environment.status = { $0 === a.manager ? a.status : b.status }
        environment.connectedAt = { $0 === a.manager ? a.date : b.date }
        environment.trace = { _, done in done() }
        environment.loadAll = { done in
            reads += 1
            if reads == denied { done(nil, refused); return }
            let successor = denied.map { reads > $0 } ?? replaced.map { reads >= $0 } ?? false
            done([successor ? b.manager : a.manager], nil)
        }
        environment.save = { manager, done in
            writes.append(manager === a.manager ? "A" : "B")
            done(["refused", "retry", "beforeRetry"].contains(scenario) ? refused : nil)
        }
        environment.reload = { _, done in done(nil) }
        environment.stop = { manager in
            stops.append(manager === a.manager ? "A" : "B")
            if manager === a.manager { a.status = .disconnected } else { b.status = .disconnected }
        }
        weak var observer: TunnelController?
        // Do not shortcut with environment.send. Exercise withManager,
        // request serialization and the actual session chosen for delivery.
        environment.sendProviderMessage = { session, data, reply in
            let request = try TunnelRequest.decode(data)
            let first = session === a.manager.connection
            XCTAssertTrue(first || session === b.manager.connection, scenario)
            XCTAssertEqual(request.epoch, first ? a.epoch : b.epoch, scenario)
            switch request.method {
            case TunnelMethod.sessionStatus:
                if scenario == "owner" && first { observer?.start() }
                reply(TunnelReply.success(request.id, .object([
                    "owner": .string("wireguard"), "phase": .string("tunnel"),
                    "killSwitch": .bool(true), "ipv4Only": .bool(false),
                    "engineRunning": .bool(true), "connectInFlight": .bool(false),
                    "mutationGeneration": .string(first ? "A" : "B"),
                ])).encoded())
            case "wireguard.disconnect":
                releases.append(first ? "A" : "B")
                reply(scenario == "lost" ? nil : TunnelReply.success(request.id).encoded())
            default:
                XCTFail(request.method)
                reply(nil)
            }
        }
        let controller = TunnelController(environment: environment)
        observer = controller
        if scenario == "first" {
            let cached = expectation(description: "cached A")
            controller.currentStatus { _ in cached.fulfill() }
            wait(for: [cached], timeout: 5)
        }
        let completed = expectation(description: scenario)
        XCTAssertTrue(controller.enqueue { done in
            controller.disconnect(
                family: .wireguard, stopTimeoutCode: "tunnel_failure", onlyCurrentUser: scenario == "signOut"
            ) { error in
                if denied != nil { XCTAssertEqual(error?.code, "runtime_status_unavailable", scenario) }
                else if ["same", "initialForeign"].contains(scenario) { XCTAssertNil(error, scenario) }
                else { XCTAssertEqual(error?.code, "runtime_owned_by_another_user", scenario) }
                done()
                completed.fulfill()
            }
        })
        wait(for: [completed], timeout: 5)
        if scenario == "initialForeign" {
            XCTAssertEqual(writes, ["B"])
            XCTAssertEqual(releases, ["B"])
            XCTAssertEqual(stops, ["B"])
            return
        }
        let writesA = !["first", "owner", "signOut"].contains(scenario)
        let sendsA = ["stop", "lost", "retry", "beforeStop", "beforeRetry", "same"].contains(scenario)
        let stopsA = ["retry", "beforeRetry", "same"].contains(scenario)
        XCTAssertEqual(writes, writesA ? ["A"] : [], scenario)
        XCTAssertEqual(releases, sendsA ? ["A"] : [], scenario)
        XCTAssertEqual(stops, stopsA ? ["A"] : [], scenario)
        XCTAssertEqual(b.status, .connected, scenario)
        XCTAssertTrue(b.manager.isOnDemandEnabled, scenario)
    }

    func testQueuedInterruptedStopDoesNotAdoptAnotherReleaseMarker() throws {
        let fixture = try RunnerSessionFixture()
        fixture.change(TunnelIPC.configurationReleasedKey, to: true)
        let controller = fixture.controller()
        let finished = expectation(description: "queued stop left the second marker alone")
        var resume: (() -> Void)?
        XCTAssertTrue(controller.enqueue { resume = $0 })
        fixture.afterRead = { [weak controller, weak fixture] _ in
            guard let fixture = fixture, let controller = controller, let done = resume else { return }
            resume = nil
            fixture.change(TunnelIPC.configurationUserKey, to: "other")
            fixture.change(TunnelIPC.configurationEpochKey, to: "replacement")
            done()
            XCTAssertTrue(controller.enqueue { end in end(); finished.fulfill() })
        }
        controller.start()
        wait(for: [finished], timeout: 5)
        XCTAssertEqual(fixture.saves + fixture.stops + fixture.requests.count, 0)
        XCTAssertEqual(fixture.status, .connected)
        XCTAssertEqual(fixture.epoch, "replacement")
    }

    func testInterruptedDisconnectDoesNotTransferToAReplacement() throws {
        for timing in ["reread", "trace", "unchanged", "newActivation", "sameActivation"] {
            let fixture = try RunnerSessionFixture()
            fixture.command = .success(.null)
            fixture.change(TunnelIPC.configurationReleasedKey, to: true)
            if timing.hasSuffix("Activation") {
                fixture.change(TunnelIPC.configurationReleasedGenerationKey, to: fixture.generation)
                if timing == "newActivation" { fixture.generation = "successor" }
            }
            let replace: (RunnerSessionFixture) -> Void = { state in
                state.change(TunnelIPC.configurationUserKey, to: "other")
                state.change(TunnelIPC.configurationReleasedKey, to: false)
                state.change(TunnelIPC.configurationEpochKey, to: "new")
            }
            if timing == "reread" { fixture.beforeRead = { if $0.reads == 2 { replace($0) } } }
            if timing == "trace" { fixture.onTrace = replace }
            let controller = fixture.controller()
            let complete = expectation(description: "interrupted stop settled")
            var queued = false
            fixture.afterRead = { [weak controller] _ in
                guard !queued, let controller = controller else { return }
                queued = true
                XCTAssertTrue(controller.enqueue { done in done(); complete.fulfill() })
            }
            controller.start()
            wait(for: [complete], timeout: 5)
            XCTAssertEqual(fixture.saves, 0)
            let stopped = ["unchanged", "sameActivation"].contains(timing)
            XCTAssertEqual(fixture.requests, ["reread", "newActivation"].contains(timing) ? [] : ["wireguard.disconnect"])
            XCTAssertEqual(fixture.stops, stopped ? 1 : 0)
            XCTAssertEqual(fixture.status, stopped ? .disconnected : .connected)
        }
    }

    func testSignOutRefusesAnAlreadyForeignSessionAndAStaleRelease() throws {
        for stale in [false, true] {
            let fixture = try RunnerSessionFixture()
            fixture.stale = stale
            if stale { fixture.onReload = { $0.change(TunnelIPC.configurationUserKey, to: "other") } }
            else { fixture.change(TunnelIPC.configurationUserKey, to: "other") }
            let controller = fixture.controller()
            let refused = expectation(description: "another user connected")
            controller.disconnect(family: .wireguard, stopTimeoutCode: "tunnel_failure", onlyCurrentUser: true) { error in
                XCTAssertEqual(error?.code, "runtime_owned_by_another_user")
                refused.fulfill()
            }
            wait(for: [refused], timeout: 5)
            XCTAssertEqual(fixture.saves, stale ? 1 : 0)
            XCTAssertEqual(fixture.stops + fixture.requests.count, 0)
        }
    }

    func testSignOutCannotClaimALegacySessionWithoutAnOwner() throws {
        let fixture = try RunnerSessionFixture()
        fixture.change(TunnelIPC.configurationUserKey, to: nil)
        let controller = fixture.controller()
        let refused = expectation(description: "unverified owner")
        controller.disconnect(family: .wireguard, stopTimeoutCode: "tunnel_failure", onlyCurrentUser: true) { error in
            XCTAssertEqual(error?.code, "runtime_status_unavailable")
            refused.fulfill()
        }
        wait(for: [refused], timeout: 5)
        XCTAssertEqual(fixture.stops + fixture.requests.count + fixture.saves, 0)
    }

    func testDisconnectRecognizesItsOwnReleaseAfterAFailedReload() throws {
        let fixture = try RunnerSessionFixture(killSwitch: true)
        fixture.reloadFails = true
        fixture.command = .success(.null)
        let controller = fixture.controller()
        let disconnected = expectation(description: "release verified independently")
        controller.disconnect(family: .wireguard, stopTimeoutCode: "tunnel_failure") { error in
            XCTAssertNil(error)
            disconnected.fulfill()
        }
        wait(for: [disconnected], timeout: 5)
        XCTAssertEqual(fixture.saves, 1)
        XCTAssertEqual(fixture.requests, ["wireguard.disconnect"])
        XCTAssertEqual(fixture.stops, 1)
        XCTAssertFalse(fixture.manager.isOnDemandEnabled)
    }

    func testCompletedAndCancelledAttemptsReleaseEveryCallback() throws {
        let controller = try RunnerSessionFixture().controller()
        for _ in 0..<100 {
            for mode in ["success", "failure", "cancel"] {
                weak var observedAttempt: ConnectAttempt?
                weak var observedObject: NSObject?
                var delayed: ((TunnelError?) -> Void)?
                var calls = 0
                do {
                    let attempt = controller.beginAttempt(.wireguard)
                    let witness = NSObject()
                    observedAttempt = attempt
                    observedObject = witness
                    attempt.onCancel { _ = witness }
                    CancellableStep.run(attempt, { done in
                        delayed = done
                        if mode != "cancel" { done(mode == "failure" ? TunnelError("failed") : nil) }
                    }) { [attempt, witness] _ in
                        _ = (attempt, witness)
                        calls += 1
                    }
                    if mode == "cancel" { attempt.cancel() }
                    controller.endAttempt(attempt)
                }
                XCTAssertNil(observedAttempt)
                XCTAssertNil(observedObject)
                delayed?(nil)
                XCTAssertEqual(calls, 1)
            }
        }
    }
}

extension RunnerTests {
    func testTrafficStatisticsAskTheLiveProviderDespiteAStaleSavedOwner() throws {
        for (saved, family) in [(TunnelOwner.openvpn, TunnelFamily.wireguard),
                                (TunnelOwner.wireguard, TunnelFamily.openvpn)] {
            let fixture = try RunnerSessionFixture()
            fixture.change(TunnelIPC.configurationOwnerKey, to: saved.rawValue)
            let counters: JSONValue = .object(["received": .int(42), "sent": .int(27)])
            fixture.command = .success(counters)
            let controller = fixture.controller()
            let completed = expectation(description: "running engine counters")
            controller.trafficStatistics(family: family, allowsReasserting: false) { value in
                XCTAssertEqual(value, counters)
                completed.fulfill()
            }
            wait(for: [completed], timeout: 2)
            XCTAssertEqual(fixture.requests, [family.method("trafficStatistics")])
        }
    }
}

extension RunnerTests {
    /// Another VPN client saw macOS write the first configuration of a Mac
    /// again, about 50 ms after its save, without what holds the traffic, and
    /// keep the next save. Each outcome: error, saves, starts, and whether the
    /// session started with the protection of the plan.
    func testAFirstConfigurationThatMacOSWritesAgainIsSavedOnceMore() throws {
        let expected = [
            // One save, then the one that turns the rule on.
            "kept": "done 2 1 true",
            "kept, split": "done 2 1 true",
            "kept, no kill switch": "done 1 1 true",
            "rewritten": "done 3 1 true",
            "rewritten, split": "done 3 1 true",
            "rewritten, no kill switch": "done 2 1 true",
            "rewritten at once": "done 3 1 true",
            // Never started with less, nor over a session that may have taken
            // less, and said: nobody cancelled it.
            "rewritten twice": "network_protection_failed 2 0 false",
            "rewritten, started outside": "network_protection_failed 2 0 false",
            // Nor saved over what someone did meanwhile. Put right, it would
            // vouch for a session that took less.
            "rewritten, session up": "connection_cancelled 1 0 false",
            "rewritten, cancelled": "connection_cancelled 1 0 false",
            "rewritten, removed": "connection_cancelled 1 0 false",
            "rewritten, other account": "connection_cancelled 1 0 false",
            "refused": "vpn_permission_denied 1 0 false",
        ]
        var outcomes: [String: String] = [:]
        let settled = try expected.keys.map { scenario -> XCTestExpectation in
            let done = expectation(description: scenario)
            try firstConnection(scenario) { outcomes[scenario] = $0; done.fulfill() }
            return done
        }
        wait(for: settled, timeout: 10)
        for (scenario, outcome) in expected { XCTAssertEqual(outcomes[scenario], outcome, scenario) }
    }

    private func firstConnection(_ scenario: String, completion: @escaping (String) -> Void) throws {
        let fixture = try RunnerSessionFixture()
        fixture.installed = false
        fixture.status = .disconnected
        fixture.command = .success(.null)
        var protection: [String: JSONValue] = ["killSwitch": .bool(!scenario.hasSuffix("no kill switch"))]
        if scenario.hasSuffix("split") {
            protection["splitTunnelMode"] = .string("exclude")
            protection["splitTunnelRoutes"] = .array([.string("192.0.2.0/24")])
        }
        let plan = SessionPlan(owner: .wireguard, protection: try XCTUnwrap(ProtectionOptions.decode(protection)))
        // What the preferences hold, its version, and the one last read here.
        let stored = NETunnelProviderManager()
        var (version, known, reads, held) = (0, 0, 0, false)
        func copy(_ source: NETunnelProviderManager, to target: NETunnelProviderManager) {
            target.protocolConfiguration = source.protocolConfiguration?.copy() as? NEVPNProtocol
            target.isEnabled = source.isEnabled
            target.onDemandRules = source.onDemandRules
            target.isOnDemandEnabled = source.isOnDemandEnabled
            known = version
        }
        func write(_ change: (NETunnelProviderProtocol) -> Void) {
            let settings = stored.protocolConfiguration as! NETunnelProviderProtocol
            change(settings)
            stored.protocolConfiguration = settings
            version += 1
        }
        func rewrite() { write { $0.includeAllNetworks = false; $0.enforceRoutes = false } }
        func holds() -> Bool {
            stored.protocolConfiguration?.includeAllNetworks == plan.includeAllNetworks &&
                stored.protocolConfiguration?.enforceRoutes == plan.enforceRoutes
        }
        func later(_ delay: TimeInterval, _ work: @escaping () -> Void) {
            DispatchQueue.main.asyncAfter(deadline: .now() + delay, execute: work)
        }
        var controller: TunnelController!
        controller = fixture.controller { environment in
            environment.save = { manager, done in
                fixture.saves += 1
                // Until the session is up, macOS can start nothing by itself.
                let up = fixture.starts == 1 && fixture.status == .connected
                XCTAssertEqual(manager.isOnDemandEnabled, up, "\(scenario), save \(fixture.saves)")
                guard scenario != "refused", version == known else {
                    done(NSError(domain: "NEVPNErrorDomain", code: version == known ? 5 : 4))
                    return
                }
                if fixture.saves == 2, scenario.hasSuffix("started outside") { fixture.status = .connected }
                version += 1
                copy(manager, to: stored)
                fixture.manager = manager
                fixture.installed = true
                if scenario == "rewritten at once" && fixture.saves == 1 || scenario == "rewritten twice" { rewrite() }
                done(nil)
                if fixture.saves > 1 {
                    // Only the first save of a configuration waits.
                    let before = reads
                    later(0.25) { XCTAssertGreaterThan(reads, before, scenario) }
                }
                guard fixture.saves == 1, scenario.hasPrefix("rewritten") else { return }
                if !scenario.hasSuffix("at once") && !scenario.hasSuffix("twice") { later(0.05, rewrite) }
                later(0.1) {
                    if scenario.hasSuffix("removed") { stored.isEnabled = false }
                    if scenario.hasSuffix("session up") { fixture.status = .connected }
                    if scenario.hasSuffix("other account") {
                        write { $0.providerConfiguration?[TunnelIPC.configurationUserKey] = "other" }
                    }
                    if scenario.hasSuffix("cancelled") {
                        let before = reads
                        controller.cancelConnect(family: .wireguard) { XCTAssertTrue($0) }
                        // The wait is over at once.
                        XCTAssertEqual(reads, before + 1)
                    }
                }
            }
            environment.reload = { manager, done in
                reads += 1
                copy(stored, to: manager)
                done(nil)
            }
            environment.start = { _, _ in
                fixture.starts += 1
                fixture.status = .connecting
                // The session takes what the preferences hold.
                later(0.1) { held = holds(); fixture.status = .connected }
            }
        }
        let request = ConnectRequest(
            plan: plan, prepare: TunnelRequest(method: "wireguard.prepareConnection", args: .object([:])),
            method: "wireguard.connect", arguments: .object([:]), secret: nil)
        XCTAssertTrue(controller.enqueue { done in
            let attempt = controller.beginAttempt(.wireguard)
            controller.connect(request, automaticResume: false, attempt: attempt) { result in
                var error: TunnelError?
                if case .failure(let failure) = result { error = failure }
                controller.endAttempt(attempt)
                done()
                completion("\(error?.code ?? "done") \(fixture.saves) \(fixture.starts) \(held)")
                controller = nil
            }
        })
    }
}

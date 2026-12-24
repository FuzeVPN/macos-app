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
import Foundation
import NetworkExtension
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

    func testOnlyAReleaseOrARemovedIdentityRenewsTheEpoch() throws {
        let protection = try XCTUnwrap(ProtectionOptions.decode(["killSwitch": JSONValue.bool(true)]))
        let plan = SessionPlan(owner: .wireguard, protection: protection)
        XCTAssertNil(SavedEpoch.of(plan.providerConfiguration(over: nil)))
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
        XCTAssertTrue(NSDictionary(dictionary: next).isEqual(to: plan.providerConfiguration(over: next)))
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

    // MARK: Kill switch check

    func testTheKillSwitchCheckNeedsTheOnDemandRule() throws {
        func encoded(requested: Bool, ruleArmed: Bool) throws -> (check: String?, verified: Bool?) {
            let reply: JSONValue = .object([
                "runtime": .object(["protocol": .string("wireguard")]),
                "snapshot": .object([
                    "kill_switch_requested": .bool(requested),
                    "kill_switch_verified": .bool(requested),
                ]),
                "checks": .array([
                    .object(["id": .string("kill_switch"), "result": .string(requested ? "passed" : "skipped")]),
                    .object(["id": .string("tunnel_connection"), "result": .string("passed")]),
                ]),
            ])
            let value = DiagnosticsChannel.encodeSession(.success(reply), ruleArmed: ruleArmed)
            let checks = try XCTUnwrap(value["checks"] as? [[String: Any]])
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

// SPDX-License-Identifier: MPL-2.0
//
// Smoke tests of the wire format shared by the application and the packet
// tunnel system extension (macos/Shared/TunnelIPC.swift, compiled into the
// FuzeVPN application module), of the session plan the application saves
// and of the restore and stop policies. They run in the hosted application
// and need neither the system extension nor a VPN configuration.

import Foundation
import NetworkExtension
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

    func testSessionStatusAndProtectionSettingsRoundTrip() throws {
        let status = TunnelSessionStatus(
            owner: .stealth,
            phase: .tunnel,
            killSwitch: true,
            ipv4Only: false,
            engineRunning: true,
            peerHealthy: nil,
            connectInFlight: false,
            relayPort: 53_123
        )
        let statusData = try JSONEncoder().encode(status)
        XCTAssertEqual(try JSONDecoder().decode(TunnelSessionStatus.self, from: statusData), status)
        let object = try JSONSerialization.jsonObject(with: statusData) as? [String: Any]
        XCTAssertEqual(object?["owner"] as? String, "stealth")
        XCTAssertEqual(object?["phase"] as? String, "tunnel")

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

    func testAReleaseOutlivesARestart() {
        let released = SessionEnd(state: .released, stop: .user, boot: "boot-1")
        XCTAssertEqual(onDemandStart(released, boot: "boot-2"), .refuse(RestorePolicy.stoppedOutsideApp))
        XCTAssertEqual(onDemandStart(released, boot: nil), .refuse(RestorePolicy.stoppedOutsideApp))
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
            RestorePolicy.sessionEnd(stoppedBy: .user, released: false, previous: nil, boot: "boot-1"),
            SessionEnd(state: .stopped, stop: .user, boot: "boot-1"))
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
        let end = SessionEnd(state: .stopped, stop: .user, boot: "boot-1")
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

    func testAStopOutsideTheApplicationDuringAnOperation() {
        XCTAssertEqual(ExternalStop.handling(during: nil), .latchNow)
        // An automatic resume must not start a session over it.
        XCTAssertEqual(ExternalStop.handling(during: .automaticResume), .latchNow)
        // The user asked to connect.
        XCTAssertEqual(ExternalStop.handling(during: .userRequest), .ignore)
        XCTAssertEqual(ExternalStop.handling(during: .other), .latchAfterOperation)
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

    func testAPrepareOrConnectSavesWithoutTheReleaseMarker() throws {
        for arguments in [["killSwitch": JSONValue.bool(true)], ["killSwitch": JSONValue.bool(false)]] {
            let protection = try XCTUnwrap(ProtectionOptions.decode(arguments))
            let plan = SessionPlan(owner: .openvpn, protection: protection)
            XCTAssertNil(plan.providerConfiguration[TunnelIPC.configurationReleasedKey])
        }
    }
}

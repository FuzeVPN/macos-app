// SPDX-License-Identifier: MPL-2.0
//
// Smoke tests of the wire format shared by the application and the packet
// tunnel system extension (macos/Shared/TunnelIPC.swift, compiled into the
// FuzeVPN application module). They run in the hosted application and need
// neither the system extension nor a VPN configuration.

import Foundation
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
}

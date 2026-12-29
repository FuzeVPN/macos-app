// SPDX-License-Identifier: MPL-2.0
//
// The gate in front of every connect request (ServerAuthorization): which
// servers, routes and resolvers the extension refuses, whoever asks.

import CryptoKit
import Foundation
import XCTest

final class ServerAuthorizationTests: XCTestCase {
    private func strings(_ values: String...) -> JSONValue {
        .array(values.map { .string($0) })
    }

    private func arguments(_ changes: [String: JSONValue]) -> [String: JSONValue] {
        let values: [String: JSONValue] = [
            "endpoint": .string("198.51.100.7:51820"),
            "serverPublicKey": .string("server-key"),
            "deviceId": .string("device-1"),
            "address": .string("10.8.0.2/32"),
            "addresses": strings("10.8.0.2/32", "fd00:8::2/128"),
            "allowedIps": strings("0.0.0.0/0", "::/0"),
            "dns": strings("10.8.0.1"),
        ]
        return values.merging(changes) { _, changed in changed }
    }

    /// The reason of the refusal, nil when the gate lets the request go.
    private func refusal(_ changes: [String: JSONValue] = [:], method: String = "wireguard.connect") -> String? {
        switch ServerAuthorization.gate(method: method, arguments: .object(arguments(changes))) {
        case .unchanged, .sanitized:
            return nil
        case .rejected(let error):
            XCTAssertEqual(error.code, "invalid_configuration")
            XCTAssertEqual(error.details?["stage"]?.stringValue, "server_authorization")
            return error.details?["reason"]?.stringValue ?? "missing reason"
        }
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
            XCTAssertEqual(StealthProfile.decode(profile) != nil, accepted, address)
        }
    }

    func testAFullTunnelToARemoteServerIsAuthorized() {
        for method in ServerAuthorization.wireGuardConnectMethods.union(ServerAuthorization.openVpnConnectMethods) {
            XCTAssertNil(refusal(method: method), method)
        }
        XCTAssertNil(refusal(["endpoint": .string("[2001:db8::7]:51820")]))
        XCTAssertNil(refusal(["endpoint": .string("nl1.example.org:51820")]))
        // OpenVPN activations without AllowedIPs are full tunnels.
        XCTAssertNil(refusal(["allowedIps": .array([])], method: "openvpn.importAndConnect"))
        XCTAssertEqual(refusal(["allowedIps": .array([])]), "partial_tunnel")
    }

    func testEveryConnectMethodGoesThroughTheGate() {
        for method in ServerAuthorization.wireGuardConnectMethods.union(ServerAuthorization.openVpnConnectMethods) {
            XCTAssertTrue(ServerAuthorization.isConnectMethod(method), method)
            XCTAssertEqual(refusal(["dns": strings("127.0.0.1")], method: method), "hostile_dns", method)
            guard case .rejected = ServerAuthorization.gate(method: method, arguments: nil) else {
                XCTFail("\(method) without arguments")
                continue
            }
        }
        guard case .unchanged = ServerAuthorization.gate(method: TunnelMethod.sessionStatus, arguments: nil) else {
            return XCTFail("session.status is not a connect request")
        }
    }

    func testAPartialTunnelIsRefused() {
        XCTAssertEqual(refusal(["allowedIps": strings("0.0.0.0/1", "128.0.0.0/1")]), "partial_tunnel")
        XCTAssertEqual(refusal(["allowedIps": strings("0.0.0.0/0", "2000::/3")]), "partial_tunnel")
        XCTAssertEqual(refusal(["allowedIps": strings("::/0")]), "partial_tunnel")
        XCTAssertEqual(refusal(["allowedIps": strings("everything")]), "invalid_tunnel")
    }

    func testInvalidTunnelAddressesAreRefused() {
        XCTAssertEqual(refusal(["address": .string(""), "addresses": .array([])]), "invalid_tunnel")
        XCTAssertEqual(refusal(["addresses": strings("fd00:8::2/128")]), "invalid_tunnel")
        XCTAssertEqual(refusal(["addresses": strings("10.8.0.2/32", "10.8.0.3/32")]), "invalid_tunnel")
        XCTAssertEqual(refusal(["addresses": strings("10.8.0.2")]), "invalid_tunnel")
    }

    func testResolversOutsideTheTunnelAreRefused() {
        XCTAssertEqual(refusal(["dns": .array([])]), "invalid_tunnel")
        XCTAssertEqual(refusal(["dns": strings("dns.example.org")]), "invalid_tunnel")
        for resolver in ["127.0.0.1", "169.254.1.1", "0.0.0.0", "224.0.0.251", "255.255.255.255", "::1", "fe80::1"] {
            XCTAssertEqual(refusal(["dns": strings("10.8.0.1", resolver)]), "hostile_dns", resolver)
        }
        XCTAssertEqual(
            refusal(["allowedIps": strings("0.0.0.0/0"), "dns": strings("fd00:8::1")]), "dns_outside_tunnel")
    }

    func testLocalAndSelfEndpointsAreRefused() {
        for endpoint in ["", "127.0.0.1:51820", "[::1]:51820", "169.254.1.1:51820", "255.255.255.255:51820",
                         "localhost:51820", "vpn.localhost:51820", "10.8.0.2:51820", "[fd00:8::2]:51820"] {
            XCTAssertEqual(refusal(["endpoint": .string(endpoint)]), "hostile_endpoint", endpoint)
        }
    }

    func testTheEngineReceivesOnlyTheResolversItsTunnelCarries() {
        let changes = ["allowedIps": strings("0.0.0.0/0"), "dns": strings("10.8.0.1", "fd00:8::1")]
        guard case .sanitized(let sanitized) = ServerAuthorization.gate(
            method: "wireguard.connect", arguments: .object(arguments(changes))) else {
            return XCTFail("the IPv6 resolver was kept")
        }
        XCTAssertEqual(sanitized["dns"], strings("10.8.0.1"))
        XCTAssertEqual(sanitized["endpoint"]?.stringValue, "198.51.100.7:51820")
    }

    func testAnAttestationCoversTheConfiguration() throws {
        let now: Int64 = 1_800_000_000
        let key = P256.Signing.PrivateKey()
        let policy = ServerAuthorization.Policy(
            keys: [ServerAuthorization.PinnedKey(id: "key-1", publicKey: [UInt8](key.publicKey.rawRepresentation))],
            requireAttestation: true, nowUnix: now)

        func attested(expires: Int64) throws -> ServerAuthorization.Request {
            var request = ServerAuthorization.request(
                method: "wireguard.connect", arguments: ArgumentMap(arguments([:])))
            request.attestationKeyId = "key-1"
            request.attestationExpires = String(expires)
            let payload = Data(ServerAuthorization.canonicalPayload(request).utf8)
            request.attestationSignature = try key.signature(for: payload).rawRepresentation.base64EncodedString()
            return request
        }
        func rejection(_ request: ServerAuthorization.Request) -> ServerAuthorization.Rejection {
            ServerAuthorization.authorize(request, policy: policy).rejection
        }

        let valid = try attested(expires: now + 3600)
        XCTAssertEqual(rejection(valid), ServerAuthorization.Rejection.none)
        var redirected = valid
        redirected.endpoint = "203.0.113.9:51820"
        XCTAssertEqual(rejection(redirected), .attestationInvalid)
        var unknown = valid
        unknown.attestationKeyId = "key-2"
        XCTAssertEqual(rejection(unknown), .attestationUnknownKey)
        let expired = try attested(expires: now)
        XCTAssertEqual(rejection(expired), .attestationExpired)
        // The restore record of a session that connected in time.
        var restoring = policy
        restoring.acceptedBefore = true
        XCTAssertEqual(
            ServerAuthorization.authorize(expired, policy: restoring).rejection, ServerAuthorization.Rejection.none)
        var altered = expired
        altered.endpoint = "203.0.113.9:51820"
        XCTAssertEqual(ServerAuthorization.authorize(altered, policy: restoring).rejection, .attestationInvalid)
        altered = expired
        altered.attestationKeyId = "key-2"
        XCTAssertEqual(ServerAuthorization.authorize(altered, policy: restoring).rejection, .attestationUnknownKey)
        XCTAssertEqual(
            rejection(try attested(expires: now + ServerAuthorization.maximumAttestationLifetimeSeconds + 1)),
            .attestationMalformed)
        var missing = valid
        missing.attestationKeyId = ""
        missing.attestationExpires = ""
        missing.attestationSignature = ""
        XCTAssertEqual(rejection(missing), .attestationRequired)
    }
}

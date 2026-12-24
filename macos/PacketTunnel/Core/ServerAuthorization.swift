// SPDX-License-Identifier: MPL-2.0
//
// Provider-side gate in front of every tunnel connect request. Port of the
// Windows server_authorization.h (audit M4) and of the broker's
// AuthorizeConnectServer: policy checks that no legitimate FuzeVPN
// configuration can fail, plus verification of an optional API attestation
// (ECDSA P-256 / SHA-256 over a canonical payload) once a key is pinned.
//
// Production pins no key and does not require attestation, so the
// attestation path is implemented but inert, exactly as on Windows.

import CryptoKit
import Foundation

enum ServerAuthorization {
    enum ProtocolKind {
        case wireguard
        case openvpn
    }

    struct Request {
        var protocolKind: ProtocolKind = .wireguard
        /// WireGuard: "host:port" or "[v6]:port". OpenVPN: numeric host.
        var endpoint = ""
        /// WireGuard: server public key. OpenVPN: CA certificate PEM.
        var serverIdentity = ""
        /// OpenVPN verify-x509-name. Empty for WireGuard.
        var serverName = ""
        /// WireGuard: device id (may be empty). OpenVPN: client certificate PEM.
        var clientBinding = ""
        var addresses: [String] = []
        var allowedIps: [String] = []
        var dns: [String] = []
        var attestationKeyId = ""
        var attestationExpires = ""
        var attestationSignature = ""
    }

    enum Rejection: String {
        case none
        case invalidTunnel = "invalid_tunnel"
        case partialTunnel = "partial_tunnel"
        case dnsOutsideTunnel = "dns_outside_tunnel"
        case hostileDns = "hostile_dns"
        case hostileEndpoint = "hostile_endpoint"
        case attestationRequired = "attestation_required"
        case attestationMalformed = "attestation_malformed"
        case attestationUnknownKey = "attestation_unknown_key"
        case attestationExpired = "attestation_expired"
        case attestationInvalid = "attestation_invalid"
    }

    struct PinnedKey {
        var id: String
        /// Uncompressed P-256 point without prefix: X (32 bytes) then Y (32 bytes).
        var publicKey: [UInt8]
    }

    /// Empty until the backend publishes its attestation key. Adding a key
    /// enables verification of every attestation that names it, in the
    /// restore record too: a record of a key that is no longer pinned is
    /// refused, and blocks until the application connects.
    static let pinnedKeys: [PinnedKey] = []
    static let requireAttestation = false
    /// An attestation is a short-lived statement about one configuration.
    static let maximumAttestationLifetimeSeconds: Int64 = 30 * 24 * 60 * 60

    struct Policy {
        var keys: [PinnedKey]
        var requireAttestation: Bool
        var nowUnix: Int64
        /// The request was accepted before, within the lifetime of its
        /// attestation: a session restored weeks later, without the
        /// application to fetch another one, still connects. Everything else
        /// is checked again.
        var acceptedBefore = false
    }

    static func productionPolicy(acceptedBefore: Bool = false) -> Policy {
        Policy(keys: pinnedKeys, requireAttestation: requireAttestation,
               nowUnix: Int64(Date().timeIntervalSince1970), acceptedBefore: acceptedBefore)
    }

    // MARK: Helpers

    private static func endpointHost(_ endpoint: String) -> String? {
        guard !endpoint.isEmpty, endpoint.utf8.count <= 512 else { return nil }
        if endpoint.hasPrefix("[") {
            guard let close = endpoint.firstIndex(of: "]") else { return nil }
            return String(endpoint[endpoint.index(after: endpoint.startIndex)..<close])
        }
        let colons = endpoint.filter { $0 == ":" }.count
        if colons == 1, let colon = endpoint.firstIndex(of: ":") {
            return String(endpoint[endpoint.startIndex..<colon])
        }
        return endpoint  // Bare host (OpenVPN) or bare IPv6.
    }

    private static func hasControlOrSeparator(_ value: String, listItem: Bool) -> Bool {
        value.utf8.contains { byte in byte < 0x20 || byte == 0x7f || (listItem && byte == UInt8(ascii: ",")) }
    }

    private static func hexSha256(_ text: String) -> String {
        SHA256.hash(data: Data(text.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    /// Strict padded base64 of at most 256 characters (server_authorization.h).
    static func decodeStrictBase64(_ text: String) -> [UInt8]? {
        let bytes = Array(text.utf8)
        guard !bytes.isEmpty, bytes.count % 4 == 0, bytes.count <= 256 else { return nil }
        func value(_ c: UInt8) -> Int? {
            switch c {
            case UInt8(ascii: "A")...UInt8(ascii: "Z"): return Int(c - UInt8(ascii: "A"))
            case UInt8(ascii: "a")...UInt8(ascii: "z"): return Int(c - UInt8(ascii: "a")) + 26
            case UInt8(ascii: "0")...UInt8(ascii: "9"): return Int(c - UInt8(ascii: "0")) + 52
            case UInt8(ascii: "+"): return 62
            case UInt8(ascii: "/"): return 63
            default: return nil
            }
        }
        var result: [UInt8] = []
        var index = 0
        while index < bytes.count {
            let last = index + 4 == bytes.count
            var parts = [0, 0, 0, 0]
            var padding = 0
            for part in 0..<4 {
                let c = bytes[index + part]
                if c == UInt8(ascii: "="), last, part >= 2 {
                    padding += 1
                    parts[part] = 0
                    continue
                }
                if padding != 0 { return nil }
                guard let v = value(c) else { return nil }
                parts[part] = v
            }
            let group = (parts[0] << 18) | (parts[1] << 12) | (parts[2] << 6) | parts[3]
            result.append(UInt8((group >> 16) & 0xff))
            if padding < 2 { result.append(UInt8((group >> 8) & 0xff)) }
            if padding < 1 { result.append(UInt8(group & 0xff)) }
            index += 4
        }
        return result
    }

    private static func parseUnixSeconds(_ text: String) -> Int64? {
        let bytes = Array(text.utf8)
        guard !bytes.isEmpty, bytes.count <= 12 else { return nil }
        if bytes.count > 1 && bytes[0] == UInt8(ascii: "0") { return nil }
        var result: Int64 = 0
        for c in bytes {
            guard c >= UInt8(ascii: "0"), c <= UInt8(ascii: "9") else { return nil }
            result = result * 10 + Int64(c - UInt8(ascii: "0"))
        }
        return result
    }

    /// Exactly the bytes the API signs.
    static func canonicalPayload(_ request: Request) -> String {
        var payload = "fuzevpn-server-authorization-v1\n"
        let wireguard = request.protocolKind == .wireguard
        payload += wireguard ? "protocol=wireguard\n" : "protocol=openvpn\n"
        payload += "key_id=" + request.attestationKeyId + "\n"
        payload += "expires=" + request.attestationExpires + "\n"
        payload += "endpoint=" + request.endpoint + "\n"
        if wireguard {
            payload += "server_public_key=" + request.serverIdentity + "\n"
            payload += "device_id=" + request.clientBinding + "\n"
        } else {
            payload += "ca_sha256=" + hexSha256(request.serverIdentity) + "\n"
            payload += "server_name=" + request.serverName + "\n"
            payload += "client_certificate_sha256=" + hexSha256(request.clientBinding) + "\n"
        }
        payload += "addresses=" + request.addresses.joined(separator: ",") + "\n"
        payload += "allowed_ips=" + request.allowedIps.joined(separator: ",") + "\n"
        payload += "dns=" + request.dns.joined(separator: ",") + "\n"
        return payload
    }

    private static func verifyP256Sha256(publicKey: [UInt8], message: String, signature: [UInt8]) -> Bool {
        guard publicKey.count == 64, signature.count == 64,
              let key = try? P256.Signing.PublicKey(rawRepresentation: Data(publicKey)),
              let parsed = try? P256.Signing.ECDSASignature(rawRepresentation: Data(signature)) else {
            return false
        }
        // isValidSignature(_:for:) hashes the message with SHA-256.
        return key.isValidSignature(parsed, for: Data(message.utf8))
    }

    // MARK: Authorization

    /// AuthorizeServer. On success, `carried` lists the resolvers of a family
    /// the tunnel carries (the others are tolerated but never used).
    static func authorize(_ request: Request, policy: Policy) -> (rejection: Rejection, carried: [String]) {
        // Tunnel addresses: one IPv4 host, optionally one IPv6 host.
        var tunnelHosts: [IpPrefix] = []
        for address in request.addresses {
            guard let host = IpPrefix.parseInterfaceAddress(address) else { return (.invalidTunnel, []) }
            tunnelHosts.append(host)
        }
        guard let first = tunnelHosts.first, tunnelHosts.count <= 2, !first.ipv6 else { return (.invalidTunnel, []) }
        let dualStack = tunnelHosts.count == 2
        if dualStack && !tunnelHosts[1].ipv6 { return (.invalidTunnel, []) }

        // A FuzeVPN tunnel is always a full tunnel.
        var ipv4Full = false
        var ipv6Full = false
        for allowed in request.allowedIps {
            guard let prefix = IpPrefix.parse(allowed) else { return (.invalidTunnel, []) }
            if prefix.length != 0 { return (.partialTunnel, []) }
            if prefix.ipv6 { ipv6Full = true } else { ipv4Full = true }
        }
        if request.allowedIps.isEmpty && request.protocolKind == .openvpn {
            // Historical OpenVPN activations carry no AllowedIPs.
            ipv4Full = true
            ipv6Full = dualStack
        }
        if !ipv4Full { return (.partialTunnel, []) }

        // Resolvers must be reached through the tunnel, never on the local link.
        if request.dns.isEmpty { return (.invalidTunnel, []) }
        var carried: [String] = []
        for server in request.dns {
            guard let host = IpPrefix.parseHost(server) else { return (.invalidTunnel, []) }
            if host.isNonUnicastOrLocal || host.isLimitedBroadcast { return (.hostileDns, []) }
            if host.ipv6 ? ipv6Full : ipv4Full { carried.append(server) }
        }
        if carried.isEmpty { return (.dnsOutsideTunnel, []) }

        // The endpoint is a remote unicast server outside the tunnel itself.
        guard let hostText = endpointHost(request.endpoint), !hostText.isEmpty else {
            return (.hostileEndpoint, [])
        }
        if let endpoint = IpPrefix.parseHost(hostText) {
            if endpoint.isNonUnicastOrLocal || endpoint.isLimitedBroadcast { return (.hostileEndpoint, []) }
            // SameIpPrefix on two hosts: the tunnel address length is not
            // part of the comparison.
            for host in tunnelHosts where host.ipv6 == endpoint.ipv6 && host.bytes == endpoint.bytes {
                return (.hostileEndpoint, [])
            }
        } else if hostText == "localhost" || hostText.utf8.count > 253 || hostText.hasSuffix(".localhost") {
            return (.hostileEndpoint, [])
        }

        // API attestation. It covers the resolver list as the API sent it.
        let keysPinned = policy.keys.contains { !$0.id.isEmpty }
        let present = !request.attestationSignature.isEmpty || !request.attestationKeyId.isEmpty ||
            !request.attestationExpires.isEmpty
        if !present {
            return (policy.requireAttestation ? .attestationRequired : .none, carried)
        }
        if !keysPinned && !policy.requireAttestation { return (.none, carried) }
        guard !request.attestationKeyId.isEmpty, request.attestationKeyId.utf8.count <= 64,
              !hasControlOrSeparator(request.attestationKeyId, listItem: true),
              let expires = parseUnixSeconds(request.attestationExpires),
              let signature = decodeStrictBase64(request.attestationSignature), signature.count == 64,
              !hasControlOrSeparator(request.endpoint, listItem: false),
              !hasControlOrSeparator(request.serverName, listItem: false) else {
            return (.attestationMalformed, carried)
        }
        if request.protocolKind == .wireguard &&
            (hasControlOrSeparator(request.serverIdentity, listItem: false) ||
                hasControlOrSeparator(request.clientBinding, listItem: false)) {
            return (.attestationMalformed, carried)
        }
        for list in [request.addresses, request.allowedIps, request.dns] {
            if list.contains(where: { hasControlOrSeparator($0, listItem: true) }) {
                return (.attestationMalformed, carried)
            }
        }
        guard let key = policy.keys.first(where: { !$0.id.isEmpty && $0.id == request.attestationKeyId }) else {
            return (.attestationUnknownKey, carried)
        }
        if expires <= policy.nowUnix && !policy.acceptedBefore { return (.attestationExpired, carried) }
        if expires - policy.nowUnix > maximumAttestationLifetimeSeconds { return (.attestationMalformed, carried) }
        if !verifyP256Sha256(publicKey: key.publicKey, message: canonicalPayload(request), signature: signature) {
            return (.attestationInvalid, carried)
        }
        return (.none, carried)
    }

    // MARK: Connect requests (broker AuthorizeConnectServer)

    static let wireGuardConnectMethods: Set<String> = [
        "wireguard.connect", "wireguard.connectAmneziaWg", "wireguard.connectStealth",
    ]
    static let openVpnConnectMethods: Set<String> = ["openvpn.importAndConnect"]

    static func isConnectMethod(_ method: String) -> Bool {
        wireGuardConnectMethods.contains(method) || openVpnConnectMethods.contains(method)
    }

    /// Outcome of the gate for one request.
    enum Outcome {
        /// Not a connect request, or authorized without change.
        case unchanged
        /// Authorized; the engine receives these arguments (carried resolvers only).
        case sanitized(JSONValue)
        case rejected(TunnelError)
    }

    static func rejectionError(_ rejection: Rejection) -> TunnelError {
        TunnelError(
            "invalid_configuration",
            message: "The VPN server configuration was refused.",
            details: ["stage": .string("server_authorization"), "reason": .string(rejection.rawValue)]
        )
    }

    /// Builds the request of a WireGuard-family or OpenVPN connect.
    static func request(method: String, arguments map: ArgumentMap) -> Request {
        let wireguard = wireGuardConnectMethods.contains(method)
        var request = Request()
        request.protocolKind = wireguard ? .wireguard : .openvpn
        request.endpoint = map.string("endpoint") ?? ""
        request.serverIdentity = map.string(wireguard ? "serverPublicKey" : "caCertificatePem") ?? ""
        request.serverName = wireguard ? "" : (map.string("serverName") ?? "")
        request.clientBinding = map.string(wireguard ? "deviceId" : "certificatePem") ?? ""
        request.addresses = map.stringItems("addresses")
        if request.addresses.isEmpty, let address = map.string("address"), !address.isEmpty {
            request.addresses = [address]
        }
        request.allowedIps = map.stringItems("allowedIps")
        request.dns = map.stringItems("dns")
        request.attestationKeyId = map.string("serverAuthorizationKeyId") ?? ""
        request.attestationExpires = map.string("serverAuthorizationExpires") ?? ""
        request.attestationSignature = map.string("serverAuthorizationSignature") ?? ""
        return request
    }

    /// Runs the gate for a provider request. An engine never receives a
    /// resolver its tunnel cannot carry (except AmneziaWG, as on Windows).
    static func gate(method: String, arguments: JSONValue?, policy: Policy = productionPolicy()) -> Outcome {
        guard isConnectMethod(method) else { return .unchanged }
        guard let map = ArgumentMap(arguments) else { return .rejected(rejectionError(.invalidTunnel)) }
        let gated = request(method: method, arguments: map)
        let (rejection, carried) = authorize(gated, policy: policy)
        guard rejection == .none else { return .rejected(rejectionError(rejection)) }
        if method != "wireguard.connectAmneziaWg" && carried.count != gated.dns.count {
            var copy = map.values
            copy["dns"] = .array(carried.map { .string($0) })
            return .sanitized(.object(copy))
        }
        return .unchanged
    }
}

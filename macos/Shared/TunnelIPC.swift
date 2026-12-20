// SPDX-License-Identifier: MPL-2.0
//
// Messages exchanged between the FuzeVPN application and its packet tunnel
// system extension. Compiled into both targets: this file is the single
// definition of the wire format.
//
// Transport:
//   * the first request of a session travels in the options of
//     `NETunnelProviderSession.startVPNTunnel(options:)` under
//     `TunnelIPC.startOptionKey` (an NSString holding the JSON request);
//   * every later request uses `sendProviderMessage(_:)` with the UTF-8 JSON
//     request as the message and the UTF-8 JSON reply as the response.
//
// A request names a channel method with its area prefix ("wireguard.connect",
// "openvpn.importAndConnect", "session.status"...), carries the Dart
// arguments unchanged in `args`, and the secrets added by the application
// (never by Dart) in `secret`. Secrets are never logged and are wiped by the
// extension after use.

import Foundation
import NetworkExtension

enum TunnelIPC {
    static let version = 1
    /// Key of the JSON request in the start options of the tunnel session.
    static let startOptionKey = "fuzevpn.request"
    /// Upper bound of a request or reply, in bytes, in both directions.
    static let maximumMessageBytes = 64 * 1024
    /// Error domain of the NSError the provider passes to `startTunnel`'s
    /// completion handler; read back by the app with `fetchLastDisconnectError`.
    static let errorDomain = "com.fuzevpn.tunnel"
    /// Key of the string error code in that NSError's userInfo.
    static let errorCodeKey = "FuzeErrorCode"
    /// Keys of `NETunnelProviderProtocol.providerConfiguration` (no secrets).
    static let configurationOwnerKey = "owner"
    static let configurationProtectionKey = "protection"
    static let configurationVersionKey = "version"
    /// `true` once the application released the protection (explicit
    /// Disconnect, uninstall), saved with on-demand off. A start of the
    /// extension without the application is then refused; the next prepare
    /// or connect saves a new providerConfiguration without it.
    static let configurationReleasedKey = "released"
}

/// Protocol families that can own the tunnel session.
enum TunnelOwner: String, Codable, CaseIterable {
    case none
    case wireguard
    case amneziawg
    case stealth
    case openvpn

    var isWireGuardFamily: Bool {
        self == .wireguard || self == .amneziawg || self == .stealth
    }
}

/// Phases of the provider session. `standby` is the Windows "prepared"
/// network protection: the session runs without an engine.
enum TunnelPhase: String, Codable {
    case standby
    case connecting
    case tunnel
}

/// Method names. The area prefix routes the request inside the extension.
enum TunnelMethod {
    // Session-wide, answered on the concurrent status queue.
    static let sessionStatus = "session.status"
    static let sessionSnapshot = "session.snapshot"   // diagnostics snapshot
    static let sessionTrace = "session.trace"         // native local trace
    // Session start without a connection (on-demand restore uses no request).
    static let sessionStandby = "session.standby"

    static let wireguardPrefix = "wireguard."
    static let openvpnPrefix = "openvpn."

    static func wireguard(_ name: String) -> String { wireguardPrefix + name }
    static func openvpn(_ name: String) -> String { openvpnPrefix + name }
}

/// A JSON value restricted to what Flutter's standard method codec carries:
/// null, Bool, Int (64-bit), Double, String, arrays and string-keyed maps.
/// Integers and floating-point numbers stay distinct so that validation can
/// reject a float where the Windows broker requires an integer.
enum JSONValue: Equatable {
    case null
    case bool(Bool)
    case int(Int64)
    case double(Double)
    case string(String)
    case array([JSONValue])
    case object([String: JSONValue])

    // MARK: Conversions with Flutter codec values (Any?)

    /// Converts a value received from a FlutterMethodCall. Returns nil for a
    /// type the codec cannot carry (typed data, non-string keys).
    init?(any value: Any?) {
        guard let value = value, !(value is NSNull) else {
            self = .null
            return
        }
        if let number = value as? NSNumber {
            if CFGetTypeID(number) == CFBooleanGetTypeID() {
                self = .bool(number.boolValue)
            } else if CFNumberIsFloatType(number as CFNumber) {
                self = .double(number.doubleValue)
            } else {
                self = .int(number.int64Value)
            }
            return
        }
        if let string = value as? String {
            self = .string(string)
            return
        }
        if let array = value as? [Any] {
            var items: [JSONValue] = []
            items.reserveCapacity(array.count)
            for item in array {
                guard let converted = JSONValue(any: item) else { return nil }
                items.append(converted)
            }
            self = .array(items)
            return
        }
        if let dictionary = value as? [AnyHashable: Any] {
            var items: [String: JSONValue] = [:]
            for (key, item) in dictionary {
                guard let key = key.base as? String,
                      let converted = JSONValue(any: item) else { return nil }
                items[key] = converted
            }
            self = .object(items)
            return
        }
        return nil
    }

    /// Value for `FlutterResult` (NSNull for null).
    var anyValue: Any {
        switch self {
        case .null: return NSNull()
        case .bool(let value): return value
        case .int(let value): return NSNumber(value: value)
        case .double(let value): return value
        case .string(let value): return value
        case .array(let values): return values.map { $0.anyValue }
        case .object(let values): return values.mapValues { $0.anyValue }
        }
    }

    // MARK: Accessors

    subscript(key: String) -> JSONValue? {
        if case .object(let values) = self { return values[key] }
        return nil
    }

    var objectValue: [String: JSONValue]? {
        if case .object(let values) = self { return values }
        return nil
    }

    var arrayValue: [JSONValue]? {
        if case .array(let values) = self { return values }
        return nil
    }

    var stringValue: String? {
        if case .string(let value) = self { return value }
        return nil
    }

    var boolValue: Bool? {
        if case .bool(let value) = self { return value }
        return nil
    }

    /// Integer value; a floating-point number is not an integer here.
    var intValue: Int64? {
        if case .int(let value) = self { return value }
        return nil
    }

    var isNull: Bool {
        if case .null = self { return true }
        return false
    }
}

extension JSONValue: Codable {
    init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if container.decodeNil() {
            self = .null
        } else if let value = try? container.decode(Bool.self) {
            self = .bool(value)
        } else if let value = try? container.decode(Int64.self) {
            self = .int(value)
        } else if let value = try? container.decode(Double.self) {
            self = .double(value)
        } else if let value = try? container.decode(String.self) {
            self = .string(value)
        } else if let value = try? container.decode([JSONValue].self) {
            self = .array(value)
        } else {
            self = .object(try container.decode([String: JSONValue].self))
        }
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .null: try container.encodeNil()
        case .bool(let value): try container.encode(value)
        case .int(let value): try container.encode(value)
        case .double(let value): try container.encode(value)
        case .string(let value): try container.encode(value)
        case .array(let values): try container.encode(values)
        case .object(let values): try container.encode(values)
        }
    }
}

/// Request envelope: `{"v":1,"id":"…","method":"…","args":{…},"secret":{…}}`.
struct TunnelRequest: Codable {
    var v: Int = TunnelIPC.version
    var id: String
    var method: String
    var args: JSONValue?
    var secret: JSONValue?

    init(method: String, args: JSONValue? = nil, secret: JSONValue? = nil) {
        self.id = UUID().uuidString
        self.method = method
        self.args = args
        self.secret = secret
    }

    func encoded() throws -> Data {
        let data = try JSONEncoder().encode(self)
        guard data.count <= TunnelIPC.maximumMessageBytes else {
            throw TunnelIPCError.messageTooLarge
        }
        return data
    }

    static func decode(_ data: Data) throws -> TunnelRequest {
        guard data.count <= TunnelIPC.maximumMessageBytes else {
            throw TunnelIPCError.messageTooLarge
        }
        let request = try JSONDecoder().decode(TunnelRequest.self, from: data)
        guard request.v == TunnelIPC.version else { throw TunnelIPCError.unsupportedVersion }
        return request
    }
}

/// Error carried back to Dart as a PlatformException(code, message, details).
/// `code` uses the existing vocabulary of test/fixtures/native_channel_contract.json.
struct TunnelError: Codable, Error, Equatable {
    var code: String
    var message: String?
    var details: JSONValue?

    init(_ code: String, message: String? = nil, details: [String: JSONValue]? = nil) {
        self.code = code
        self.message = message
        self.details = details.map { .object($0) }
    }

    /// Error with a `stage` detail, the most common shape.
    static func stage(_ code: String, _ stage: String, osError: Int? = nil) -> TunnelError {
        var details: [String: JSONValue] = ["stage": .string(stage)]
        if let osError = osError { details["os_error"] = .int(Int64(osError)) }
        return TunnelError(code, details: details)
    }

    /// NSError for `startTunnel`'s completion handler. The numeric code is
    /// stable per string code; the string code travels in userInfo.
    var nsError: NSError {
        NSError(
            domain: TunnelIPC.errorDomain,
            code: TunnelError.numericCode(for: code),
            userInfo: [
                TunnelIPC.errorCodeKey: code,
                NSLocalizedDescriptionKey: code,
            ]
        )
    }

    /// Reads an error produced by `nsError` (as returned by
    /// `NEVPNConnection.fetchLastDisconnectError`).
    init?(nsError: NSError) {
        guard nsError.domain == TunnelIPC.errorDomain else { return nil }
        if let code = nsError.userInfo[TunnelIPC.errorCodeKey] as? String {
            self.init(code)
        } else if let code = TunnelError.stringCode(for: nsError.code) {
            self.init(code)
        } else {
            return nil
        }
    }

    /// The provider's error in an error the system reports (a session start
    /// failure, `fetchLastDisconnectError`): directly, or as the underlying
    /// error when NetworkExtension wraps it.
    init?(systemError error: Error?) {
        guard let nsError = error as NSError? else { return nil }
        if let direct = TunnelError(nsError: nsError) {
            self = direct
        } else if let underlying = nsError.userInfo[NSUnderlyingErrorKey] as? NSError,
                  let wrapped = TunnelError(nsError: underlying) {
            self = wrapped
        } else {
            return nil
        }
    }

    /// Stable numeric codes for codes that can end a session start. Unknown
    /// codes map to 1 ("tunnel_failure").
    static let numericCodes: [String: Int] = [
        "tunnel_failure": 1,
        "network_protection_failed": 2,
        "invalid_configuration": 3,
        "connection_cancelled": 4,
        "tunnel_handshake_timeout": 5,
        "endpoint_resolution_failed": 6,
        "stealth_transport_failed": 7,
        "key_unavailable": 8,
        "storage_failure": 9,
        "wireguard_ipv4_unavailable": 10,
        "tunnel_active": 11,
        "invalid_request": 12,
        "runtime_unavailable": 13,
        "openvpn_connection_failed": 20,
        "openvpn_network_configuration_failed": 21,
        "openvpn_dns_configuration_failed": 22,
        "openvpn_tls_handshake_failed": 23,
        "openvpn_no_server_response": 24,
        "openvpn_profile_rejected": 25,
        "openvpn_client_config_failed": 26,
        "openvpn_transport_failed": 27,
        // Refusals of a start without the application (RestorePolicy): read
        // back by TunnelController with fetchLastDisconnectError, never sent
        // to Dart.
        "stopped_outside_app": 28,
        "start_requires_app": 29,
    ]

    static func numericCode(for code: String) -> Int {
        numericCodes[code] ?? 1
    }

    static func stringCode(for numeric: Int) -> String? {
        numericCodes.first { $0.value == numeric }?.key
    }
}

/// Reply envelope: `{"v":1,"id":"…","ok":true,"result":…}` or
/// `{"v":1,"id":"…","ok":false,"error":{"code":"…","message":…,"details":…}}`.
struct TunnelReply: Codable {
    var v: Int = TunnelIPC.version
    var id: String
    var ok: Bool
    var result: JSONValue?
    var error: TunnelError?

    static func success(_ id: String, _ result: JSONValue = .null) -> TunnelReply {
        TunnelReply(id: id, ok: true, result: result, error: nil)
    }

    static func failure(_ id: String, _ error: TunnelError) -> TunnelReply {
        TunnelReply(id: id, ok: false, result: nil, error: error)
    }

    func encoded() -> Data {
        // Encoding a reply cannot fail for JSONValue payloads; fall back to a
        // protocol error if it ever does so the app never waits forever.
        if let data = try? JSONEncoder().encode(self), data.count <= TunnelIPC.maximumMessageBytes {
            return data
        }
        let fallback = TunnelReply.failure(id, TunnelError("broker_protocol_error"))
        return (try? JSONEncoder().encode(fallback)) ?? Data()
    }

    static func decode(_ data: Data) throws -> TunnelReply {
        guard data.count <= TunnelIPC.maximumMessageBytes else {
            throw TunnelIPCError.messageTooLarge
        }
        let reply = try JSONDecoder().decode(TunnelReply.self, from: data)
        guard reply.v == TunnelIPC.version else { throw TunnelIPCError.unsupportedVersion }
        return reply
    }
}

enum TunnelIPCError: Error {
    case messageTooLarge
    case unsupportedVersion
}

/// Reply of `session.status`.
struct TunnelSessionStatus: Codable, Equatable {
    var owner: TunnelOwner
    var phase: TunnelPhase
    var killSwitch: Bool
    var ipv4Only: Bool
    var engineRunning: Bool
    /// nil while no engine runs or before the first observation.
    var peerHealthy: Bool?
    var connectInFlight: Bool
    /// Loopback port of the API relay while it runs (see resolveApiAddresses).
    var relayPort: Int?
}

/// Non-secret settings persisted in `providerConfiguration` so that an
/// on-demand start (no request) can restore the standby protection.
struct TunnelProtectionSettings: Codable, Equatable {
    var killSwitch: Bool
    var dnsProtection: Bool
    var webRtcProtection: Bool
    var ipv4Only: Bool
    /// Allow the local network outside the tunnel (split tunnel LAN option).
    var allowLocalNetwork: Bool

    static let failClosed = TunnelProtectionSettings(
        killSwitch: true,
        dnsProtection: true,
        webRtcProtection: true,
        ipv4Only: false,
        allowLocalNetwork: false
    )
}

/// System routing mode of the session's VPN configuration: chosen by the
/// application at session start (SessionPlan), checked by the extension in
/// `session.snapshot` (network-protection.md, "Kill switch on").
///
/// includeAllNetworks sends all traffic into the tunnel whatever its routes,
/// excluded routes included, so every split policy, include or exclude, runs
/// with enforceRoutes; its kill switch is then the extension's blocking
/// standby and the on-demand rule.
enum TunnelRoutingMode: Equatable {
    /// includeAllNetworks: kill switch without a split policy.
    case allNetworks
    /// enforceRoutes: the tunnel's included and excluded routes override
    /// the routing table and the applications' interface scoping.
    case enforcedRoutes

    init(killSwitch: Bool, splitActive: Bool) {
        self = (killSwitch && !splitActive) ? .allNetworks : .enforcedRoutes
    }

    var includeAllNetworks: Bool { self == .allNetworks }

    var enforceRoutes: Bool { self == .enforcedRoutes }

    /// The saved configuration flags are this mode's.
    func matches(includeAllNetworks: Bool, enforceRoutes: Bool) -> Bool {
        includeAllNetworks == self.includeAllNetworks && enforceRoutes == self.enforceRoutes
    }

    /// `kill_switch` of session.snapshot: the kill switch is asked for and
    /// the session runs with the mode its protection requires. A full
    /// tunnel without includeAllNetworks, or a split policy under it (its
    /// exceptions ignored), is not the protection that was asked for.
    static func holdsKillSwitch(
        killSwitch: Bool,
        splitActive: Bool,
        includeAllNetworks: Bool,
        enforceRoutes: Bool
    ) -> Bool {
        killSwitch && TunnelRoutingMode(killSwitch: killSwitch, splitActive: splitActive)
            .matches(includeAllNetworks: includeAllNetworks, enforceRoutes: enforceRoutes)
    }

    /// `traffic_blocked` of session.snapshot: outside the tunnel, the kill
    /// switch blocks traffic under either mode (the system's drop, or the
    /// standby's claimed default routes), even when the mode is not the one
    /// its protection requires.
    static func blocksTraffic(
        tunnelled: Bool,
        killSwitch: Bool,
        includeAllNetworks: Bool,
        enforceRoutes: Bool
    ) -> Bool {
        !tunnelled && killSwitch && (includeAllNetworks || enforceRoutes)
    }
}

// MARK: Restore policy

/// How the provider's last session ended (session-end.json in the
/// extension's container, beside the restore record; no secret).
struct SessionEnd: Codable, Equatable {
    enum State: String, Codable {
        /// A session runs, or ended without stopTunnel (crash, power loss).
        case running
        /// stopTunnel ran: `stop`, during the boot session `boot`.
        case stopped
        /// Turned off by the user or configuration gone: only the
        /// application starts a session again.
        case released
    }

    var state: State
    var stop: StopKind?
    var boot: String?
}

/// NEProviderStopReason as the restore policy groups it.
enum StopKind: String, Codable {
    /// .userInitiated: System Settings, the VPN menu, scutil, the
    /// application's stop, and also a shutdown or a restart.
    case user
    /// .userLogout, .userSwitch (also a restart of a domain-joined Mac).
    case session
    /// .configurationDisabled, .configurationRemoved.
    case configuration
    case other

    init(_ reason: NEProviderStopReason) {
        switch reason {
        case .userInitiated: self = .user
        case .userLogout, .userSwitch: self = .session
        case .configurationDisabled, .configurationRemoved: self = .configuration
        default: self = .other
        }
    }
}

/// What a session start without a request (on demand, System Settings, the
/// VPN menu, scutil) does.
enum OnDemandStart: Equatable {
    /// startTunnel fails with this TunnelError code; nothing is blocked.
    case refuse(String)
    /// Blocking standby; the application connects.
    case standby
    /// Blocking standby, then the restore record.
    case replay
}

/// Off means off: a stop made outside the application is an explicit
/// Disconnect, while a restart, a shutdown, a logout, a user switch, a crash
/// or a power loss keeps the protection and its restore record. macOS
/// reports a restart and a System Settings stop with the same reason, so a
/// user stop releases only when the next start comes in the same boot
/// session.
enum RestorePolicy {
    /// After a release.
    static let stoppedOutsideApp = "stopped_outside_app"
    /// Without the kill switch, only the application starts a session.
    static let startRequiresApp = "start_requires_app"

    /// `released` is the application's marker in providerConfiguration
    /// (TunnelIPC.configurationReleasedKey).
    static func onDemandStart(
        previous: SessionEnd?,
        boot: String?,
        released: Bool,
        killSwitch: Bool,
        hasRecord: Bool
    ) -> OnDemandStart {
        if released || releasedByUser(previous, boot: boot) { return .refuse(stoppedOutsideApp) }
        // Nothing to restore without the kill switch, and an empty plan
        // would show Connected over clear traffic.
        guard killSwitch else { return .refuse(startRequiresApp) }
        return hasRecord ? .replay : .standby
    }

    /// A release, or a user stop in this boot session. An unknown boot
    /// session restores (fails closed).
    static func releasedByUser(_ previous: SessionEnd?, boot: String?) -> Bool {
        guard let previous = previous else { return false }
        switch previous.state {
        case .released:
            return true
        case .running:
            return false
        case .stopped:
            guard previous.stop == .user, let then = previous.boot, let now = boot else { return false }
            return then == now
        }
    }

    /// Stops that release the protection at once.
    static func releasesAtStop(_ kind: StopKind) -> Bool {
        kind == .configuration
    }

    /// What a stop records. A disabled or removed configuration, the
    /// application's marker or an earlier release of the session (its
    /// Disconnect) release; any other stop keeps its kind and boot session
    /// for the next start to decide.
    static func sessionEnd(
        stoppedBy kind: StopKind,
        released: Bool,
        previous: SessionEnd?,
        boot: String?
    ) -> SessionEnd {
        if released || releasesAtStop(kind) || previous?.state == .released {
            return SessionEnd(state: .released, stop: kind, boot: boot)
        }
        return SessionEnd(state: .stopped, stop: kind, boot: boot)
    }
}

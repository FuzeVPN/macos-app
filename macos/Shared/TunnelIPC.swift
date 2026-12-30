// SPDX-License-Identifier: MPL-2.0
//
// Messages exchanged between the FuzeVPN application and its packet tunnel
// system extension. Compiled into both targets: this file is the single
// definition of the wire format and of the words of the native trace.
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
// (never by Dart) in `secret`. Secrets are never logged. The extension clears
// its own byte buffers after use, but not the message nor the strings decoded
// from it, which Swift cannot clear.

import CryptoKit
import Darwin
import Foundation
import NetworkExtension

enum TunnelIPC {
    static let version = 1
    /// Key of the JSON request in the start options of the tunnel session.
    static let startOptionKey = "fuzevpn.request"
    /// There is no live generation before startTunnel. Match the user of
    /// these start options and the request's epoch to the saved manager.
    static let startUserKey = "fuzevpn.user"
    /// Start option beside the request: `true` when the application, without
    /// the user, resumes a session that ended without it. The extension then
    /// refuses a start that would undo a stop made outside the application
    /// (RestorePolicy.refusesResume).
    static let startResumeKey = "fuzevpn.resume"
    /// Upper bound of a request or reply, in bytes, in both directions.
    static let maximumMessageBytes = 64 * 1024
    /// Resolvers of an AmneziaWG profile, the limit of the engine and of the
    /// Dart validation too.
    static let maximumAmneziaWgResolvers = 8
    // The attempts, final routes, a possible return to standby and margin
    // for stopping the engines, saving the record and delivering the reply.
    static let wireGuardAttemptsMs: UInt64 = 65_000
    static let wireGuardSettingsMs: UInt64 = 20_000
    static let wireGuardReplyMs = wireGuardAttemptsMs + 2 * wireGuardSettingsMs + 10_000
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
    /// Disconnect, uninstall, a first start that failed), saved with
    /// on-demand off. A start of the extension without the application is
    /// then refused; the next prepare or connect saves a new
    /// providerConfiguration without it.
    static let configurationReleasedKey = "released"
    /// An interrupted release may only resume on the activation it targeted.
    static let configurationReleasedGenerationKey = "releasedGeneration"
    /// The provider may still see this epoch if Runner exited after saving
    /// its release and before sending the corresponding stop.
    static let configurationReleasedEpochKey = "releasedEpoch"
    /// The macOS account (its uid, as text) whose application last prepared
    /// or connected: every account of the Mac sees this one configuration
    /// (AutomaticResume). Missing in one saved by an earlier version.
    static let configurationUserKey = "user"
    /// Renewed, as a new UUID, when the application gives up what the
    /// extension may keep without it: by a release, and by the removal of an
    /// identity that the extension was not told of, since no session ran.
    /// Every request carries the epoch saved when it was made
    /// (TunnelRequest.epoch), and a restore record or a start of an earlier
    /// one is not used any more (RestorePolicy.isCurrent, isAbandoned).
    static let configurationEpochKey = "epoch"
    /// Optional transaction identifier inside the connect secret. Only a
    /// local Keychain commit for this identifier can publish that record.
    static let restoreTransaction = "restoreTransaction"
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

    /// Only the engine running now may return counters. A restore can
    /// belong to another family than the most recent prepare.
    func reportsTraffic(for method: String, phase: TunnelPhase, running: Bool) -> Bool {
        guard phase == .tunnel, running else { return false }
        return isWireGuardFamily && method == TunnelMethod.wireguard("trafficStatistics") ||
            self == .openvpn && method == TunnelMethod.openvpn("trafficStatistics")
    }

    /// Both channels may release an unowned standby. Neither can stop the
    /// other family's engine, or discard the record it is about to commit.
    func isOtherFamilyStop(_ method: String) -> Bool {
        switch method {
        case "wireguard.disconnect", "wireguard.suspendForMigration": return self == .openvpn
        case "openvpn.disconnect", "openvpn.suspendForMigration": return isWireGuardFamily
        default: return false
        }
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
    /// Ask whether the exact timed-out request owns a live tunnel.
    static let sessionWireGuardResult = "session.wireGuardResult"
    static let sessionSnapshot = "session.snapshot"   // diagnostics snapshot
    static let sessionTrace = "session.trace"         // native local trace
    // The application stops the session next, to start it again with other
    // settings: that stop is not the user's (RestorePolicy.stopKind).
    static let sessionRestarting = "session.restarting"
    // The application renewed the Stealth access of the running tunnel: the
    // restore record follows (RestorePolicy.renewStealth). Unlike the others,
    // served on the work queue, in turn with the connections.
    static let sessionRenewStealth = "session.renewStealth"
    static let sessionCommitRestore = "session.commitRestore"

    static let wireguardPrefix = "wireguard."
    static let openvpnPrefix = "openvpn."

    static func wireguard(_ name: String) -> String { wireguardPrefix + name }
    static func openvpn(_ name: String) -> String { openvpnPrefix + name }

    static func usesWireGuardDeadline(_ method: String) -> Bool {
        switch method {
        case "wireguard.connect", "wireguard.connectAmneziaWg", "wireguard.connectStealth", "wireguard.reconnect":
            return true
        default: return false
        }
    }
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

    /// Integer value; a floating-point number is not an integer here. JSON
    /// writes 1280.0 as 1280: what must tell them apart does so before the
    /// message is encoded, as the application does with Dart's arguments.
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

/// A connection, suspension or key change sent to a running provider acts
/// only on this user's session. Unlike a saved epoch, the generation also
/// changes on a successful handover within the same running extension.
struct SessionMutation: Codable, Equatable {
    let user: String
    let generation: String

    /// Settings can be reused by a new connection, while a running engine
    /// can replace its routes without a handover. Both events invalidate
    /// consent based on the displayed session. Two compact UUIDs fit the
    /// existing 64-character channel limit and carry no desktop identifier.
    static func displayedGeneration(plan: UUID, live: SessionMutation?) -> String {
        guard let live = live, let activation = UUID(uuidString: live.generation) else {
            return plan.uuidString
        }
        return (plan.uuidString + activation.uuidString).replacingOccurrences(of: "-", with: "")
    }

    /// Sent before a Disconnect, in the name of the saved user. The session
    /// may have kept another one: during a takeover, on-demand can start it
    /// after the stop and before the save that names the new user
    /// (TunnelController.restartSession). It only has to be known here:
    /// `refusal` compares the saved user, the epoch and the generation.
    static func probeRefusal(expectedUser: String?, live: SessionMutation?) -> TunnelError? {
        guard expectedUser != nil else { return nil }
        guard let live = live, !live.user.isEmpty, !live.generation.isEmpty else {
            return TunnelError("runtime_status_unavailable")
        }
        return nil
    }

    /// Only a stable, known live owner can identify the desktop to which
    /// measured traffic belongs. The reply never includes a user identifier.
    static func otherDesktop(_ requester: String?, before: SessionMutation?, after: SessionMutation?) -> Bool? {
        guard let requester = requester, !requester.isEmpty, let before = before,
              !before.user.isEmpty, !before.generation.isEmpty, before == after else { return nil }
        return requester != before.user
    }

    /// The provider uses the same sets to start a session, arm cancellation
    /// and interrupt recovery. A newly supported connect cannot silently
    /// bypass the ownership check.
    static let prepareMethods: Set<String> = [
        "wireguard.prepareConnection", "wireguard.prepareAmneziaWgConnection", "openvpn.prepareConnection",
    ]
    static let connectMethods: Set<String> = [
        "wireguard.connect", "wireguard.reconnect", "wireguard.connectAmneziaWg",
        "wireguard.connectStealth", "openvpn.importAndConnect", "openvpn.reconnect",
    ]

    static func protects(_ method: String, automaticRestart: Bool = false) -> Bool {
        switch method {
        case TunnelMethod.sessionRestarting:
            // Only a deliberate change of desktop may announce a restart
            // to a foreign provider. A resume carries its usual mutation.
            return automaticRestart
        case "wireguard.suspendForMigration", "openvpn.suspendForMigration",
             "wireguard.resetIdentity", "wireguard.recreateIdentityForAccount",
             "wireguard.resetAmneziaWgIdentity", "openvpn.deleteProfile", TunnelMethod.sessionRenewStealth:
            return true
        default:
            // Explicit Disconnect remains available to every user. A manual
            // takeover replaces the NE session before preparing or connecting.
            return prepareMethods.contains(method) || connectMethods.contains(method)
        }
    }

    static let releases: Set<String> = ["wireguard.disconnect", "openvpn.disconnect"]

    static func protects(_ request: TunnelRequest) -> Bool {
        protects(request.method, automaticRestart: request.mutation != nil) ||
            (request.mutation != nil && releases.contains(request.method))
    }

    static func matchesStart(_ request: TunnelRequest, user: String?, saved: [String: Any]?) -> Bool {
        guard let user = user, !user.isEmpty, let saved = saved else { return false }
        return user == saved[TunnelIPC.configurationUserKey] as? String &&
            request.epoch == saved[TunnelIPC.configurationEpochKey] as? String &&
            saved[TunnelIPC.configurationReleasedKey] as? Bool != true
    }

    static func refusal(
        _ request: TunnelRequest, live: SessionMutation?, saved: [String: Any]?, plan: UUID? = nil
    ) -> TunnelError? {
        guard protects(request) else { return nil }
        guard let target = request.mutation, let live = live, !live.user.isEmpty,
              let saved = saved, let user = saved[TunnelIPC.configurationUserKey] as? String else {
            return TunnelError("runtime_status_unavailable")
        }
        // A reconnect can carry a WireGuard identity and an AmneziaWG
        // profile together. Neither may name a different desktop.
        let bindings = [request.secret?["binding"], request.secret?["amneziaWgProfile"]?["binding"]]
        // A release may end a session that kept another user (probeRefusal).
        guard target.user == live.user || releases.contains(request.method), target.user == user,
              bindings.compactMap({ $0 }).allSatisfy({ $0["user"]?.stringValue == user }) else {
            return TunnelError("runtime_owned_by_another_user")
        }
        guard !target.generation.isEmpty, target.generation == live.generation else {
            return TunnelError("connection_cancelled")
        }
        let epoch = saved[TunnelIPC.configurationEpochKey] as? String
        if releases.contains(request.method) {
            // Runner saves the release before the stop. The provider may
            // still see the previous epoch or already see that exact save.
            guard request.epoch == epoch || request.args?["previousEpoch"] == (epoch.map(JSONValue.string) ?? .null) else {
                return TunnelError("connection_cancelled")
            }
            if let expected = request.args?["expectedSessionGeneration"] {
                guard let plan = plan, expected.stringValue == displayedGeneration(plan: plan, live: live) else {
                    return TunnelError("connection_cancelled")
                }
            }
            return nil
        }
        guard request.epoch == epoch,
              saved[TunnelIPC.configurationReleasedKey] as? Bool != true else {
            return TunnelError("connection_cancelled")
        }
        return nil
    }
}

/// Request envelope:
/// `{"v":1,"id":"…","method":"…","args":{…},"secret":{…},"epoch":"…"}`.
struct TunnelRequest: Codable {
    var v: Int = TunnelIPC.version
    var id: String
    var method: String
    var args: JSONValue?
    var secret: JSONValue?
    /// See TunnelIPC.configurationEpochKey; nil when none was saved.
    var epoch: String?
    /// Only for SessionMutation.protects. Never part of a restore record.
    var mutation: SessionMutation?
    /// Absolute monotonic reply deadline on this boot. Only for a WireGuard
    /// family connect or reconnect over IPC. Never part of a restore record.
    var wireGuardDeadlineMs: UInt64?

    init(method: String, args: JSONValue? = nil, secret: JSONValue? = nil, epoch: String? = nil) {
        self.id = UUID().uuidString
        self.method = method
        self.args = args
        self.secret = secret
        self.epoch = epoch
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
        "openvpn_auth_failed": 30,
        "openvpn_client_halted": 31,
        "openvpn_profile_crypto_failed": 32,
        // Refusals of a start without the user (RestorePolicy): read back by
        // TunnelController with fetchLastDisconnectError, never sent to Dart
        // (OnDemandRule.afterFailedStart).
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
    /// Assigned by the provider when a prepare or connection succeeds.
    /// Kept separate from the result passed through to Dart.
    var mutationGeneration: String?

    static func success(
        _ id: String, _ result: JSONValue = .null, mutationGeneration: String? = nil
    ) -> TunnelReply {
        TunnelReply(id: id, ok: true, result: result, error: nil, mutationGeneration: mutationGeneration)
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
    /// Included split-tunnel ranges are of a family that the running tunnel
    /// does not carry, as its connect reply said: it takes their traffic and
    /// drops it. nil while none runs.
    var splitTunnelRangesUnrouted: Bool?
    /// The caller echoes this only for destructive maintenance requests.
    var mutationGeneration: String? = nil
    /// Opaque identifier of the active connection and settings attempt.
    /// It changes on handover and before applying a replacement or retry.
    var sessionGeneration: String? = nil
    /// Absent for older providers and until the current plan is acknowledged.
    var appliedProtection: TunnelAppliedProtection? = nil
}

/// Non-identifying summary of the routes the system accepted. No domain,
/// address, network or account identifier crosses the channel.
struct TunnelAppliedProtection: Codable, Equatable {
    let splitMode: String
    let hasRouteExceptions: Bool
    let killSwitchVerified: Bool

    func blocksTraffic(phase: TunnelPhase) -> Bool {
        phase == .standby && killSwitchVerified && !hasRouteExceptions
    }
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

    /// Configuration check only. The session snapshot also requires a
    /// matching acknowledgement of this phase's settings (PlanInForce).
    static func holdsKillSwitch(
        killSwitch: Bool,
        splitActive: Bool,
        includeAllNetworks: Bool,
        enforceRoutes: Bool
    ) -> Bool {
        killSwitch && TunnelRoutingMode(killSwitch: killSwitch, splitActive: splitActive)
            .matches(includeAllNetworks: includeAllNetworks, enforceRoutes: enforceRoutes)
    }

    /// Whether these configuration flags can cause traffic to be dropped.
    /// They cannot establish a full block: the provider must check both
    /// the acknowledged plan and its effective exceptions.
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
    /// When a session was stopped, in milliseconds of the time awake since
    /// the Mac started.
    var atMs: UInt64?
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
    /// startTunnel fails with this TunnelError code, and the extension
    /// applies no settings.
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
/// session, and for good only once no restart can explain it.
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

    /// Whether a start that the application makes to resume a session by
    /// itself (TunnelIPC.startResumeKey) is refused. The application asks
    /// only after an end that it did not cause: a stop of the user recorded
    /// here was then made outside it, which it may not have been told.
    static func refusesResume(previous: SessionEnd?, boot: String?, released: Bool) -> Bool {
        released || releasedByUser(previous, boot: boot)
    }

    /// Whether a start with a request is one that the application gave up.
    /// macOS may make a start again by itself, with the options of the
    /// first one, once a network is back: long after the window reported the
    /// failure, or after the Disconnect that followed. Both saved a release
    /// with a new epoch. The application's own starts carry the saved one,
    /// and a configuration that this process does not see yet refuses none
    /// of them: it is released with their epoch, or not released.
    static func isAbandoned(_ request: TunnelRequest, epoch: String?, released: Bool) -> Bool {
        released && request.epoch != epoch
    }

    /// Whether the restore record `record` may still be used: the
    /// application neither released its connection nor removed its identity
    /// while no session ran.
    static func isCurrent(_ record: TunnelRequest, epoch: String?) -> Bool {
        record.epoch == epoch
    }

    /// A restart or a shutdown ends the Mac well before this time after it
    /// stopped the session, in milliseconds.
    static let restartDurationMs: UInt64 = 300_000

    /// Whether a refused start (or a stop left alone) is a release that
    /// outlives a restart. A user stop of this boot session may be that of
    /// a restart in progress: macOS may still start the session on demand
    /// before the Mac goes down, and the next boot must find the kill switch
    /// and the restore record. Until it is older than any restart, it only
    /// refuses. `released` is the application's marker.
    static func isFinalRelease(_ previous: SessionEnd?, boot: String?, released: Bool, nowMs: UInt64) -> Bool {
        if released { return true }
        guard let previous = previous, releasedByUser(previous, boot: boot) else { return false }
        guard previous.state == .stopped else { return true }
        guard let stoppedAt = previous.atMs, nowMs >= stoppedAt else { return false }
        return nowMs - stoppedAt >= restartDurationMs
    }

    /// A stop that the application announced (TunnelMethod.sessionRestarting)
    /// comes within this time, in milliseconds.
    static let restartWindowMs: UInt64 = 10_000

    /// Whether a stop is the application's, which starts the session again:
    /// it announced one this long ago (nil: it did not).
    static func isRestart(announcedMsAgo: UInt64?) -> Bool {
        guard let elapsed = announcedMsAgo else { return false }
        return elapsed < restartWindowMs
    }

    /// What a stop counts as. macOS gives the application's own stop the same
    /// reason as the user's, but one made to restart the session releases
    /// nothing.
    static func stopKind(_ reason: NEProviderStopReason, restart: Bool) -> StopKind {
        let kind = StopKind(reason)
        return restart && kind == .user ? .other : kind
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
        boot: String?,
        nowMs: UInt64? = nil
    ) -> SessionEnd {
        if released || releasesAtStop(kind) || previous?.state == .released {
            return SessionEnd(state: .released, stop: kind, boot: boot)
        }
        return SessionEnd(state: .stopped, stop: kind, boot: boot, atMs: nowMs)
    }

    // MARK: Recovery of a running session

    /// What the provider does when a recovery is due in standby.
    /// `replayPending`: nothing took the recovery over since the session
    /// started without the application or its engine stopped by itself.
    /// Otherwise the application drives it for as long as it asks anything:
    /// one that quit, or was closed, during its own attempts would leave the
    /// Mac blocked until it is opened again. Without the kill switch, it
    /// would leave a session that protects no IPv4 traffic and that macOS
    /// shows connected.
    static func recoveryStep(
        killSwitch: Bool,
        hasRecord: Bool,
        replayPending: Bool,
        requestWaiting: Bool,
        applicationSilentForMs silence: UInt64
    ) -> RecoveryStep {
        if killSwitch && !hasRecord { return .wait }
        let limit = RecoverySchedule.applicationSilenceMs
        if requestWaiting { return .leaveToApplication(againAfterMs: limit) }
        if silence >= limit { return killSwitch ? .replay : .endSession }
        if killSwitch && replayPending { return .replay }
        return .leaveToApplication(againAfterMs: limit - silence)
    }

    /// Owner of the session that the connect request `method` brings up;
    /// nil when no restore record holds it.
    static func owner(ofRecord method: String) -> TunnelOwner? {
        switch method {
        case TunnelMethod.wireguard("connect"): return .wireguard
        case TunnelMethod.wireguard("connectStealth"): return .stealth
        case TunnelMethod.wireguard("connectAmneziaWg"): return .amneziawg
        case TunnelMethod.openvpn("importAndConnect"): return .openvpn
        default: return nil
        }
    }

    /// Whether the request `method` ends the connection that the restore
    /// record `record` (a connect request) holds: a Disconnect, or the
    /// removal of the identity it connects with. The identities of the other
    /// protocols do not matter to it, and an engine stopped before a change
    /// of server leaves the last connection that worked.
    static func clearsRecord(_ method: String, of record: String) -> Bool {
        let connection = owner(ofRecord: record)
        switch method {
        case TunnelMethod.wireguard("disconnect"), TunnelMethod.openvpn("disconnect"):
            return true
        case TunnelMethod.wireguard("resetIdentity"), TunnelMethod.wireguard("recreateIdentityForAccount"):
            return connection == .wireguard || connection == .stealth
        case TunnelMethod.wireguard("resetAmneziaWgIdentity"):
            return connection == .amneziawg
        case TunnelMethod.openvpn("deleteProfile"):
            return connection == .openvpn
        default:
            return false
        }
    }

    /// The macOS user and FuzeVPN account are both required. A reconnect
    /// may carry only the saved AmneziaWG profile.
    private static func binding(of request: TunnelRequest) -> JSONValue? {
        request.secret?["binding"] ?? request.secret?["amneziaWgProfile"]?["binding"]
    }

    static func user(of request: TunnelRequest) -> String? {
        binding(of: request)?["user"]?.stringValue
    }

    static func account(of request: TunnelRequest) -> String? {
        binding(of: request)?["account"]?.stringValue
    }

    /// The connect request that a reconnect from the application's saved
    /// AmneziaWG profile amounts to, with the protection of the session: the
    /// restore record it leaves. nil without a complete profile.
    static func amneziaWgRecord(from reconnect: TunnelRequest, protection: [String: JSONValue]) -> TunnelRequest? {
        guard let profile = reconnect.secret?["amneziaWgProfile"],
              let arguments = profile["args"], arguments.objectValue != nil,
              let privateKey = profile["privateKey"], let binding = profile["binding"] else { return nil }
        return replay(
            of: TunnelRequest(
                method: TunnelMethod.wireguard("connectAmneziaWg"),
                args: arguments,
                secret: .object(["privateKey": privateKey, "binding": binding]),
                epoch: reconnect.epoch),
            protection: protection)
    }

    /// `record` with the entry of a newer Stealth access, `renewal`: the
    /// provider would otherwise replay one that the server may no longer
    /// accept. The entry at the same address with the same transport, else
    /// the first one. nil when `record` holds another connection, or already
    /// this entry.
    static func renewStealth(_ record: TunnelRequest, with renewal: TunnelRequest) -> TunnelRequest? {
        guard owner(ofRecord: record.method) == .stealth,
              var arguments = record.args?.objectValue,
              let entries = renewal.args?["entries"]?.arrayValue, let first = entries.first else { return nil }
        for key in ["accountId", "clientPublicKey", "deviceId", "serverPublicKey"] {
            guard let value = renewal.args?[key]?.stringValue,
                  arguments[key]?.stringValue == value else { return nil }
        }
        let used = arguments["stealth"]
        let entry = entries.first { candidate in
            ["address", "port", "type"].allSatisfy { candidate[$0] == used?[$0] }
        } ?? first
        guard entry != used else { return nil }
        arguments["stealth"] = entry
        var renewed = record
        renewed.args = .object(arguments)
        return renewed
    }

    /// `record` with the protection options the session holds now: the user
    /// may have changed them since that connection, and its older ones must
    /// not come back. AmneziaWG has no split tunnel and refuses one.
    static func replay(of record: TunnelRequest, protection: [String: JSONValue]) -> TunnelRequest {
        guard var arguments = record.args?.objectValue else { return record }
        let splits = owner(ofRecord: record.method) != .amneziawg
        for (key, value) in protection where splits || !key.hasPrefix("splitTunnel") {
            arguments[key] = value
        }
        var request = record
        request.args = .object(arguments)
        return request
    }
}

/// See RestorePolicy.recoveryStep.
enum RecoveryStep: Equatable {
    /// Nothing can be replayed: the standby waits for the application.
    case wait
    /// The application recovers the session; to be decided again later.
    case leaveToApplication(againAfterMs: UInt64)
    /// The restore record is replayed.
    case replay
    /// The session has nothing to hold for: it ends.
    case endSession
}

/// Times of the attempts the provider makes by itself to leave a blocking
/// standby, in milliseconds of a clock that stops while the Mac sleeps.
struct RecoverySchedule: Equatable {
    /// Delays after failed attempts; the last one repeats.
    static let retryDelaysMs: [UInt64] = [5_000, 15_000, 30_000, 60_000, 120_000, 300_000]
    /// A network change or a wake starts attempts at least this far apart.
    static let minimumIntervalMs: UInt64 = 5_000
    /// An engine that stops this soon after an attempt began continues its
    /// delays: a server that ends every session is not asked in a loop.
    static let settledMs: UInt64 = 60_000
    /// An application that asked nothing for this long is gone. An open
    /// window reads the state every few seconds, except during its own
    /// connections, whose steps are shorter than this.
    static let applicationSilenceMs: UInt64 = 180_000

    private var failures = 0
    private var lastStartMs: UInt64?

    mutating func attemptStarted(nowMs: UInt64) {
        lastStartMs = nowMs
    }

    mutating func delayAfterFailure() -> UInt64 {
        let delays = RecoverySchedule.retryDelaysMs
        let delay = delays[min(failures, delays.count - 1)]
        failures += 1
        return delay
    }

    /// The delays start over, and the next attempt comes as soon as the
    /// minimum interval allows: the event is never dropped, since nothing
    /// repeats it.
    mutating func delayAfterNetworkChange(nowMs: UInt64) -> UInt64 {
        failures = 0
        guard let last = lastStartMs else { return 0 }
        let elapsed = nowMs &- last
        let interval = RecoverySchedule.minimumIntervalMs
        return elapsed >= interval ? 0 : interval - elapsed
    }

    mutating func delayAfterEngineStop(nowMs: UInt64) -> UInt64 {
        if let last = lastStartMs, nowMs &- last < RecoverySchedule.settledMs { return delayAfterFailure() }
        failures = 0
        return 0
    }
}

// MARK: Native trace

/// A private, boot-relative timestamp on the extension's local trace. A
/// per-tick digest distinguishes simultaneous desktops on this boot without
/// writing a boot UUID or a user ID. The runner strips the entire field.
enum NativeTraceClock {
    private static let boot: String? = {
        var size = 0
        guard sysctlbyname("kern.bootsessionuuid", nil, &size, nil, 0) == 0,
              size > 1, size <= 64 else { return nil }
        var bytes = [UInt8](repeating: 0, count: size)
        guard sysctlbyname("kern.bootsessionuuid", &bytes, &size, nil, 0) == 0 else { return nil }
        return UUID(uuidString: String(decoding: bytes.prefix { $0 != 0 }, as: UTF8.self))?.uuidString
    }()

    static func stamp(_ tick: UInt64, user: String?) -> String? {
        guard let boot = boot, let user = user, let uid = UInt32(user),
              uid != 0, String(uid) == user else { return nil }
        let digest = SHA256.hash(data: Data("\(boot).\(uid).\(tick)".utf8))
            .prefix(12).map { String(format: "%02x", $0) }.joined()
        return "tick=\(tick).\(digest)"
    }

    static func belongs(_ line: ArraySlice<UInt8>, to user: String, after start: UInt64, through end: UInt64) -> Bool {
        let marker = line.dropFirst(25).prefix { $0 != 32 }
        guard marker.count <= 50, marker.starts(with: "tick=".utf8),
              let dot = marker.firstIndex(of: 46),
              let tick = UInt64(String(decoding: marker[..<dot].dropFirst(5), as: UTF8.self)),
              tick > start, tick <= end, let expected = stamp(tick, user: user) else { return false }
        return marker.elementsEqual(expected.utf8)
    }
}

/// The closed vocabulary of the native trace, the only one for its writer in
/// the extension (LocalTrace) and its reader in the application (NativeTrace):
/// lists of words, never character patterns, since even a valid identifier
/// can contain a name. test/native_trace_vocabulary_test.dart walks over
/// every writer and checks that the diagnostic of the application
/// (DiagnosticSupport) accepts the same words.
enum NativeTraceVocabulary {
    static let areas: Set<String> = ["broker", "runtime", "wireguard", "openvpn"]

    /// Old traces survive application upgrades and changes of desktop.
    /// The writer cannot attribute historical counters to the current user.
    static func withoutTrafficCounters(_ text: String) -> String {
        text.replacingOccurrences(of: #" (?:tx|rx)_bytes=[^ \r\n]*"#, with: "", options: .regularExpression)
    }

    /// Steps of a request and of the session (Windows WriteSafeStage).
    static let brokerStages: Set<String> = [
        "broker_ready", "client_connected", "request_read", "client_authenticated",
        "request_decoded", "wireguard_dispatch", "wireguard_complete", "openvpn_dispatch",
        "openvpn_complete", "response_acknowledged", "shutdown_pending",
        "shutdown_unconfirmed", "shutdown_complete",
    ]

    /// The last three are those of the extension alone: a start without the
    /// application that it refused, a connection that it restores by itself,
    /// blocking settings that macOS did not apply.
    static let brokerEvents: Set<String> = brokerStages.union([
        "service_install_failed", "connection_failed", "request_write_failed",
        "response_unavailable", "response_ack_failed",
        "start_refused", "restore_started", "standby_failed",
    ])

    static let runtimeEvents: Set<String> = ["runtime_detection_failed", "runtime_status_unavailable"]

    /// Events of both engines, beside those of their operations.
    static let engineEvents: Set<String> = [
        "native_error", "connection_attempt_snapshot", "engine_stopped", "domain_routes_failed",
    ]

    /// Operations recorded as <operation>_started, _succeeded or _failed.
    static let engineOperations: Set<String> = [
        "connect", "connectStealth", "connectAmneziaWg", "importAndConnect", "reconnect",
        "prepareConnection", "prepareAmneziaWgConnection", "disconnect", "suspendForMigration",
        "prepareIdentityForAccount", "recreateIdentityForAccount", "resetIdentity",
        "resetAmneziaWgIdentity", "deleteProfile",
    ]
    static let operationStates: Set<String> = ["started", "succeeded", "failed"]

    static let failureCodes: Set<String> = [
        "none", "other", "unknown_error",
        "runtime_unavailable", "runtime_status_unavailable", "runtime_detection_failed",
        "key_unavailable", "storage_failure", "storage_error", "permission_denied",
        "invalid_configuration", "invalid_request", "tunnel_failure", "tunnel_handshake_timeout",
        "endpoint_resolution_failed", "api_bootstrap_unavailable", "openvpn_signer_unavailable",
        "maintenance_in_progress", "runtime_owned_by_another_user", "service_configuration_mismatch",
        "service_install_failed", "network_protection_failed", "network_protection_release_failed",
        "tunnel_active", "connection_cancelled", "broker_busy", "broker_unavailable",
        "broker_protocol_error", "wireguard_ipv4_unavailable", "stealth_transport_failed",
        RestorePolicy.stoppedOutsideApp, RestorePolicy.startRequiresApp,
        "certificate_invalid", "openvpn_connection_failed", "openvpn_transport_started",
        "openvpn_adapter_opened", "openvpn_adapter_failed", "openvpn_transport_failed",
        "openvpn_profile_crypto_failed", "openvpn_profile_rejected",
        "openvpn_local_identity_mismatch", "openvpn_local_identity_failed",
        "openvpn_certificate_validation_failed", "openvpn_certificate_expired",
        "openvpn_tls_handshake_failed", "openvpn_auth_failed", "openvpn_client_halted",
        "openvpn_client_config_failed",
        "openvpn_dns_configuration_failed", "openvpn_network_configuration_failed",
        "openvpn_dco_profile_incompatible", "openvpn_no_server_response", "openvpn_core_stalled",
        "openvpn_stop_timeout", "openvpn_cleanup_failed",
    ]

    /// How far a connection attempt went (connection_attempt_snapshot).
    static let attemptStages: Set<String> = [
        "starting", "adapter_open", "peer_ready", "packet_received", "tls_active",
        "assign_ip", "add_routes", "connected",
    ]

    /// Step of a failure (the `stage` detail of a TunnelError).
    static let failureStages: Set<String> = [
        "network_settings", "split_domains", "unknown_method",
        "server_authorization", "not_built", "openvpn_native_exception", "relay", "resolution",
        "profile_create", "adapter_create", "adapter_pending", "addresses_apply", "routes_apply",
        "tunnel_start", "handshake", "network_check", "postconditions",
    ]

    static func isEvent(area: String, _ event: String) -> Bool {
        switch area {
        case "broker": return brokerEvents.contains(event)
        case "runtime": return runtimeEvents.contains(event)
        case "wireguard", "openvpn":
            if engineEvents.contains(event) || (area == "openvpn" && event == "cleanup_snapshot") { return true }
            guard let mark = event.lastIndex(of: "_") else { return false }
            return engineOperations.contains(String(event[..<mark])) &&
                operationStates.contains(String(event[event.index(after: mark)...]))
        default: return false
        }
    }

    static func isStage(_ stage: String) -> Bool {
        attemptStages.contains(stage) || failureStages.contains(stage)
    }

    /// The word of a failure code: a code outside the vocabulary costs its
    /// name, never the event. The reports call the server's verdict on the
    /// client certificate `certificate_invalid` (Windows OpenVpnDiagnosticCode).
    static func code(_ code: String) -> String {
        if code == "openvpn_client_certificate_rejected" { return "certificate_invalid" }
        return failureCodes.contains(code) ? code : "unknown_error"
    }
}

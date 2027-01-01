// SPDX-License-Identifier: MPL-2.0
//
// The application's side of the single packet tunnel session: the one
// NETunnelProviderManager ("FuzeVPN"), the protection settings saved in it,
// the session start with its first request, provider messages, status
// observation and the explicit release of the protection.
//
// Windows equivalent: the GUI side of the privileged broker (named pipe,
// broker start, runtime-absent policy). The serial operation queue below
// plays the role of the broker's request serialization (at most 64 queued
// requests, then `broker_busy`); status reads and `cancelConnect` never wait
// behind it.
//
// Protection mapping (DESIGN §2.5, wireguard-channel §14.4):
//   * kill switch: an on-demand Connect rule, enabled once the first session
//     runs, left on by every later start and restart (OnDemandRule) and
//     disabled (and saved) before every explicit stop, with
//     includeAllNetworks when no split policy is active, else enforceRoutes
//     and the extension's blocking standby (TunnelRoutingMode: excluded
//     routes are ignored under includeAllNetworks);
//   * without kill switch: enforceRoutes; a failed connect ends the session,
//     also with IPv4 only (G-8);
//   * LAN option: fixed local-prefix exclusions applied by the extension,
//     never excludeLocalNetworks (see SessionPlan).
//
// A stop made outside the application (System Settings, the VPN menu,
// scutil, Remove Configuration, another VPN configuration enabled) is an
// explicit Disconnect: it is latched from definitive signals only
// (ExternalStop), reported as `stoppedOutsideApp` by
// networkProtectionStatus, and on-demand goes off.
//
// A Disconnect needs this process until the session has ended. When the
// application ended before that (a crash, a logout, a forced quit), the
// release marker is already saved: the next launch finishes the Disconnect
// instead of resuming the session.
//
// Threading: every member is used on the main queue, except
// `isSessionRunning`, `stoppedOutsideApp`, `send` and `uninstall`, which may
// be used from any thread. Completions run on the main queue.

import Foundation
import NetworkExtension
import os

// MARK: - Families, attempts and plans

/// Engine family of a channel.
enum TunnelFamily: String {
    case wireguard
    case openvpn

    func method(_ name: String) -> String {
        switch self {
        case .wireguard: return TunnelMethod.wireguard(name)
        case .openvpn: return TunnelMethod.openvpn(name)
        }
    }

    /// Owners whose protection this family's channel reports. A session
    /// without a declared owner is reported by the WireGuard channel, the
    /// default protection owner on Windows.
    func reports(_ owner: TunnelOwner) -> Bool {
        switch self {
        case .wireguard: return owner.isWireGuardFamily || owner == .none
        case .openvpn: return owner == .openvpn
        }
    }

    /// Owners an implicit, family-specific disconnect can release.
    func releases(_ owner: TunnelOwner) -> Bool {
        reports(owner) || owner == .none
    }

    static func of(_ owner: TunnelOwner) -> TunnelFamily {
        owner == .openvpn ? .openvpn : .wireguard
    }
}

/// Protect the meaning of a disconnect across the channel. A malformed
/// restriction must never become the unrestricted Disconnect of an old client.
struct DisconnectScope {
    let onlyCurrentUser: Bool
    let sharedSession: Bool
    let expectedSessionGeneration: String?

    init?(_ value: JSONValue) {
        guard value == .null || value.objectValue != nil else { return nil }
        for key in ["onlyCurrentUser", "sharedSession"] {
            if let flag = value[key], flag.boolValue == nil { return nil }
        }
        onlyCurrentUser = value["onlyCurrentUser"]?.boolValue ?? false
        sharedSession = value["sharedSession"]?.boolValue ?? false
        if let expected = value["expectedSessionGeneration"] {
            guard let token = expected.stringValue, !token.isEmpty, token.utf8.count <= 64 else { return nil }
            expectedSessionGeneration = token
        } else {
            expectedSessionGeneration = nil
        }
    }
}

/// A prepare or connect-class call that `cancelConnect` can interrupt.
/// Main queue only.
final class ConnectAttempt {
    let family: TunnelFamily
    private(set) var isCancelled = false
    /// The request is being handled by the provider: cancelling it goes
    /// through the provider's own token (`<family>.cancelConnect`).
    private(set) var providerRequestID: String?

    func beginProviderRequest() -> String {
        let id = UUID().uuidString
        providerRequestID = id
        return id
    }

    func endProviderRequest() { providerRequestID = nil }

    private var handlers: [(UUID, () -> Void)] = []
    /// Granted only after admission to a particular running session.
    fileprivate var cleanup: SessionIdentity?
    /// The preflight generation until the engine accepts this request.
    /// A successful reply replaces it with the activation's own receipt.
    fileprivate var cleanupGeneration: String?

    init(family: TunnelFamily) {
        self.family = family
    }

    /// Runs `handler` when the attempt is cancelled locally (immediately if
    /// it already was).
    func onCancel(id: UUID = UUID(), _ handler: @escaping () -> Void) {
        if isCancelled { handler() } else { handlers.append((id, handler)) }
    }

    func removeHandler(_ id: UUID) {
        handlers.removeAll { $0.0 == id }
    }

    func finish() {
        handlers.removeAll()
        cleanup = nil
        cleanupGeneration = nil
    }

    func cancel() {
        guard !isCancelled else { return }
        isCancelled = true
        let pending = handlers
        handlers = []
        pending.forEach { $0.1() }
    }
}

/// A step that only macOS ends (the system extension, which it may be
/// replacing) and that a cancelled attempt leaves at once, so that a queued
/// Disconnect starts. The step goes on without it. Main queue only.
enum CancellableStep {
    static func run(
        _ attempt: ConnectAttempt,
        _ step: (_ done: @escaping (TunnelError?) -> Void) -> Void,
        completion: @escaping (TunnelError?) -> Void
    ) {
        let id = UUID()
        var pending: ((TunnelError?) -> Void)? = completion
        let finish: (TunnelError?) -> Void = { [weak attempt] error in
            guard let callback = pending else { return }
            pending = nil
            attempt?.removeHandler(id)
            callback(error)
        }
        attempt.onCancel(id: id) { finish(TunnelError("connection_cancelled")) }
        if pending != nil { step(finish) }
    }
}

/// A step that is worth waiting for, but never longer than `limit`: `next`
/// runs once, after the step or without it. Main queue only.
enum BoundedStep {
    static func run(
        limit: TimeInterval,
        _ step: (_ done: @escaping () -> Void) -> Void,
        then next: @escaping () -> Void
    ) {
        var finished = false
        let finish: () -> Void = {
            guard !finished else { return }
            finished = true
            next()
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + limit, execute: finish)
        step(finish)
    }
}

/// Manager-level settings derived from a request's protection options.
struct SessionPlan {
    var owner: TunnelOwner
    var protection: ProtectionOptions

    /// includeAllNetworks for a kill switch without a split policy,
    /// enforceRoutes otherwise: the extension expresses split tunnelling
    /// through routes (included ranges, or excluded ranges, LAN and domain
    /// addresses), which includeAllNetworks ignores.
    var routing: TunnelRoutingMode {
        TunnelRoutingMode(killSwitch: protection.killSwitch, splitActive: protection.split.isActive)
    }

    var includeAllNetworks: Bool { routing.includeAllNetworks }

    var enforceRoutes: Bool { routing.enforceRoutes }

    /// Always off: Apple's excludeLocalNetworks exempts whatever subnets the
    /// current network announces, which a hostile network can widen
    /// (TunnelCrack LocalNet). The LAN option excludes the fixed Windows
    /// local-prefix list instead (RoutePlanner), honoured under enforceRoutes.
    var excludeLocalNetworks: Bool { false }

    var onDemand: Bool { protection.killSwitch }

    /// Non-secret settings read by the extension for an on-demand start:
    /// {"owner": String, "version": Int, "protection": {killSwitch,
    /// dnsProtection, webRtcProtection, ipv4Only, allowLocalNetwork: Bool,
    /// and, when a split policy is active, the Dart argument keys
    /// splitTunnelMode, splitTunnelRoutes, splitTunnelDomains,
    /// splitTunnelLan}}. The protection map is decoded by the extension with
    /// the same reader as a request's arguments (DecodeProtectionOptions).
    /// Both the application and the provider check "user" before changes
    /// to a running session (AutomaticResume and SessionMutation).
    var providerConfiguration: [String: Any] {
        let settings = protection.settings
        var protectionMap: [String: Any] = [
            "killSwitch": settings.killSwitch,
            "dnsProtection": settings.dnsProtection,
            "webRtcProtection": settings.webRtcProtection,
            "ipv4Only": settings.ipv4Only,
            "allowLocalNetwork": settings.allowLocalNetwork,
        ]
        let split = protection.split
        if split.isActive {
            protectionMap["splitTunnelMode"] = split.mode.rawValue
            protectionMap["splitTunnelRoutes"] = split.prefixes.map { $0.text }
            protectionMap["splitTunnelDomains"] = split.domains
            protectionMap["splitTunnelLan"] = split.allowLan
        }
        return [
            TunnelIPC.configurationOwnerKey: owner.rawValue,
            TunnelIPC.configurationProtectionKey: protectionMap,
            TunnelIPC.configurationVersionKey: TunnelIPC.version,
            TunnelIPC.configurationUserKey: AutomaticResume.currentUser,
        ]
    }

    /// A newly created manager never inherits another manager's records.
    /// An existing configuration predating epochs keeps its legacy binding
    /// only while it belongs to the same macOS user.
    func providerConfiguration(over saved: [String: Any]?) -> [String: Any] {
        var result = providerConfiguration
        if let saved = saved,
           saved[TunnelIPC.configurationUserKey] as? String == AutomaticResume.currentUser,
           SavedEpoch.of(saved) != nil || saved[TunnelIPC.configurationOwnerKey] != nil {
            result[TunnelIPC.configurationEpochKey] = SavedEpoch.of(saved)
        } else {
            result = SavedEpoch.renewed(result)
        }
        return result
    }
}

/// A prepare or connect by the same user keeps an existing generation.
enum SavedEpoch {
    static func of(_ saved: [String: Any]?) -> String? {
        saved?[TunnelIPC.configurationEpochKey] as? String
    }

    static func renewed(_ saved: [String: Any]?) -> [String: Any] {
        var result = saved ?? [:]
        result[TunnelIPC.configurationEpochKey] = UUID().uuidString
        return result
    }

    /// A release: with the marker (TunnelIPC.configurationReleasedKey), what
    /// was started or recorded before it is not used any more.
    static func released(_ saved: [String: Any]?) -> [String: Any] {
        var result = renewed(saved)
        result[TunnelIPC.configurationReleasedKey] = true
        return result
    }
}

/// A connect-class request: the session it needs and the provider message.
struct ConnectRequest {
    var plan: SessionPlan
    /// Prepare-class request used to start the session when none runs. It
    /// never carries a secret (start options are not wiped).
    var prepare: TunnelRequest
    var method: String
    var arguments: JSONValue
    var secret: JSONValue?
}

/// Whether a session that ended, or a start that failed, without a request
/// of this application was a stop made outside it. `error` is
/// fetchLastDisconnectError: the provider's refusal of a start after a
/// release is definitive, wrapped by NetworkExtension or not; any other
/// error is a failure, not a stop. A refusal never brings a session up, so
/// one read when a session that was up ends (`endedRunning`: a crash, an
/// update of the extension) is an earlier refusal returned again, not this
/// stop; on-demand's attempts that follow are read on their own. A session
/// that was up and ended without an error was stopped by the user, unless
/// on-demand restarts it (kill switch): the provider then decides at the
/// restart, and its refusal is what latches, so a missing error never turns
/// protection off.
enum ExternalStop {
    static func latches(error: Error?, endedRunning: Bool, restartsOnDemand: Bool) -> Bool {
        guard let error = error else { return endedRunning && !restartsOnDemand }
        return !endedRunning && TunnelError(systemError: error)?.code == RestorePolicy.stoppedOutsideApp
    }

    /// Whether the last disconnect error, read before an automatic resume
    /// starts a new session (admitNewSession), is the provider's refusal of
    /// a start, as `latches` reads it: one read when a session that was up
    /// ended since the last start seen (an update of the extension, a wake)
    /// is an earlier refusal returned again, which never holds up a resume.
    static func refusesResume(error: Error?, endedRunning: Bool) -> Bool {
        !endedRunning && TunnelError(systemError: error)?.code == RestorePolicy.stoppedOutsideApp
    }

    /// Whether the release of a stop is still to be saved, once no session
    /// runs. The rule must go off whoever saved it: macOS would start the
    /// session again, or could drop traffic without it. With the rule already
    /// off, the marker alone keeps a later start from System Settings, after
    /// a restart of the Mac, from restoring the connection. It is not written
    /// over another account's configuration, whose application may be
    /// connecting with it.
    static func owesRelease(onDemand: Bool, released: Bool, ofAnotherUser: Bool) -> Bool {
        onDemand || !(released || ofAnotherUser)
    }

    /// A Disconnect that the application began (release marker saved) and
    /// did not carry to its end: its session still runs, or blocks.
    static func leavesDisconnectUnfinished(released: Bool, status: NEVPNStatus) -> Bool {
        released && TunnelController.isRunning(status)
    }

    enum Handling: Equatable {
        case latchNow
        /// When the operation ends, unless a session is up again.
        case latchAfterOperation
        case ignore
    }

    /// A stop made outside the application (configuration removed or
    /// disabled, on-demand turned off, the provider's refusal of a start, a
    /// clean stop) seen while `operation` runs (nil: none). The user's
    /// prepare or connect supersedes it. An automatic resume sees it at
    /// once, so that it starts no session over it.
    static func handling(during operation: TunnelOperationKind?) -> Handling {
        switch operation {
        case nil, .automaticResume?: return .latchNow
        case .userRequest?: return .ignore
        case .other?: return .latchAfterOperation
        }
    }
}

/// The sessions of the configuration, as its status notifications tell them.
/// macOS may repeat a notification, or skip one: the status read is always
/// the latest.
struct ObservedSessions {
    /// One read of the status.
    struct Notice {
        /// It ends a session that was up.
        let endedRunning: Bool
        fileprivate let serial: Int
        fileprivate let trustsRefusal: Bool
    }

    /// What fetchLastDisconnectError gave for the end of a session that was
    /// up, when no start was seen since.
    private enum End {
        /// No start nor session was seen yet: what came before the
        /// application opened is not known.
        case unseen
        case none
        case unread
        case clean
        case refusal
    }

    /// The configuration was read once: edges are observed from then on.
    private(set) var isObserving = false
    /// A session came up, and its end was not seen.
    private(set) var isUp = false
    private var end = End.unseen
    private var serial = 0

    @discardableResult
    mutating func note(_ status: NEVPNStatus) -> Notice {
        isObserving = true
        let wasUp = isUp
        switch status {
        case .connected, .reasserting:
            isUp = true
            end = .none
            serial += 1
        case .connecting:
            // The notification of the end may have read this later status.
            isUp = false
            end = .none
            serial += 1
        case .disconnected:
            isUp = false
            if wasUp {
                end = .unread
                serial += 1
            }
        case .invalid:
            isUp = false
        default:
            break
        }
        return Notice(
            endedRunning: status == .disconnected && wasUp, serial: serial, trustsRefusal: trustsRefusal)
    }

    /// Whether a refusal of the provider, read now, answers a start made
    /// since the last session that was up. A refusal never brings a session
    /// up: until one is read after its end was read without any, it may be
    /// an earlier refusal returned again (a crash, an update of the
    /// extension, a repeated notification).
    var trustsRefusal: Bool { !isUp && end != .unread && end != .refusal }

    /// The same for a refusal read because a start of this application
    /// failed, maybe without ever showing: nothing but that failure says that
    /// a start was answered, so one must have been seen, or a clean end.
    var trustsRefusalOfFailedStart: Bool { trustsRefusal && end != .unseen }

    /// The error read for `notice` arrived; `refused`: it is a refusal.
    /// Whether that one counts, as `trustsRefusal`.
    mutating func settle(_ notice: Notice, refused: Bool) -> Bool {
        guard notice.serial == serial else { return notice.trustsRefusal }
        if notice.endedRunning {
            end = refused ? .refusal : .clean
            return false
        }
        return trustsRefusal
    }
}

/// A prepare or connect that the user did not ask for (`automaticResume`),
/// against the VPN configuration, which every macOS account shares: only the
/// user of an account starts again what was turned off without it, or
/// replaces the session of another account.
enum AutomaticResume {
    /// This account, as TunnelIPC.configurationUserKey.
    static let currentUser = String(getuid())

    /// Whether the account saved with the configuration is another one.
    /// Unknown (nil), it counts as this one.
    static func isAnotherUser(_ saved: String?) -> Bool {
        guard let saved = saved else { return false }
        return saved != currentUser
    }

    enum Decision: Equatable {
        case allowed
        /// The VPN was turned off without this application.
        case stopped
        /// Another account's session runs, or blocks.
        case usedByAnotherUser
    }

    /// `running`: a session exists. `resumes`: the application saw one up and
    /// did not cause its end; otherwise nothing is resumed, and a connection
    /// at launch is not held up by an earlier Disconnect, nor by an earlier
    /// session of another account. The rest is the configuration read again:
    /// saved, enabled, with the release marker. Disabled, another VPN
    /// configuration was enabled, which enabling this one would disable.
    static func decide(
        running: Bool,
        anotherUser: Bool,
        resumes: Bool,
        saved: Bool,
        enabled: Bool,
        released: Bool
    ) -> Decision {
        // Preferences can already show a disable while the connection
        // still reports connected or reasserting.
        if saved && !enabled { return .stopped }
        if running { return anotherUser ? .usedByAnotherUser : .allowed }
        guard resumes else { return .allowed }
        return !saved || released || anotherUser ? .stopped : .allowed
    }
}

/// The kill switch's on-demand rule around the application's own starts and
/// stops. While it is on, macOS starts the session again by itself and, with
/// includeAllNetworks, is expected to drop traffic without one (not measured
/// yet: porting-status.md, "Interval without an extension"). Turning it off
/// for a start would open that block, and a failed start would leave it open:
/// a rule that is on stays on, and only a Disconnect, a stop made outside the
/// application or a plan without the kill switch turns it off.
enum OnDemandRule {
    /// Whether the rule stays on during a start of the application. `armed`:
    /// it is on, in an enabled configuration that no Disconnect released.
    /// Otherwise nothing blocks yet, and the rule goes on once the session
    /// runs: a first connection that fails to start leaves no block behind.
    static func staysOn(killSwitch: Bool, armed: Bool) -> Bool {
        killSwitch && armed
    }

    enum AfterFailedStart: Equatable {
        case startAgain
        /// A stop made outside the application: an automatic resume never
        /// undoes it.
        case refuse
        case fail(TunnelError)
    }

    /// Starts of one request, against on-demand starts that come first.
    static let maximumStarts = 3

    /// A start that failed. The provider refuses a start of the application
    /// only when it resumes a session by itself (TunnelIPC.startResumeKey).
    /// Otherwise a refusal answered a start without the application that
    /// came first, or is an earlier one returned again. An automatic resume
    /// takes it for a stop, which turns the rule off, only when it is
    /// `trusted` (ObservedSessions.trustsRefusalOfFailedStart): in doubt, the
    /// start failed and the rule stays on. A refusal code never reaches Dart.
    static func afterFailedStart(
        _ error: TunnelError, automaticResume: Bool, trusted: Bool, starts: Int
    ) -> AfterFailedStart {
        guard error.code == RestorePolicy.stoppedOutsideApp || error.code == RestorePolicy.startRequiresApp else {
            return .fail(error)
        }
        let failed = TunnelError.stage("network_protection_failed", "session_start")
        if automaticResume && error.code == RestorePolicy.stoppedOutsideApp {
            return trusted ? .refuse : .fail(failed)
        }
        return starts < maximumStarts ? .startAgain : .fail(failed)
    }

    /// Whether a start that failed without the rule is given up for good
    /// (TunnelController.retireFailedStart). `resumes`: it brought back a
    /// session that nobody ended. `running`: its session is coming up.
    static func retires(_ error: TunnelError, resumes: Bool, running: Bool) -> Bool {
        !resumes && !(error.code == "connection_cancelled" && running)
    }

    enum AfterFailedEnable: Equatable {
        /// The rule is on: only the reload that follows the save failed.
        case ready
        /// The rule is off: the session would not survive a crash or a
        /// restart of the Mac, so it ends.
        case stopSession
        /// The rule may be on. A stop would then count as the user's
        /// (StopKind) and on-demand's next start would be refused: the
        /// session stays, blocked, and the failure is reported.
        case keepSession
    }

    /// The save that turns the rule on, once a first session runs, failed.
    /// `saved` is the rule read again from the preferences (nil: unreadable).
    static func afterFailedEnable(saved: Bool?, running: Bool) -> AfterFailedEnable {
        switch saved {
        case .some(true): return running ? .ready : .keepSession
        case .some(false): return .stopSession
        case .none: return .keepSession
        }
    }

    /// A kill-switch session is up without its rule: the application ended,
    /// or the start was cancelled, before the rule was saved on. A restart of
    /// the Mac or a crash of the extension would then end the block for good.
    static func isMissing(
        status: NEVPNStatus,
        enabled: Bool,
        onDemand: Bool,
        killSwitch: Bool,
        released: Bool
    ) -> Bool {
        guard status == .connected || status == .reasserting else { return false }
        return killSwitch && enabled && !onDemand && !released
    }

    /// Whether to report all traffic as blocked although no session runs: the
    /// rule is on with includeAllNetworks, under which macOS is expected to
    /// drop it (see above), and a start of this application failed or no
    /// session answered the rule (`unanswered`, UnansweredRule). Under
    /// enforceRoutes only a running session blocks.
    static func blocksWithoutSession(
        startFailed: Bool, unanswered: Bool, armed: Bool, includeAllNetworks: Bool
    ) -> Bool {
        (startFailed || unanswered) && armed && includeAllNetworks
    }

    /// Whether to tell the window, which sees no session, that macOS may
    /// start one by itself with the settings of the last connection: only a
    /// Disconnect prevents it. Not for a rule whose starts are refused after
    /// a stop, nor for that of another account of the Mac.
    static func startsWithoutTheWindow(
        armed: Bool, stopOwed: Bool, stoppedOutsideApp: Bool, ofAnotherUser: Bool
    ) -> Bool {
        armed && !stopOwed && !stoppedOutsideApp && !ofAnotherUser
    }
}

/// An on-demand rule that brings no session up: the extension is not allowed
/// yet, after FuzeVPN was put in the Trash and installed again for example,
/// or fails each time. Nothing else says so when the application starts
/// nothing itself. Main queue only.
struct UnansweredRule {
    /// Longer than a start on demand takes, and than the time the window
    /// leaves it (AppController._onDemandGrace, about 12 s).
    static let settling: TimeInterval = 15

    private var since: TimeInterval?

    /// `waiting`: the rule is on and its session is not up; its attempts,
    /// which connect and end at once, change nothing. `now` is the system
    /// uptime: a Mac asleep does not wait. Returns whether it lasts.
    mutating func note(waiting: Bool, now: TimeInterval) -> Bool {
        guard waiting else {
            since = nil
            return false
        }
        let start = since ?? now
        since = start
        return now - start >= UnansweredRule.settling
    }
}

/// The wait for a session that this application starts. Its status may still
/// read "disconnected" right after the start call. macOS may also end the
/// session at once and bring it back by itself in the same second (seen with
/// includeAllNetworks, on macOS 14.0): the first end is only a failure once
/// it lasts. A second one is, at once: on-demand would try without end.
struct SessionStartWait {
    enum Step: Equatable {
        case pending
        case up
        case failed
    }

    /// How long a session stays down before its start has failed.
    static let settling: TimeInterval = 2

    /// When it was first seen down, unless it left that state since.
    private var downSince: TimeInterval? = 0
    private var ends = 0

    /// `elapsed`: since the start call.
    mutating func step(status: NEVPNStatus, elapsed: TimeInterval) -> Step {
        switch status {
        case .connected, .reasserting:
            return .up
        case .disconnected, .invalid:
            if downSince == nil { ends += 1 }
            let since = downSince ?? elapsed
            downSince = since
            return ends > 1 || elapsed - since >= SessionStartWait.settling ? .failed : .pending
        default:
            downSince = nil
            return .pending
        }
    }
}

/// Whether the connection dates of two managers are those of one session.
/// Every load makes new objects, and Apple does not promise that each of them
/// gives exactly the same date. Checks that always read one object twice
/// compare its dates as is.
private func connectionDatesMatch(_ first: Date?, _ second: Date?) -> Bool {
    guard let first = first, let second = second else { return first == nil && second == nil }
    return abs(first.timeIntervalSince(second)) < 2
}

/// The end of a session that this application stops. With the on-demand rule
/// on, macOS may start the next session before the end is seen: the statuses
/// that follow the stop then belong to that one.
struct SessionStop {
    private let restartsOnDemand: Bool
    private let wasUp: Bool
    private let connectedAt: Date?
    private var ending = false

    /// The session as it is when the stop is asked.
    init(status: NEVPNStatus, connectedAt: Date?, restartsOnDemand: Bool) {
        self.restartsOnDemand = restartsOnDemand
        self.connectedAt = connectedAt
        wasUp = status == .connected || status == .reasserting
    }

    mutating func hasEnded(status: NEVPNStatus, connectedAt: Date?) -> Bool {
        switch status {
        case .invalid, .disconnected:
            return true
        case .disconnecting:
            ending = true
            return false
        case .connecting:
            return restartsOnDemand && (wasUp || ending)
        case .connected, .reasserting:
            return restartsOnDemand && (ending || (wasUp && connectedAt != self.connectedAt))
        @unknown default:
            return false
        }
    }
}

/// One save of the VPN configuration, apart from NetworkExtension.
enum ConfigurationSave {
    enum Outcome {
        case saved
        /// Saved, but not read again: what the preferences hold is not known
        /// for sure.
        case reloadFailed(Error)
        /// Nothing was saved.
        case refused(Error)
    }

    typealias Step = (_ done: @escaping (Error?) -> Void) -> Void

    /// Applies the change, saves and reloads. A stale save can be repeated
    /// only after a successful reload and a fresh admission decision.
    /// `apply` returns what undoes it: after a refusal, memory holds the
    /// saved settings again even when the reload fails too, so that the next
    /// attempt sees what is still to be changed.
    static func run(
        apply: @escaping () -> (() -> Void),
        save: @escaping Step,
        reload: @escaping Step,
        isStale: @escaping (Error) -> Bool,
        retried: Bool = false,
        completion: @escaping (Outcome) -> Void
    ) {
        let undo = apply()
        save { error in
            guard let error = error else {
                reload { reloadError in
                    if let reloadError = reloadError {
                        completion(.reloadFailed(reloadError))
                    } else {
                        completion(.saved)
                    }
                }
                return
            }
            undo()
            reload { reloadError in
                if reloadError == nil && !retried && isStale(error) {
                    ConfigurationSave.run(
                        apply: apply, save: save, reload: reload, isStale: isStale,
                        retried: true, completion: completion
                    )
                } else {
                    completion(.refused(error))
                }
            }
        }
    }
}

/// The steps of an explicit Disconnect.
enum ExplicitDisconnect {
    typealias Step = (_ done: @escaping (TunnelError?) -> Void) -> Void

    /// Whether there is a release to save. Not for a configuration that macOS
    /// never saved, for example because the user refused it: saving it would
    /// ask for the permission again, for a Disconnect.
    static func owesRelease(saved: Bool, onDemand: Bool, released: Bool) -> Bool {
        saved && (onDemand || !released)
    }

    enum AfterSessionCameUp: Equatable {
        /// The session ends, and the release is saved again.
        case finish
        /// Another account of the Mac may have connected since: its session
        /// stays, and the release is given up.
        case giveUp
        case nothing
    }

    /// A session is up although the user disconnected, and asked for none
    /// since, while the release could not be saved (`owed`; `released`: it
    /// was meanwhile). The extension refuses such a start once it was told of
    /// the Disconnect, but one made without a session told it nothing:
    /// on-demand or System Settings then starts the last connection again.
    /// `ofAnotherUser`: another account connected last. Its VPN may be the
    /// very one that the user disconnected (`isTheOneDisconnected`). A
    /// Screen Sharing desktop need not cause a user switch. This decision
    /// only queues a check. The profile and any recorded activation still
    /// have to match when the operation runs.
    static func afterSessionCameUp(
        running: Bool, owed: Bool, released: Bool, ofAnotherUser: Bool, isTheOneDisconnected: Bool
    ) -> AfterSessionCameUp {
        guard running else { return .nothing }
        // The other account's connection would have removed the marker.
        if released { return .finish }
        guard owed else { return .nothing }
        return ofAnotherUser && !isTheOneDisconnected ? .giveUp : .finish
    }

    /// `save` turns the on-demand rule off with the release marker, first, so
    /// that macOS does not start the session again. The stop does not depend
    /// on it: when macOS refuses to save, the session is told to release and
    /// stopped all the same (the extension then refuses on-demand's starts),
    /// and the save is tried again. A rule that is still on is reported,
    /// since macOS may keep blocking; a marker alone is not.
    static func run(
        ruleIsOn: Bool,
        save: @escaping Step,
        stop: @escaping Step,
        completion: @escaping (TunnelError?) -> Void
    ) {
        save { refused in
            stop { notStopped in
                guard refused != nil else {
                    completion(notStopped)
                    return
                }
                save { stillRefused in
                    completion(notStopped ?? (ruleIsOn ? stillRefused : nil))
                }
            }
        }
    }
}

/// A wait counted in the time the Mac is awake, like the polls that drive it:
/// neither sleep nor a change of the clock uses it up.
struct AwakeTimer {
    private let now: () -> TimeInterval
    private let startedAt: TimeInterval

    init(now: @escaping () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }) {
        self.now = now
        startedAt = now()
    }

    var elapsed: TimeInterval { now() - startedAt }
}

/// What runs on the application's operation queue, for the stops made
/// outside the application (ExternalStop.handling).
enum TunnelOperationKind {
    /// Anything else: a reconnect, a disconnect, a provider message.
    case other
    /// A prepare or connect of the user.
    case userRequest
    /// A prepare or connect that resumes the session by itself
    /// (`automaticResume`).
    case automaticResume
}

/// Identity of the session *before* a provider request. A later preferences
/// read must prove that all of it still matches before a deferred stop.
fileprivate struct SessionIdentity: Equatable {
    let user: String
    let epoch: String?
    let owner: String
    let connectedAt: Date
    let onDemand: Bool

    static func == (first: SessionIdentity, second: SessionIdentity) -> Bool {
        (first.user, first.epoch, first.owner, first.onDemand) ==
            (second.user, second.epoch, second.owner, second.onDemand) &&
            connectionDatesMatch(first.connectedAt, second.connectedAt)
    }
}

/// Snapshot the values authorizing an edit. In particular, keep the full
/// provider configuration (user, epoch, release marker and protection plan)
/// independent of the mutable manager that NetworkExtension reloads.
private struct ConfigurationContext: Equatable {
    let enabled: Bool
    let onDemand: Bool
    let identifier: String?
    let values: NSDictionary?
    let includeAll: Bool?
    let enforceRoutes: Bool?
    let excludeLocal: Bool?

    init(_ manager: NETunnelProviderManager) {
        enabled = manager.isEnabled
        onDemand = manager.isOnDemandEnabled
        let configuration = manager.protocolConfiguration as? NETunnelProviderProtocol
        identifier = configuration?.providerBundleIdentifier
        values = configuration?.providerConfiguration.map { NSDictionary(dictionary: $0) }
        includeAll = configuration?.includeAllNetworks
        enforceRoutes = configuration?.enforceRoutes
        excludeLocal = configuration?.excludeLocalNetworks
    }
}

/// System calls at the boundary of the controller. Tests use real in-memory
/// configurations with a simulated preferences store and session transport.
struct TunnelEnvironment {
    typealias Save = (NETunnelProviderManager, @escaping (Error?) -> Void) -> Void
    var loadAll: (@escaping ([NETunnelProviderManager]?, Error?) -> Void) -> Void = { done in
        NETunnelProviderManager.loadAllFromPreferences { done($0, $1) }
    }
    var save: Save = { $0.saveToPreferences(completionHandler: $1) }
    var reload: Save = { $0.loadFromPreferences(completionHandler: $1) }
    var remove: Save = { $0.removeFromPreferences(completionHandler: $1) }
    var status: (NETunnelProviderManager) -> NEVPNStatus = { $0.connection.status }
    var connectedAt: (NETunnelProviderManager) -> Date? = { $0.connection.connectedDate }
    var start: (NETunnelProviderManager, [String: NSObject]) throws -> Void = {
        try $0.connection.startVPNTunnel(options: $1)
    }
    var startFailure: (NETunnelProviderManager, @escaping (Error?) -> Void) -> Void = { manager, done in
        manager.connection.fetchLastDisconnectError { done($0) }
    }
    var stop: (NETunnelProviderManager) -> Void = { $0.connection.stopVPNTunnel() }
    var sessionStopTimeout = TunnelController.Timeout.sessionStop
    var send: ((String, @escaping (Result<JSONValue, TunnelError>) -> Void) -> Void)?
    var connectionTimeout: (String) -> TimeInterval = TunnelController.Timeout.connection
    var sendProviderMessage: (NETunnelProviderSession, Data, @escaping (Data?) -> Void) throws -> Void = {
        session, message, done in try session.sendProviderMessage(message) { done($0) }
    }
    var trace: (TimeInterval, @escaping () -> Void) -> Void = {
        NativeTrace.refreshMirror(timeout: $0, completion: $1)
    }
    var activate: (@escaping (TunnelError?) -> Void) -> Void = {
        SystemExtensionActivator.shared.activate(completion: $0)
    }
    var activateAgain: (@escaping (TunnelError?) -> Void) -> Void = {
        SystemExtensionActivator.shared.activateAgain(completion: $0)
    }
    var deactivate: (@escaping (Result<ExtensionRemoval, TunnelError>) -> Void) -> Void = {
        SystemExtensionActivator.shared.deactivate(completion: $0)
    }
    var isRemoved: () -> Bool = { SystemExtensionActivator.shared.isRemoved }
    var extensionActivated: () -> Bool = { SystemExtensionActivator.shared.state == .activated }
    var defaults = UserDefaults.standard
}

// MARK: - Controller

final class TunnelController {
    static let shared = TunnelController(environment: TunnelEnvironment(), observeChanges: true)
    private let environment: TunnelEnvironment

    /// Bundle identifier of the packet tunnel extension (Info.plist
    /// `FuzeTunnelBundleIdentifier`, else "<app id>.tunnel").
    static let providerBundleIdentifier: String = {
        if let value = Bundle.main.object(forInfoDictionaryKey: "FuzeTunnelBundleIdentifier") as? String,
           !value.isEmpty, !value.contains("$(") {
            return value
        }
        return (Bundle.main.bundleIdentifier ?? "com.fuzevpn.app") + ".tunnel"
    }()

    enum Timeout {
        /// Preparations and OpenVPN.
        static let connect: TimeInterval = 80
        static func connection(_ method: String) -> TimeInterval {
            TunnelMethod.usesWireGuardDeadline(method) ? TimeInterval(TunnelIPC.wireGuardReplyMs) / 1000 : connect
        }
        /// session.status.
        static let status: TimeInterval = 1.5
        /// <family>.cancelConnect (below the 3 s Dart timeout).
        static let cancel: TimeInterval = 2.5
        /// trafficStatistics.
        static let traffic: TimeInterval = 1.5
        /// disconnect, suspendForMigration, deleteProfile messages.
        static let control: TimeInterval = 30
        /// wireguard.resolveApiAddresses (provider DNS deadline is 6 s).
        static let resolve: TimeInterval = 8
        /// Session start until `.connected`, and explicit stop until
        /// `.disconnected`.
        static let sessionStart: TimeInterval = 20
        static let sessionStop: TimeInterval = 20
        /// Session end after a failed connect (G-8).
        static let failedConnectStop: TimeInterval = 5
        /// Copy of the extension's trace before a stop.
        static let trace: TimeInterval = 1
    }

    static let maximumQueuedOperations = 64
    static let configurationDescription = "FuzeVPN"
    /// Status notifications of an application stop may arrive this long
    /// after its wait settled.
    static let appStopGrace: TimeInterval = 1
    /// A session seen without its on-demand rule is given this long to get
    /// it from whoever started it (another macOS account's application).
    static let ruleCheckDelay: TimeInterval = 5

    typealias QueuedOperation = (_ done: @escaping () -> Void) -> Void

    private enum WaitDecision {
        case pending
        case satisfied
        case failed
    }

    private enum WaitOutcome {
        case satisfied
        case failed
        case timedOut
        case cancelled
    }

    /// The end of startOnce.
    private enum StartOutcome {
        case up
        /// `trusted`: should the error be a refusal of the provider, it
        /// counts (ObservedSessions.trustsRefusalOfFailedStart).
        case failed(TunnelError, trusted: Bool)
    }

    private let log = Logger(subsystem: "com.fuzevpn.app", category: "tunnel")

    // Main-queue state.
    private var manager: NETunnelProviderManager?
    private var managerLoaded = false
    private var nextRead: UInt64 = 0
    private var lastAnsweredRead: UInt64 = 0
    private var managerSaved = false
    private var retryRemovalAtLaunch = false
    private var reloadAfterOperation = false
    private var started = false
    private var pollers: [UUID: () -> Bool] = [:]
    private var operations: [QueuedOperation] = []
    private var operationRunning = false
    private var attempts: [ConnectAttempt] = []
    private var observers: [NSObjectProtocol] = []
    /// Stops this application asked for, until their notifications passed.
    private var appStops = 0
    private var sessions = ObservedSessions()
    /// A session came up that neither this application nor its user ended
    /// since, as far as it knows: an automatic request resumes it, and the
    /// provider is told so (startSession).
    private var resumesSession = false
    private var onDemandDisablePending = false
    /// A session came up, or was up at the first read: once no operation
    /// runs, its on-demand rule is checked (OnDemandRule.isMissing).
    private var ruleCheckPending = false
    /// The last start of this application failed while the rule was on, and
    /// no session came up since (OnDemandRule.blocksWithoutSession).
    private var startFailedUnderRule = false
    /// How long the rule has been on without a session (ruleIsUnanswered).
    private var unansweredRule = UnansweredRule()
    /// The user asked to disconnect, the release is not saved yet, and the
    /// user asked for no session since.
    private var releaseOwed = false {
        didSet {
            owedProfile = releaseOwed ? manager.map(Self.profileIdentity) : nil
            if !releaseOwed { owedActivation = nil }
        }
    }
    private var owedProfile: [String: String]?
    private var owedActivation: String?
    private var stoppedProfile: [String: String]?
    // One non-secret UUID per profile. A retry can recognize a completed
    // write even after a failed reload or a change in enumeration order.
    private static let pendingInvalidationKey = "FuzeVPN.pendingRestoreInvalidation"
    private var invalidationRetryScheduled = false
    private var pendingEpochs: [String] {
        let defaults = environment.defaults
        if let values = defaults.stringArray(forKey: Self.pendingInvalidationKey) { return values }
        return defaults.string(forKey: Self.pendingInvalidationKey).map { [$0] } ?? []
    }
    private var pendingInvalidation: String? { pendingEpochs.first }
    /// When the user disconnected the VPN of another account of the Mac
    /// (system uptime), nil when it was one of this account
    /// (ExplicitDisconnect.afterSessionCameUp).
    private var disconnectedAnotherUserAt: TimeInterval?
    /// The running operation ends a session that came up after a Disconnect
    /// (finishOwedDisconnect). The window is not told of that session: it
    /// would take it for a connection made elsewhere.
    private var isFinishingDisconnect = false
    /// A first session starts under the kill switch, and its on-demand rule
    /// is not saved on yet (whenRuleIsArmed).
    private(set) var isArmingRule = false
    /// The first save of the configuration has no answer yet: macOS asks the
    /// user to allow it, for as long as it takes.
    private var configurationRequestOpen = false
    /// What the running operation is (ExternalStop.handling).
    private var operationKind = TunnelOperationKind.other
    /// A stop made outside the application seen during the running
    /// operation, decided when it ends.
    private var deferredExternalStop: (cause: String, profile: [String: String]?)?
    /// fetchLastDisconnectError reads of observeExternalStop under way.
    private var refusalChecks = 0
    /// Since the running automatic resume was admitted, a start or a stop
    /// made outside it was seen (admitNewSession).
    private var outsideChangeSeen = false
    /// The system extension was activated when the running operation began:
    /// that operation's activation request then replaced nothing.
    private var extensionActivatedBeforeOperation = false

    // Last observed status, readable from any thread.
    private let statusLock = NSLock()
    private var lockedStatus: NEVPNStatus = .invalid
    /// A stop made outside the application ended the last session. Cleared
    /// when a session comes up and by a prepare or connect of the user.
    private var stoppedOutsideAppLatched = false

    init(environment: TunnelEnvironment, observeChanges: Bool = false) {
        self.environment = environment
        guard observeChanges else { return }
        let center = NotificationCenter.default
        observers.append(center.addObserver(
            forName: .NEVPNStatusDidChange, object: nil, queue: .main
        ) { [weak self] notification in
            self?.statusDidChange(of: notification.object as? NEVPNConnection)
        })
        observers.append(center.addObserver(
            forName: .NEVPNConfigurationChange, object: nil, queue: .main
        ) { [weak self] _ in
            self?.configurationDidChange()
        })
    }

    // MARK: Public API

    /// Called by the channel registrations at launch: asks for the system
    /// extension activation, unless the user uninstalled the extension, and
    /// loads the configuration so that status reads answer at once.
    func start() {
        onMain {
            guard !self.started else { return }
            self.started = true
            self.retryRemovalAtLaunch = !self.pendingRemovals.isEmpty
            // Until the read succeeds an incomplete uninstall may still
            // have an armed rule. Do not mask it or request activation.
            if !self.retryRemovalAtLaunch && self.environment.isRemoved() {
                // Neither the launch nor an automatic resume asks macOS for
                // it again: only a connection of the user does. It releases
                // the configuration that a failed removal left, not one that
                // another account saved since (loadManager).
                self.latchStoppedOutsideApp("extension_uninstalled")
            } else if !self.retryRemovalAtLaunch {
                self.environment.activate { error in
                    if let error = error {
                        self.log.error("extension activation: \(error.code, privacy: .public)")
                    }
                }
            }
            if self.pendingInvalidation != nil {
                _ = self.enqueue { done in self.forgetRestoreRecord { _ in done() } }
            } else {
                self.loadManager(create: false) { _ in }
            }
        }
    }

    /// True when a session exists (status not .invalid/.disconnected).
    var isSessionRunning: Bool {
        statusLock.lock()
        defer { statusLock.unlock() }
        return TunnelController.isRunning(lockedStatus)
    }

    /// A stop made outside the application ended the last session (System
    /// Settings, the VPN menu, scutil, Remove Configuration), or the user
    /// uninstalled the extension. Any thread.
    var stoppedOutsideApp: Bool {
        statusLock.lock()
        defer { statusLock.unlock() }
        return stoppedOutsideAppLatched
    }

    /// Sends a request to the running session. Completes with
    /// .failure(TunnelError("broker_unavailable", details: stage provider_message))
    /// when no session is running (never starts one).
    func send(
        method: String,
        args: JSONValue?,
        secret: JSONValue?,
        timeout: TimeInterval,
        attempt: ConnectAttempt? = nil,
        cleanupOf: ConnectAttempt? = nil,
        releaseOf: SessionMutation? = nil,
        boundTo target: NETunnelProviderManager? = nil,
        completion: @escaping (Result<JSONValue, TunnelError>) -> Void
    ) {
        onMain {
            let scoped = SessionMutation.protects(method, automaticRestart: self.isAutomaticResume)
            // A command already authorized for a particular manager must
            // never resolve a new recipient after its cache was invalidated.
            if let target = target, !self.managerLoaded || self.manager !== target {
                completion(.failure(TunnelError("runtime_status_unavailable")))
                return
            }
            if let send = self.environment.send, !scoped, target == nil {
                send(method, completion)
                return
            }
            self.withManager(unavailable: { completion(.failure(TunnelError("runtime_status_unavailable"))) }) { manager in
                guard let manager = manager,
                      TunnelController.isRunning(self.environment.status(manager)) else {
                    completion(.failure(TunnelError.stage("broker_unavailable", "provider_message")))
                    return
                }
                let deliver: (SessionMutation?) -> Void = { mutation in
                    if let target = target, manager !== target || !self.managerLoaded || self.manager !== target {
                        completion(.failure(TunnelError("runtime_status_unavailable")))
                        return
                    }
                    // Cancellation remains local during the status probe.
                    // Only expose a provider request ID when sending it.
                    attempt?.cleanupGeneration = mutation?.generation
                    guard attempt?.isCancelled != true else {
                        completion(.failure(TunnelError("connection_cancelled")))
                        return
                    }
                    let requestID = attempt?.beginProviderRequest()
                    if let send = self.environment.send {
                        send(method) { reply in
                            if case .success = reply { attempt?.cleanupGeneration = nil }
                            completion(reply)
                        }
                        return
                    }
                    guard let session = manager.connection as? NETunnelProviderSession else {
                        completion(.failure(TunnelError.stage("broker_unavailable", "provider_message")))
                        return
                    }
                    self.sendMessage(
                        session, method: method, args: args, secret: secret, timeout: timeout,
                        requestID: requestID, mutation: mutation
                    ) { reply in
                        completion(reply.map { receipt in
                            // Never infer ownership of a successful activation
                            // from a later status read. An older provider that
                            // omits the receipt grants no deferred cleanup.
                            let next = receipt.mutationGeneration
                            attempt?.cleanupGeneration = next == mutation?.generation ? nil : next
                            return receipt.result ?? .null
                        })
                    }
                }
                guard scoped else { deliver(releaseOf); return }
                guard !TunnelController.isOfAnotherUser(manager) else {
                    completion(.failure(TunnelError("runtime_owned_by_another_user")))
                    return
                }
                // Session.status and the mutation must address the same
                // provider instance, even when the NE manager is reused.
                let epoch = TunnelController.epoch(manager)
                let connectedAt = self.environment.connectedAt(manager)
                self.sessionStatus(mutationProbe: true) { result in
                    guard case .success(let status) = result,
                          let generation = status.mutationGeneration, !generation.isEmpty else {
                        completion(.failure(TunnelError("runtime_status_unavailable")))
                        return
                    }
                    if self.sessionOfAnotherUser {
                        completion(.failure(TunnelError("runtime_owned_by_another_user")))
                        return
                    }
                    guard self.manager === manager, TunnelController.epoch(manager) == epoch,
                          self.environment.connectedAt(manager) == connectedAt,
                          TunnelController.isRunning(self.environment.status(manager)),
                          manager.isEnabled || (attempt == nil && !self.isAutomaticResume),
                          !TunnelController.isMarkedReleased(manager) else {
                        completion(.failure(TunnelError("connection_cancelled")))
                        return
                    }
                    if let cleanup = cleanupOf {
                        guard let expected = cleanup.cleanup, cleanup.cleanupGeneration == generation,
                              self.cleanupIdentity(manager, family: cleanup.family) == expected else {
                            completion(.failure(TunnelError("connection_cancelled")))
                            return
                        }
                    }
                    deliver(SessionMutation(user: AutomaticResume.currentUser, generation: generation))
                }
            }
        }
    }

    /// Once the session is idle, disables on-demand, removes the configuration and
    /// asks for the system extension deactivation. Nothing but a connection
    /// of the user installs them again. `extension_uninstall_failed`: the
    /// configuration is gone and the extension stays; after any other error,
    /// the configuration may stay as well.
    func uninstall(completion: @escaping (Result<ExtensionRemoval, TunnelError>) -> Void) {
        onMain {
            let accepted = self.enqueue { done in
                self.performUninstall { result in
                    completion(result)
                    done()
                }
            }
            if !accepted { completion(.failure(TunnelError("broker_busy"))) }
        }
    }

    // MARK: Operation queue

    /// Runs `operation` after every operation queued before it. Returns
    /// false (the caller answers `broker_busy`) when 64 are already waiting.
    func enqueue(_ operation: @escaping QueuedOperation) -> Bool {
        dispatchPrecondition(condition: .onQueue(.main))
        guard operations.count < TunnelController.maximumQueuedOperations else { return false }
        operations.append(operation)
        runNextOperation()
        return true
    }

    private func runNextOperation() {
        guard !operationRunning else { return }
        guard !operations.isEmpty else {
            if reloadAfterOperation {
                reloadAfterOperation = false
                loadManager(create: false) { _ in }
            }
            return
        }
        operationRunning = true
        operationKind = .other
        extensionActivatedBeforeOperation = environment.extensionActivated()
        let operation = operations.removeFirst()
        var finished = false
        operation { [weak self] in
            DispatchQueue.main.async {
                guard let self = self, !finished else { return }
                finished = true
                self.operationRunning = false
                self.latchDeferredExternalStop()
                self.checkOnDemandRule()
                self.runNextOperation()
            }
        }
    }

    // MARK: Cancellation

    func beginAttempt(_ family: TunnelFamily) -> ConnectAttempt {
        let attempt = ConnectAttempt(family: family)
        attempts.append(attempt)
        return attempt
    }

    func endAttempt(_ attempt: ConnectAttempt) {
        attempt.finish()
        attempts.removeAll { $0 === attempt }
    }

    /// `cancelConnect`: cancels this family's attempts that are queued or in
    /// a local step (system extension, configuration save, session start)
    /// and asks the provider to cancel the one it is handling. Completes
    /// with whether anything was cancelled; never fails.
    func cancelConnect(family: TunnelFamily, completion: @escaping (Bool) -> Void) {
        var cancelledLocally = false
        var ids: [JSONValue] = []
        for attempt in attempts where attempt.family == family && !attempt.isCancelled {
            if let id = attempt.providerRequestID {
                ids.append(.string(id))
            } else {
                attempt.cancel()
                cancelledLocally = true
            }
        }
        runPollers()
        guard !ids.isEmpty else {
            completion(cancelledLocally)
            return
        }
        send(method: family.method("cancelConnect"), args: .object(["requestIds": .array(ids)]),
             secret: nil, timeout: Timeout.cancel) { result in
            var cancelledByProvider = false
            if case .success(let value) = result, value["cancelled"]?.boolValue == true {
                cancelledByProvider = true
            }
            completion(cancelledLocally || cancelledByProvider)
        }
    }

    // MARK: Session preparation and connection

    /// Makes sure a session runs with the manager settings of `plan`.
    /// Completes with true when the session was started now with `prepare`
    /// as its first request (the prepare has then been executed), false when
    /// it was already running, or when on-demand may have started it first
    /// (the caller sends the prepare, which can be repeated). An automatic
    /// resume may be refused before a new session starts (admitNewSession).
    /// A start that fails without a reason of the provider asks macOS for the
    /// extension again: when the user turned it off or removed it, that is
    /// the error to report.
    func ensureSession(
        plan: SessionPlan,
        prepare: TunnelRequest,
        attempt: ConnectAttempt,
        completion: @escaping (Result<Bool, TunnelError>) -> Void
    ) {
        CancellableStep.run(attempt, self.environment.activate) { error in
            if let error = error {
                completion(.failure(error))
                return
            }
            self.ensureActivatedSession(plan: plan, prepare: prepare, attempt: attempt) { result in
                guard case .failure(let failure) = result,
                      TunnelController.isUnexplainedStartFailure(failure) else {
                    completion(result)
                    return
                }
                CancellableStep.run(attempt, self.environment.activateAgain) { extensionError in
                    completion(.failure(extensionError ?? failure))
                }
            }
        }
    }

    /// ensureSession, once the system extension is activated.
    private func ensureActivatedSession(
        plan: SessionPlan,
        prepare: TunnelRequest,
        attempt: ConnectAttempt,
        completion: @escaping (Result<Bool, TunnelError>) -> Void
    ) {
        loadManager(create: true) { result in
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let loaded):
                guard let manager = loaded else {
                    completion(.failure(TunnelError.stage("network_protection_failed", "vpn_configuration")))
                    return
                }
                self.settle(manager, attempt: attempt) { outcome in
                    switch outcome {
                    case .failure(let error):
                        completion(.failure(error))
                    case .success(let manager):
                        if TunnelController.isRunning(self.environment.status(manager)) {
                            if self.isAutomaticResume, let refusal = self.refusalOfResume(manager) {
                                completion(.failure(refusal))
                                return
                            }
                            guard self.operationKind == .userRequest || !self.disconnectUnfinished else {
                                self.log.info("automatic resume refused: the session was disconnected")
                                self.finishDisconnect {
                                    completion(.failure(TunnelError("connection_cancelled")))
                                }
                                return
                            }
                            self.updateRunningSession(
                                manager, plan: plan, prepare: prepare,
                                attempt: attempt, completion: completion
                            )
                        } else {
                            self.admitNewSession(manager) { refusal in
                                if let refusal = refusal {
                                    completion(.failure(refusal))
                                    return
                                }
                                self.startNewSession(
                                    manager, plan: plan, prepare: prepare,
                                    attempt: attempt, completion: completion
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    /// Admission of a prepare* or connect-class request, at the start of its
    /// operation, once the refusal reads under way have answered. One of
    /// the user clears the stop made outside the application. An automatic
    /// resume (`automaticResume`) never undoes that stop: it is refused with
    /// `connection_cancelled` while the stop is latched, while a Disconnect
    /// still owes its release, or once the user uninstalled the extension,
    /// and checked again before it would start a new session
    /// (admitNewSession). Nor does it replace the session of another macOS
    /// account: `runtime_owned_by_another_user` (AutomaticResume).
    func admitRequest(automaticResume: Bool, completion: @escaping (TunnelError?) -> Void) {
        if pendingInvalidation != nil {
            forgetRestoreRecord { error in
                if let error = error { completion(error); return }
                self.admitRequest(automaticResume: automaticResume, completion: completion)
            }
            return
        }
        guard automaticResume else {
            operationKind = .userRequest
            pendingRemovals = []
            retryRemovalAtLaunch = false
            clearStoppedOutsideApp()
            releaseOwed = false
            // An earlier stop does not hold up the retries of this request.
            if vpnStatus != .connected && vpnStatus != .reasserting { resumesSession = false }
            completion(nil)
            return
        }
        operationKind = .automaticResume
        // A start or a stop under way, or a refusal being read, is checked
        // again before a new session starts.
        outsideChangeSeen = TunnelController.isRunning(vpnStatus) || refusalChecks > 0
        afterRefusalChecks {
            guard !self.stoppedOutsideApp, !self.releaseOwed, !self.environment.isRemoved(),
                  self.pendingRemovals.isEmpty else {
                self.log.info("automatic resume refused: stopped outside the application, disconnected or uninstalled")
                completion(TunnelError("connection_cancelled"))
                return
            }
            completion(nil)
        }
    }

    /// The running operation is a prepare or connect that the user did not
    /// ask for.
    private var isAutomaticResume: Bool { operationRunning && operationKind == .automaticResume }

    /// Why an automatic resume may not use the configuration just read
    /// again, nil when it may (AutomaticResume.decide).
    private func refusalOfResume(_ manager: NETunnelProviderManager) -> TunnelError? {
        if TunnelController.isOfAnotherUser(manager) && TunnelController.isRuleArmed(manager) {
            // An offline desktop can still own the next on-demand start.
            return TunnelError("runtime_owned_by_another_user")
        }
        let decision = AutomaticResume.decide(
            running: TunnelController.isRunning(self.environment.status(manager)),
            anotherUser: TunnelController.isOfAnotherUser(manager),
            resumes: resumesSession,
            saved: managerSaved,
            enabled: manager.isEnabled,
            released: TunnelController.isMarkedReleased(manager)
        )
        switch decision {
        case .allowed:
            return nil
        case .stopped:
            log.info("automatic resume refused: turned off without this application")
            return TunnelError("connection_cancelled")
        case .usedByAnotherUser:
            log.info("automatic resume refused: session of another account")
            return TunnelError("runtime_owned_by_another_user")
        }
    }

    /// Before a new session starts. An automatic resume never starts one
    /// over a stop made outside the application, including one that came
    /// while it waited: when it saw a start or a stop made outside it (an
    /// on-demand attempt that the provider may have refused), the last
    /// disconnect error is read first, and trusted as observeExternalStop
    /// trusts it (ObservedSessions). Without that, an old error never holds
    /// up a resume. The provider has the last word (startSession): macOS does
    /// not always tell the application of a stop.
    private func admitNewSession(
        _ manager: NETunnelProviderManager,
        completion: @escaping (TunnelError?) -> Void
    ) {
        guard isAutomaticResume else {
            completion(nil)
            return
        }
        // The status is polled, too: its notification may still be to come.
        if sessions.isUp && !TunnelController.isRunning(vpnStatus) { observeExternalStop() }
        afterRefusalChecks {
            guard !self.stoppedOutsideApp else {
                self.log.info("automatic resume refused: stopped outside the application")
                completion(TunnelError("connection_cancelled"))
                return
            }
            if let refusal = self.refusalOfResume(manager) {
                completion(refusal)
                return
            }
            guard self.outsideChangeSeen || self.refusalChecks > 0,
                  self.environment.status(manager) == .disconnected else {
                completion(nil)
                return
            }
            let expected = Self.profileIdentity(manager)
            self.environment.startFailure(manager) { error in
                DispatchQueue.main.async {
                    guard self.manager.map(Self.profileIdentity) == expected else {
                        completion(TunnelError("connection_cancelled"))
                        return
                    }
                    let refused = ExternalStop.refusesResume(
                        error: error, endedRunning: !self.sessions.trustsRefusal)
                    if refused { self.noteExternalStop(RestorePolicy.stoppedOutsideApp) }
                    if refused || self.stoppedOutsideApp {
                        self.log.info("automatic resume refused: stopped outside the application")
                        completion(TunnelError("connection_cancelled"))
                    } else {
                        completion(nil)
                    }
                }
            }
        }
    }

    /// Runs `body` once the refusal reads of observeExternalStop under way
    /// have answered, or after Timeout.status.
    private func afterRefusalChecks(_ body: @escaping () -> Void) {
        let timer = AwakeTimer()
        var finished = false
        poll {
            if finished { return true }
            guard self.refusalChecks > 0, timer.elapsed < Timeout.status else {
                finished = true
                body()
                return true
            }
            return false
        }
    }

    /// prepare*: ensures the session, then sends the prepare request when
    /// the session was already running. A session that still belongs to the
    /// former macOS user of our configuration is replaced once.
    func prepare(
        plan: SessionPlan,
        request: TunnelRequest,
        attempt: ConnectAttempt,
        completion: @escaping (Result<JSONValue, TunnelError>) -> Void
    ) {
        func sendPrepare(after result: Result<Bool, TunnelError>, mayRestart: Bool) {
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(true):
                completion(.success(.null))
            case .success(false):
                guard !attempt.isCancelled else {
                    completion(.failure(TunnelError("connection_cancelled")))
                    return
                }
                guard let manager = self.manager else {
                    completion(.failure(TunnelError("runtime_status_unavailable")))
                    return
                }
                self.send(
                    method: request.method, args: request.args, secret: nil,
                    timeout: Timeout.connect, attempt: attempt, boundTo: manager
                ) { reply in
                    attempt.endProviderRequest()
                    // During a takeover, on-demand can start the session
                    // before our user is saved (restartSession). It stays
                    // the former user's until it is started again.
                    guard mayRestart, self.operationKind == .userRequest, case .failure(let error) = reply,
                          error.code == "runtime_owned_by_another_user",
                          !TunnelController.isOfAnotherUser(manager) else {
                        completion(reply)
                        return
                    }
                    self.restartSession(manager, plan: plan, prepare: request, attempt: attempt) {
                        sendPrepare(after: $0, mayRestart: false)
                    }
                }
            }
        }
        ensureSession(plan: plan, prepare: request, attempt: attempt) { sendPrepare(after: $0, mayRestart: true) }
    }

    /// connect, connectStealth, connectAmneziaWg, importAndConnect, once
    /// admitted (admitRequest): one of the user clears the stop made outside
    /// the application, an automatic resume never undoes it.
    func connect(
        _ request: ConnectRequest,
        automaticResume: Bool,
        attempt: ConnectAttempt,
        completion: @escaping (Result<JSONValue, TunnelError>) -> Void
    ) {
        admitRequest(automaticResume: automaticResume) { refusal in
            if let refusal = refusal {
                completion(.failure(refusal))
            } else {
                self.connectAdmitted(request, attempt: attempt, completion: completion)
            }
        }
    }

    private func connectAdmitted(
        _ request: ConnectRequest,
        attempt: ConnectAttempt,
        completion: @escaping (Result<JSONValue, TunnelError>) -> Void
    ) {
        let retains = request.plan.protection.retainsProtectionAfterFailure
        ensureSession(plan: request.plan, prepare: request.prepare, attempt: attempt) { result in
            switch result {
            case .failure(let error):
                // Creating a session has its own rollback (retireFailedStart).
                // A failed admission has no authority over a running session.
                completion(.failure(error))
            case .success(let startedNow):
                guard let manager = self.manager else {
                    completion(.failure(TunnelError("runtime_status_unavailable")))
                    return
                }
                attempt.cleanup = self.cleanupIdentity(manager, family: attempt.family)
                self.send(
                    method: request.method, args: request.arguments, secret: request.secret,
                    timeout: self.environment.connectionTimeout(request.method), attempt: attempt, boundTo: manager
                ) { reply in
                    attempt.endProviderRequest()
                    switch reply {
                    case .success(let value):
                        completion(.success(value))
                    case .failure(let error):
                        self.endFailedConnect(
                            error, retainsProtection: retains,
                            startedNow: startedNow, attempt: attempt, completion: completion
                        )
                    }
                }
            }
        }
    }

    /// Called only after committing the profile or pending key locally.
    /// If this message never arrives, the previous restore record remains.
    /// The live connection and its committed key stay usable in either case.
    func commitRestore(_ token: String?, completion: @escaping () -> Void) {
        guard let token = token else { completion(); return }
        send(method: TunnelMethod.sessionCommitRestore, args: .string(token), secret: nil,
             timeout: Timeout.cancel) { reply in
            if case .failure(let error) = reply {
                self.log.error("restore commit unconfirmed: \(error.code, privacy: .public)")
            }
            completion()
        }
    }

    /// reconnect: only into a session that already runs (never starts one).
    /// Answers false when there is none. Dart reconnects only by itself, so
    /// the session of another macOS account is refused like any automatic
    /// resume; the configuration is read again, since that account may have
    /// connected without a notification here.
    func reconnect(
        family: TunnelFamily,
        arguments: JSONValue,
        secret: JSONValue?,
        requiresConnectedStatus: Bool,
        attempt: ConnectAttempt,
        completion: @escaping (Result<JSONValue, TunnelError>) -> Void
    ) {
        if pendingInvalidation != nil {
            forgetRestoreRecord { error in
                if let error = error { completion(.failure(error)); return }
                self.reconnect(family: family, arguments: arguments, secret: secret,
                               requiresConnectedStatus: requiresConnectedStatus, attempt: attempt, completion: completion)
            }
            return
        }
        loadManager(create: false) { result in
            guard case .success(let current) = result else {
                completion(.failure(TunnelError("runtime_status_unavailable")))
                return
            }
            guard let manager = current else {
                completion(.success(.bool(false)))
                return
            }
            let status = self.environment.status(manager)
            let available = requiresConnectedStatus ? status == .connected : TunnelController.isRunning(status)
            guard available else {
                completion(.success(.bool(false)))
                return
            }
            guard !TunnelController.isOfAnotherUser(manager) else {
                self.log.info("reconnect refused: session of another account")
                completion(.failure(TunnelError("runtime_owned_by_another_user")))
                return
            }
            let retains = (self.savedProtection ?? TunnelProtectionSettings.failClosed).killSwitch
            guard !attempt.isCancelled, !self.releaseOwed, !self.stoppedOutsideApp, self.pendingRemovals.isEmpty,
                  manager.isEnabled, !TunnelController.isMarkedReleased(manager) else {
                completion(.failure(TunnelError("connection_cancelled")))
                return
            }
            attempt.cleanup = self.cleanupIdentity(manager, family: family)
            self.send(
                method: family.method("reconnect"), args: arguments, secret: secret,
                timeout: self.environment.connectionTimeout(family.method("reconnect")), attempt: attempt, boundTo: manager
            ) { reply in
                attempt.endProviderRequest()
                switch reply {
                case .success(let value):
                    guard value.boolValue != nil else {
                        completion(.failure(TunnelError("broker_protocol_error")))
                        return
                    }
                    completion(.success(value))
                case .failure(let error):
                    self.endFailedConnect(
                        error, retainsProtection: retains, startedNow: false,
                        attempt: attempt, completion: completion)
                }
            }
        }
    }

    /// An absent connection date, missing user or uncertain ownership does not
    /// establish that this is the same session on another preferences read.
    private func cleanupIdentity(_ manager: NETunnelProviderManager, family: TunnelFamily) -> SessionIdentity? {
        let status = environment.status(manager)
        guard status == .connected || status == .reasserting,
              manager.isEnabled, !TunnelController.isMarkedReleased(manager),
              let saved = TunnelController.providerConfiguration(manager),
              let user = saved[TunnelIPC.configurationUserKey] as? String, user == AutomaticResume.currentUser,
              let raw = saved[TunnelIPC.configurationOwnerKey] as? String,
              let owner = TunnelOwner(rawValue: raw), owner != .none, family.reports(owner),
              let connectedAt = environment.connectedAt(manager) else { return nil }
        return SessionIdentity(user: user, epoch: SavedEpoch.of(saved), owner: raw,
                               connectedAt: connectedAt, onDemand: manager.isOnDemandEnabled)
    }

    /// The engine accepted the connection but the application could not
    /// save its identity or profile. Suspend only the activation in that
    /// receipt, including under the kill switch. Preserve the local error.
    func endFailedLocalCommit(
        _ error: TunnelError,
        retainsProtection: Bool,
        attempt: ConnectAttempt,
        completion: @escaping (Result<JSONValue, TunnelError>) -> Void
    ) {
        guard attempt.cleanup != nil, attempt.cleanupGeneration?.isEmpty == false else {
            completion(.failure(error))
            return
        }
        send(method: attempt.family.method("suspendForMigration"), args: nil, secret: nil,
             timeout: Timeout.control, cleanupOf: attempt) { _ in
            // Even if the suspension's answer was lost, endFailedConnect
            // checks the idle state and generation again before any stop.
            self.endFailedConnect(error, retainsProtection: retainsProtection, startedNow: false,
                                  attempt: attempt, completion: completion)
        }
    }

    /// G-8: a failed connect without the kill switch ends the session, because
    /// macOS has no non-blocking "prepared" protection to keep: it would show
    /// a connected VPN over clear traffic, also with IPv4 only, which would
    /// block IPv6 alone. Not applied to transport failures (the provider may
    /// still be handling the request), to `tunnel_active` on a session this
    /// request did not start (another engine owns it), or while on-demand
    /// would restart the session.
    func endFailedConnect(
        _ error: TunnelError,
        retainsProtection: Bool,
        startedNow: Bool,
        attempt: ConnectAttempt,
        completion: @escaping (Result<JSONValue, TunnelError>) -> Void
    ) {
        let transport = error.code.hasPrefix("broker_")
        // None when the request was never sent, its status read having failed.
        // The session it started is then retired on its first idle generation.
        let addressed = attempt.cleanupGeneration
        guard !retainsProtection, !transport, startedNow || error.code != "tunnel_active",
              error.code != "runtime_owned_by_another_user",
              let expected = attempt.cleanup, !expected.onDemand,
              startedNow || addressed != nil, let manager = manager,
              cleanupIdentity(manager, family: attempt.family) == expected else {
            completion(.failure(error))
            return
        }
        // Even a single NE session can be reused by a different connection.
        // Only a failed, idle generation can be retired.
        let finish = { completion(.failure(error)) }
        sessionStatus(mutationProbe: true) { result in
            guard case .success(let status) = result, !status.engineRunning, !status.connectInFlight,
                  let generation = status.mutationGeneration, !generation.isEmpty,
                  addressed == nil || addressed == generation else {
                finish()
                return
            }
            self.keepTrace {
                self.loadManager(create: false) { result in
                    guard case .success(let current?) = result,
                          self.cleanupIdentity(current, family: attempt.family) == expected else {
                        finish()
                        return
                    }
                    self.sessionStatus(mutationProbe: true) { result in
                        guard case .success(let latest) = result, latest.mutationGeneration == generation,
                              !latest.engineRunning, !latest.connectInFlight, self.manager === current,
                              self.cleanupIdentity(current, family: attempt.family) == expected else {
                            finish()
                            return
                        }
                        self.log.info("ending the session after a failed connect: \(error.code, privacy: .public)")
                        self.stopSession(current, timeout: Timeout.failedConnectStop) { _ in finish() }
                    }
                }
            }
        }
    }

    /// Copies the trace of the extension, which no longer answers once its
    /// session has ended: a diagnostic opened after a failure then shows it.
    private func keepTrace(_ next: @escaping () -> Void) {
        BoundedStep.run(
            limit: Timeout.trace,
            { done in self.environment.trace(Timeout.trace, done) },
            then: next
        )
    }

    // MARK: Explicit stop

    /// An implicit stop belongs only to the session observed when the
    /// decision was made. An explicit Disconnect may target another desktop,
    /// but must never transfer to a replacement session while it is pending.
    private struct DisconnectTarget {
        var context: ConfigurationContext
        let date: Date?
    }

    private func disconnectTarget(_ manager: NETunnelProviderManager) -> DisconnectTarget {
        DisconnectTarget(context: ConfigurationContext(manager), date: environment.connectedAt(manager))
    }

    private func matches(_ manager: NETunnelProviderManager, _ target: DisconnectTarget) -> Bool {
        guard ConfigurationContext(manager) == target.context else { return false }
        let status = environment.status(manager)
        if !TunnelController.isRunning(status) || status == .disconnecting { return true }
        return target.date == nil || connectionDatesMatch(environment.connectedAt(manager), target.date)
    }

    func disconnect(
        family: TunnelFamily,
        stopTimeoutCode: String,
        onlyCurrentUser: Bool = false,
        sharedSession: Bool = false,
        expectedSessionGeneration: String? = nil,
        completion: @escaping (TunnelError?) -> Void
    ) {
        // A recovery or the rule can replace the session of this account at
        // any moment. Its saved configuration, compared before every step, is
        // enough to stop it. Only another account's must be the one displayed.
        performDisconnect(
            family: family, stopTimeoutCode: stopTimeoutCode,
            onlyCurrentUser: onlyCurrentUser, sharedSession: sharedSession,
            expectedSessionGeneration: onlyCurrentUser ? nil : expectedSessionGeneration,
            required: nil, completion: completion)
    }

    private func performDisconnect(
        family: TunnelFamily,
        stopTimeoutCode: String,
        onlyCurrentUser: Bool,
        sharedSession: Bool = false,
        expectedSessionGeneration: String? = nil,
        required: DisconnectTarget?,
        completion: @escaping (TunnelError?) -> Void
    ) {
        let unavailable = TunnelError("runtime_status_unavailable")
        self.loadManager(create: false) { result in
            guard case .success(let current) = result else {
                completion(unavailable)
                return
            }
            guard let loaded = current else {
                completion(nil)
                return
            }
            var target = required ?? self.disconnectTarget(loaded)
            var submittedRelease: ConfigurationContext?
            var abandoned: TunnelError?
            var removed = false
            func allowed(_ manager: NETunnelProviderManager) -> Bool {
                if abandoned != nil { return false }
                guard self.managerLoaded, self.manager === manager else {
                    if self.managerLoaded, let current = self.manager, TunnelController.isOfAnotherUser(current) {
                        abandoned = TunnelError("runtime_owned_by_another_user")
                    } else {
                        abandoned = unavailable
                    }
                    return false
                }
                if let release = submittedRelease, ConfigurationContext(manager) == release {
                    // The save may have succeeded even though the immediate
                    // reload failed. Recognize only our own new release UUID.
                    target.context = release
                    submittedRelease = nil
                }
                let foreign = TunnelController.isOfAnotherUser(manager)
                let savedUser = TunnelController.providerConfiguration(manager)?[TunnelIPC.configurationUserKey] as? String
                if onlyCurrentUser && savedUser == nil {
                    abandoned = unavailable
                    return false
                }
                guard !(onlyCurrentUser && foreign), self.matches(manager, target) else {
                    self.releaseOwed = false
                    abandoned = TunnelError(foreign ? "runtime_owned_by_another_user" : "connection_cancelled")
                    return false
                }
                return true
            }
            guard allowed(loaded) else { completion(abandoned); return }
            let saved = TunnelController.providerConfiguration(loaded)
            let savedUser = saved?[TunnelIPC.configurationUserKey] as? String
            let recorded = saved?[TunnelIPC.configurationReleasedGenerationKey] as? String
            let previousEpoch = recorded == nil
                ? SavedEpoch.of(saved) : saved?[TunnelIPC.configurationReleasedEpochKey] as? String
            let interrupted = required == nil ? nil : (recorded ?? self.owedActivation)
            let restricted = onlyCurrentUser || expectedSessionGeneration != nil || interrupted != nil
            let shared = !onlyCurrentUser || sharedSession
            // The extension of a session that starts or ends may not answer,
            // and the end of a start replaces the activation. The saved user
            // and epoch, compared before every step, identify that session.
            let asks = expectedSessionGeneration != nil || interrupted != nil ||
                !TunnelController.isInTransition(self.environment.status(loaded))
            self.disconnectStatus(loaded, asks: asks, expectedUser: restricted ? savedUser : nil) { result in
                guard allowed(loaded) else { completion(abandoned); return }
                let live = try? result.get()
                let owner = live?.owner ?? self.savedOwner
                if restricted, case .failure(let error) = result {
                    completion(error.code == "runtime_owned_by_another_user" ? error : unavailable)
                    return
                }
                if let expected = expectedSessionGeneration, live?.sessionGeneration != expected {
                    completion(TunnelError("connection_cancelled"))
                    return
                }
                if let activation = interrupted, live?.mutationGeneration != activation {
                    self.releaseOwed = false
                    completion(TunnelError("connection_cancelled"))
                    return
                }
                let activation: SessionMutation?
                if let user = savedUser, !user.isEmpty, let generation = live?.mutationGeneration, !generation.isEmpty {
                    activation = SessionMutation(user: user, generation: generation)
                } else {
                    activation = nil
                }
                if restricted, asks, activation == nil, TunnelController.isRunning(self.environment.status(loaded)) {
                    completion(unavailable)
                    return
                }
                if !shared, let owner = owner, !family.releases(owner) {
                    completion(nil)
                    return
                }
                // A user disconnect addresses the shared NE session, even
                // when Dart called the channel of the previous engine.
                // Resolve once, while bound to this disconnect's target.
                let resolved: TunnelFamily
                if shared, let owner = owner, owner != .none {
                    resolved = TunnelFamily.of(owner)
                } else {
                    resolved = family
                }
                self.releaseOwed = true
                self.owedActivation = activation?.generation
                self.disconnectedAnotherUserAt =
                    TunnelController.isOfAnotherUser(loaded) ? ProcessInfo.processInfo.systemUptime : nil
                typealias Done = (TunnelError?) -> Void
                func reread(
                    _ done: @escaping Done, beforeMessage: Bool = false,
                    then action: @escaping (NETunnelProviderManager) -> Void
                ) {
                    guard abandoned == nil, !removed else { done(abandoned); return }
                    self.loadManager(create: false) { result in
                        let candidate: NETunnelProviderManager
                        switch result {
                        case .success(let manager?): candidate = manager
                        case .success(nil):
                            removed = true
                            self.releaseOwed = false
                            done(nil)
                            return
                        case .failure:
                            // Never approve the previous manager while the
                            // transport or a stop could address a successor.
                            abandoned = unavailable
                            done(unavailable)
                            return
                        }
                        guard allowed(candidate) else { done(abandoned); return }
                        guard TunnelController.isRunning(self.environment.status(candidate)),
                              let activation = activation else {
                            action(candidate)
                            return
                        }
                        func reject(_ reason: TunnelError) {
                            self.releaseOwed = false
                            abandoned = reason
                            done(reason)
                        }
                        self.sessionStatus(mutationProbe: true, expectedUser: activation.user) { result in
                            guard allowed(candidate) else { done(abandoned); return }
                            guard case .success(let status) = result else {
                                if case .failure(let error) = result, error.code == "runtime_owned_by_another_user" {
                                    reject(error)
                                } else {
                                    reject(unavailable)
                                }
                                return
                            }
                            // The release itself may replace routes with the
                            // standby plan. The activation must still match,
                            // except for this account (see disconnect).
                            guard onlyCurrentUser || status.mutationGeneration == activation.generation,
                                  !beforeMessage || expectedSessionGeneration == nil ||
                                      status.sessionGeneration == expectedSessionGeneration else {
                                reject(TunnelError("connection_cancelled"))
                                return
                            }
                            action(candidate)
                        }
                    }
                }
                var saves = 0
                let ruleIsOn = loaded.isOnDemandEnabled
                var ruleRefusal: TunnelError?
                ExplicitDisconnect.run(
                    ruleIsOn: ruleIsOn,
                    save: { done in
                        saves += 1
                        let release: (NETunnelProviderManager) -> Void = { manager in
                            // A retry only supersedes the first refusal if
                            // we actually reached the same manager again.
                            ruleRefusal = nil
                            self.saveRelease(
                                manager, activation: activation?.generation, submitting: { submittedRelease = $0 },
                                refused: { ruleRefusal = $0 }
                            ) { error in
                                // Only our confirmed release may advance the
                                // epoch that subsequent reads have to match.
                                if error == nil { target.context = ConfigurationContext(manager) }
                                done(error)
                            }
                        }
                        if saves == 1 { release(loaded) } else { reread(done, then: release) }
                    },
                    stop: { done in
                        guard TunnelController.isRunning(self.environment.status(loaded)) else {
                            done(nil)
                            return
                        }
                        reread(done, beforeMessage: true) { manager in
                            guard TunnelController.isRunning(self.environment.status(manager)) else {
                                done(nil)
                                return
                            }
                            if activation == nil, TunnelController.isInTransition(self.environment.status(manager)) {
                                // A message could wait for Timeout.control
                                // here. The release and the stop suffice.
                                self.stopSession(manager, timeout: self.environment.sessionStopTimeout) { stopped in
                                    done(stopped ? nil : TunnelError(stopTimeoutCode))
                                }
                                return
                            }
                            var args = ["previousEpoch": previousEpoch.map(JSONValue.string) ?? .null]
                            if let expected = expectedSessionGeneration {
                                args["expectedSessionGeneration"] = .string(expected)
                            }
                            self.send(
                                method: resolved.method("disconnect"), args: activation == nil ? nil : .object(args),
                                secret: nil, timeout: Timeout.control, releaseOf: activation, boundTo: manager
                            ) { reply in
                                let stop: () -> Void = {
                                    reread(done) { current in
                                        self.stopSession(current, timeout: self.environment.sessionStopTimeout) { stopped in
                                            done(stopped ? nil : TunnelError(stopTimeoutCode))
                                        }
                                    }
                                }
                                if case .failure(let error) = reply {
                                    // After a recovery, the stop still ends
                                    // the new session of this account.
                                    if error.code == "runtime_status_unavailable" ||
                                        error.code == "runtime_owned_by_another_user" ||
                                        (error.code == "connection_cancelled" && !onlyCurrentUser) {
                                        self.releaseOwed = false
                                        abandoned = error
                                        done(error)
                                        return
                                    }
                                    self.log.error("disconnect message: \(error.code, privacy: .public)")
                                    stop()
                                } else {
                                    self.keepTrace(stop)
                                }
                            }
                        }
                    },
                    completion: { result in
                        guard var error = abandoned ?? result else { completion(nil); return }
                        // Keep the reason we stopped trying. Also tell the
                        // window if the rule can still be on, even when the
                        // next observation finds no running session.
                        if ruleIsOn, let refusal = ruleRefusal,
                           error.code == unavailable.code || error.code == stopTimeoutCode {
                            error.details = refusal.details
                        }
                        completion(error)
                    }
                )
            }
        }
    }

    /// Saves the release of an explicit Disconnect, made here or outside the
    /// application: on-demand off, with the marker that makes the provider
    /// refuse a start without the application until the next prepare or
    /// connect saves the configuration again. The marker is saved even when
    /// on-demand was already off, so that the provider releases when no
    /// session runs or the disconnect message fails. Nothing is saved twice,
    /// nor for a configuration that was never saved.
    private func saveRelease(
        _ manager: NETunnelProviderManager,
        activation: String? = nil,
        submitting: ((ConfigurationContext) -> Void)? = nil,
        refused: ((TunnelError) -> Void)? = nil,
        completion: @escaping (TunnelError?) -> Void
    ) {
        guard ExplicitDisconnect.owesRelease(
            saved: managerSaved, onDemand: manager.isOnDemandEnabled,
            released: TunnelController.isMarkedReleased(manager)
        ) else {
            releaseOwed = false
            completion(nil)
            return
        }
        saveConfiguration(
            manager, stage: "on_demand_disable", retryStale: activation == nil, refused: refused,
            configure: {
                $0.isOnDemandEnabled = false
                TunnelController.markReleased($0, activation: activation)
                submitting?(ConfigurationContext($0))
            }
        ) { error in
            if let error = error {
                self.log.error("release not saved: \(error.code, privacy: .public)")
            } else {
                self.releaseOwed = false
            }
            completion(error)
        }
    }

    /// An identity was removed while no session ran, or the one that runs
    /// did not answer: the provider may keep a restore record that connects
    /// with it. A new epoch is saved, after which the provider uses no
    /// earlier record, also that of another protocol, which only the next
    /// connection replaces. After a release there is nothing left to renew,
    /// and the configuration of another macOS account holds an identity of
    /// that one. A failed read or write is reported to the caller, retried
    /// here, on application launch, and before another connection.
    func forgetRestoreRecord(completion: @escaping (TunnelError?) -> Void) {
        let known = Set(pendingEpochs)
        if known.isEmpty {
            environment.defaults.set([UUID().uuidString], forKey: Self.pendingInvalidationKey)
        }
        let finish: (TunnelError?) -> Void = { error in
            if error == nil {
                self.environment.defaults.removeObject(forKey: Self.pendingInvalidationKey)
            } else {
                self.retryInvalidation()
            }
            completion(error)
        }
        func eligible(_ manager: NETunnelProviderManager) -> Bool {
            !Self.isMarkedReleased(manager) && !Self.isOfAnotherUser(manager)
        }
        loadManagers(create: false) { result in
            let managers: [NETunnelProviderManager]
            switch result {
            case .failure(let error): finish(error); return
            case .success(let all): managers = all.filter(eligible)
            }
            let read = self.lastAnsweredRead
            let unavailable = TunnelError("runtime_status_unavailable")
            var epochs = Set<String>()
            var writes: [(NETunnelProviderManager, ConfigurationContext, String)] = []
            for manager in managers {
                if let epoch = Self.epoch(manager), known.contains(epoch), epochs.insert(epoch).inserted {
                    continue
                }
                let epoch = UUID().uuidString
                epochs.insert(epoch)
                writes.append((manager, ConfigurationContext(manager), epoch))
            }
            guard !writes.isEmpty else { finish(nil); return }
            self.environment.defaults.set(Array(epochs), forKey: Self.pendingInvalidationKey)
            func verify() {
                self.loadManagers(create: false) { result in
                    switch result {
                    case .failure(let error): finish(error)
                    case .success(let all):
                        let current = all.filter(eligible)
                        let saved = Set(current.compactMap(Self.epoch))
                        finish(saved.count == current.count && saved.isSubset(of: epochs) ? nil : unavailable)
                    }
                }
            }
            func write(_ index: Int, firstError: TunnelError?) {
                guard self.lastAnsweredRead == read else { finish(firstError ?? unavailable); return }
                guard index < writes.count else {
                    if let error = firstError { finish(error) } else { verify() }
                    return
                }
                let (manager, expected, epoch) = writes[index]
                guard ConfigurationContext(manager) == expected, eligible(manager) else {
                    write(index + 1, firstError: firstError ?? unavailable)
                    return
                }
                self.saveConfiguration(
                    manager, stage: "vpn_configuration", invalidationRead: read,
                    configure: {
                        guard let configuration = $0.protocolConfiguration as? NETunnelProviderProtocol else { return }
                        var fields = configuration.providerConfiguration ?? [:]
                        fields[TunnelIPC.configurationEpochKey] = epoch
                        configuration.providerConfiguration = fields
                        $0.protocolConfiguration = configuration
                    }
                ) { error in
                    let failure: TunnelError? = error ?? (Self.epoch(manager) == epoch ? nil : unavailable)
                    self.log.info("restore invalidation: \(failure?.code ?? "saved", privacy: .public)")
                    write(index + 1, firstError: firstError ?? failure)
                }
            }
            write(0, firstError: nil)
        }
    }

    private func retryInvalidation() {
        guard !invalidationRetryScheduled else { return }
        invalidationRetryScheduled = true
        DispatchQueue.main.asyncAfter(deadline: .now() + 15) { [weak self] in
            guard let self = self else { return }
            self.invalidationRetryScheduled = false
            guard self.pendingInvalidation != nil else { return }
            let queued = self.enqueue { done in
                guard self.pendingInvalidation != nil else { done(); return }
                self.forgetRestoreRecord { _ in done() }
            }
            if !queued { self.retryInvalidation() }
        }
    }

    /// The configuration read last carries the release marker while its
    /// session still runs.
    private var disconnectUnfinished: Bool {
        guard let manager = manager else { return false }
        return ExternalStop.leavesDisconnectUnfinished(
            released: TunnelController.isMarkedReleased(manager), status: self.environment.status(manager))
    }

    /// At launch: a Disconnect that an earlier process of the application
    /// did not finish is finished first, before any request of Dart. The
    /// user's own connection, when it came first, has removed the marker.
    private func finishInterruptedDisconnect() {
        guard disconnectUnfinished, let manager = manager else { return }
        let target = disconnectTarget(manager)
        let accepted = enqueue { done in
            guard self.disconnectUnfinished, let current = self.manager, self.matches(current, target) else {
                done()
                return
            }
            self.finishDisconnect(completion: done)
        }
        if !accepted { log.error("interrupted disconnect not finished: too many operations") }
    }

    /// ExplicitDisconnect.afterSessionCameUp for the configuration read last.
    private var afterSessionCameUp: ExplicitDisconnect.AfterSessionCameUp {
        if releaseOwed && !disconnectUnfinished && manager.map(Self.profileIdentity) != owedProfile {
            return .giveUp
        }
        return ExplicitDisconnect.afterSessionCameUp(
            running: TunnelController.isRunning(vpnStatus),
            owed: releaseOwed,
            released: disconnectUnfinished,
            ofAnotherUser: manager.map { TunnelController.isOfAnotherUser($0) } ?? false,
            isTheOneDisconnected: disconnectedAnotherUserAt.map {
                AppLifecycle.shared.hasStayedActive(since: $0)
            } ?? false
        )
    }

    /// A session came up although the user disconnected, before the release
    /// was saved or while it was: that Disconnect is finished, unless the
    /// session is another account's (ExplicitDisconnect.afterSessionCameUp).
    private func finishOwedDisconnect() {
        guard let manager = manager else { return }
        let target = disconnectTarget(manager)
        let accepted = enqueue { done in
            self.isFinishingDisconnect = true
            let end: () -> Void = {
                self.isFinishingDisconnect = false
                done()
            }
            // Read again: another account may have saved its connection.
            self.loadManager(create: false) { result in
                guard case .success(let current?) = result, self.matches(current, target) else {
                    end()
                    return
                }
                switch self.afterSessionCameUp {
                case .finish:
                    self.finishDisconnect(completion: end)
                case .giveUp:
                    self.releaseOwed = false
                    end()
                case .nothing:
                    end()
                }
            }
        }
        if !accepted { log.error("session after a disconnect not ended: too many operations") }
    }

    /// Ends a session left running by an earlier Disconnect, or started
    /// again after it, whichever family owns it, then reports it like a stop
    /// made outside the application: the window shows it disconnected and
    /// does not reconnect by itself. Not while macOS still refuses to save
    /// the release: the window says so since that Disconnect, and such a stop
    /// would take the message away. In an operation.
    private func finishDisconnect(completion: @escaping () -> Void) {
        guard let manager = manager else { completion(); return }
        let target = disconnectTarget(manager)
        log.info("finishing an interrupted disconnect")
        let owed = releaseOwed
        let finish: (TunnelError?) -> Void = { error in
            if let error = error {
                self.log.error("interrupted disconnect: \(error.code, privacy: .public)")
            }
            if error == nil, !TunnelController.isRunning(self.vpnStatus), !(owed && self.releaseOwed) {
                self.latchStoppedOutsideApp("interrupted_disconnect")
            }
            completion()
        }
        let family = TunnelFamily.of(savedOwner ?? TunnelOwner.none)
        performDisconnect(
            family: family, stopTimeoutCode: "tunnel_failure", onlyCurrentUser: false,
            required: target, completion: finish)
    }

    /// suspendForMigration: stops the engine and keeps the session (no
    /// session: nothing to do).
    func suspendForMigration(family: TunnelFamily, completion: @escaping (TunnelError?) -> Void) {
        withManager(unavailable: { completion(TunnelError("runtime_status_unavailable")) }) { manager in
            guard let manager = manager, TunnelController.isRunning(self.environment.status(manager)) else {
                completion(nil)
                return
            }
            guard !TunnelController.isOfAnotherUser(manager) else {
                completion(TunnelError("runtime_owned_by_another_user"))
                return
            }
            self.send(
                method: family.method("suspendForMigration"), args: nil, secret: nil,
                timeout: Timeout.control, boundTo: manager
            ) { reply in
                if case .failure(let error) = reply { completion(error) } else { completion(nil) }
            }
        }
    }

    // MARK: Status

    /// Status of the configuration's connection (main queue).
    var vpnStatus: NEVPNStatus { manager.map(self.environment.status) ?? .invalid }

    /// Status of the configuration's connection, loading the configuration
    /// first when it has not been read yet.
    func currentStatus(unavailable: (() -> Void)? = nil, completion: @escaping (NEVPNStatus) -> Void) {
        withManager(unavailable: unavailable) { manager in
            completion(manager.map(self.environment.status) ?? .invalid)
        }
    }

    var isOnDemandEnabled: Bool { manager?.isOnDemandEnabled ?? false }

    /// An engine of another user never uses this user's Keychain. Local
    /// cleanup can proceed without ending or suspending that engine.
    var sessionOfAnotherUser: Bool { manager.map(TunnelController.isOfAnotherUser) ?? false }

    /// macOS starts the session again should it end.
    var hasArmedRule: Bool { manager.map { TunnelController.isRuleArmed($0) } ?? false }

    private var savedProviderConfiguration: [String: Any]? {
        manager.flatMap { TunnelController.providerConfiguration($0) }
    }

    private static func providerConfiguration(_ manager: NETunnelProviderManager) -> [String: Any]? {
        (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
    }

    /// The epoch that the requests to the provider carry.
    private static func epoch(_ manager: NETunnelProviderManager) -> String? {
        SavedEpoch.of(providerConfiguration(manager))
    }

    /// Persistent, non-secret identity for a deferred release or removal.
    private static func profileIdentity(_ manager: NETunnelProviderManager) -> [String: String] {
        let saved = providerConfiguration(manager)
        return [
            "user": saved?[TunnelIPC.configurationUserKey] as? String ?? "",
            "epoch": SavedEpoch.of(saved) ?? "",
            "owner": saved?[TunnelIPC.configurationOwnerKey] as? String ?? "",
        ]
    }

    /// Only our own successful write may advance a pending operation to a
    /// new epoch. Record it before the follow-up reload, which can fail.
    private func didSaveProfile(from before: [String: String], to submitted: [String: String]) {
        guard before != submitted, before["user"] == submitted["user"] else { return }
        if let ticket = pendingRemovals.firstIndex(of: before) { pendingRemovals[ticket] = submitted }
        if stoppedProfile == before { stoppedProfile = submitted }
        if owedProfile == before { owedProfile = submitted }
    }

    /// The on-demand rule is on, and macOS and the provider act on it: the
    /// configuration is enabled and no Disconnect released it.
    private static func isRuleArmed(_ manager: NETunnelProviderManager) -> Bool {
        manager.isOnDemandEnabled && manager.isEnabled && !isMarkedReleased(manager)
    }

    /// OnDemandRule.isMissing for `manager`, unless the session was asked to
    /// end or belongs to another account's desktop, which looks after it.
    private func isRuleMissing(_ manager: NETunnelProviderManager) -> Bool {
        guard !releaseOwed, pendingRemovals.isEmpty, !TunnelController.isOfAnotherUser(manager),
              !AppLifecycle.shared.isUserSessionInactive else { return false }
        let protection = TunnelController.providerConfiguration(manager)?[TunnelIPC.configurationProtectionKey]
            as? [String: Any]
        return OnDemandRule.isMissing(
            status: self.environment.status(manager),
            enabled: manager.isEnabled,
            onDemand: manager.isOnDemandEnabled,
            killSwitch: protection?["killSwitch"] as? Bool ?? false,
            released: TunnelController.isMarkedReleased(manager)
        )
    }

    /// OnDemandRule.blocksWithoutSession for the saved rule.
    private var blocksWithoutSession: Bool {
        // Asked first: every read counts the time.
        let unanswered = ruleIsUnanswered()
        guard let manager = manager, !releaseOwed, !stoppedOutsideApp else { return false }
        return OnDemandRule.blocksWithoutSession(
            startFailed: startFailedUnderRule,
            unanswered: unanswered,
            armed: TunnelController.isRuleArmed(manager),
            includeAllNetworks: savedIncludeAllNetworks
        )
    }

    /// UnansweredRule for the saved rule, at every status change and every
    /// read of the window.
    @discardableResult
    private func ruleIsUnanswered() -> Bool {
        let status = vpnStatus
        return unansweredRule.note(
            waiting: hasArmedRule && status != .connected && status != .reasserting,
            now: ProcessInfo.processInfo.systemUptime
        )
    }

    /// The macOS account that last prepared or connected is not this one.
    private static func isOfAnotherUser(_ manager: NETunnelProviderManager) -> Bool {
        AutomaticResume.isAnotherUser(providerConfiguration(manager)?[TunnelIPC.configurationUserKey] as? String)
    }

    /// Owner saved with the configuration (last prepare or connect).
    var savedOwner: TunnelOwner? {
        guard let raw = savedProviderConfiguration?[TunnelIPC.configurationOwnerKey] as? String else {
            return nil
        }
        return TunnelOwner(rawValue: raw)
    }

    /// Protection saved with the configuration.
    var savedProtection: TunnelProtectionSettings? {
        guard let values = savedProviderConfiguration?[TunnelIPC.configurationProtectionKey] as? [String: Any] else {
            return nil
        }
        return TunnelProtectionSettings(
            killSwitch: values["killSwitch"] as? Bool ?? true,
            dnsProtection: values["dnsProtection"] as? Bool ?? true,
            webRtcProtection: values["webRtcProtection"] as? Bool ?? true,
            ipv4Only: values["ipv4Only"] as? Bool ?? false,
            allowLocalNetwork: values["allowLocalNetwork"] as? Bool ?? false
        )
    }

    /// includeAllNetworks of the saved configuration: what the system
    /// actually enforces outside the provider.
    var savedIncludeAllNetworks: Bool {
        (manager?.protocolConfiguration as? NETunnelProviderProtocol)?.includeAllNetworks ?? false
    }

    /// Whether the running session blocks traffic while it is not tunnelled:
    /// includeAllNetworks, or the kill switch of a split policy
    /// (enforceRoutes), whose standby still claims the default routes and
    /// DNS (RoutePlanner).
    var savedKillSwitch: Bool {
        savedIncludeAllNetworks || (savedProtection?.killSwitch ?? false)
    }

    /// Intent only. A session that has taken no request yet has no options.
    /// Only the provider can acknowledge the plan that implements this intent.
    static func holdsKillSwitch(_ session: TunnelSessionStatus, saved: Bool, includeAllNetworks: Bool) -> Bool {
        guard session.owner != .none else { return saved }
        return includeAllNetworks || session.killSwitch
    }

    /// session.status of the running provider.
    func sessionStatus(
        timeout: TimeInterval = Timeout.status,
        mutationProbe: Bool = false,
        expectedUser: String? = nil,
        completion: @escaping (Result<TunnelSessionStatus, TunnelError>) -> Void
    ) {
        let args: JSONValue? = mutationProbe ? .object(["mutationProbe": .bool(true)]) : nil
        let secret = expectedUser.map { JSONValue.object(["expectedUser": .string($0)]) }
        send(method: TunnelMethod.sessionStatus, args: args, secret: secret, timeout: timeout) { result in
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let value):
                guard let data = try? JSONEncoder().encode(value),
                      let status = try? JSONDecoder().decode(TunnelSessionStatus.self, from: data) else {
                    completion(.failure(TunnelError("broker_protocol_error")))
                    return
                }
                completion(.success(status))
            }
        }
    }

    /// Whether a running session's engine belongs to `family` and runs.
    /// No session: false. A status read failure: nil (unknown).
    func engineRunning(
        where predicate: @escaping (TunnelSessionStatus) -> Bool,
        completion: @escaping (Bool?) -> Void
    ) {
        withManager(unavailable: { completion(nil) }) { manager in
            guard let manager = manager, !TunnelController.isOfAnotherUser(manager),
                  TunnelController.isRunning(self.environment.status(manager)) else {
                completion(false)
                return
            }
            self.sessionStatus { result in
                switch result {
                case .success(let status): completion(predicate(status))
                case .failure: completion(nil)
                }
            }
        }
    }

    /// networkProtectionStatus per wireguard-channel §14.10, filtered by the
    /// channel's family. A preferences read failure is unknown. A tunnel
    /// must be confirmed. `stoppedOutsideApp` (macOS only) is true while no session
    /// runs after a stop made outside the application, and while the
    /// system's own restart attempt of such a session is being refused;
    /// false whenever a session runs. Traffic that macOS is expected to block
    /// without a session, after a failed start or because none answers the
    /// on-demand rule, is reported like a standby, so that the window says so
    /// and offers Disconnect; `blockedWithoutSession` tells it from a session
    /// whose extension is silent. `onDemandArmed` (macOS only): nothing runs nor
    /// is reported as blocked, but the rule may start this account's session
    /// at any moment.
    /// `configurationRequestOpen` (macOS only): the operation under way waits
    /// for the user to answer macOS, which asks to add the configuration.
    /// `ownedByAnotherUser`: the session that runs, or
    /// that this rule asks for, was connected from another macOS account,
    /// with the settings of that one.
    func networkProtectionStatus(
        family: TunnelFamily,
        completion: @escaping (Result<[String: JSONValue], TunnelError>) -> Void
    ) {
        let inactive: [String: JSONValue] = [
            "active": .bool(false),
            "killSwitch": .bool(false),
            "phase": .string("inactive"),
            "ownedByAnotherUser": .bool(false),
            "runtimeAbsent": .bool(false),
            "stoppedOutsideApp": .bool(false),
            "onDemandArmed": .bool(false),
            "blockedWithoutSession": .bool(false),
            "configurationRequestOpen": .bool(false),
            "splitTunnelRangesUnrouted": .bool(false),
            "sessionOwner": .null,
            "sessionGeneration": .null,
            "appliedSplitMode": .null,
            "appliedIpv4Only": .null,
            "hasRouteExceptions": .null,
            "killSwitchVerified": .bool(false),
        ]
        let stopped: () -> [String: JSONValue] = {
            var reply = inactive
            reply["stoppedOutsideApp"] = .bool(self.stoppedOutsideApp)
            reply["configurationRequestOpen"] = .bool(self.configurationRequestOpen)
            // Asked for both families: every read counts the time.
            let blocks = self.blocksWithoutSession
            guard let manager = self.manager, family.reports(self.savedOwner ?? TunnelOwner.none) else {
                return reply
            }
            let ofAnotherUser = TunnelController.isOfAnotherUser(manager)
            if blocks {
                reply["active"] = .bool(true)
                reply["killSwitch"] = .bool(true)
                reply["phase"] = .string("prepared")
                reply["ownedByAnotherUser"] = .bool(ofAnotherUser)
                reply["blockedWithoutSession"] = .bool(true)
            } else {
                reply["onDemandArmed"] = .bool(OnDemandRule.startsWithoutTheWindow(
                    armed: TunnelController.isRuleArmed(manager),
                    stopOwed: self.releaseOwed,
                    stoppedOutsideApp: self.stoppedOutsideApp,
                    ofAnotherUser: ofAnotherUser
                ))
            }
            return reply
        }
        withManager(allowInactiveGroup: true, unavailable: {
            completion(.failure(TunnelError("runtime_status_unavailable")))
        }) { manager in
            guard let manager = manager, TunnelController.isRunning(self.environment.status(manager)) else {
                completion(.success(stopped()))
                return
            }
            if self.isFinishingDisconnect {
                // Its end is a moment away.
                completion(.success(stopped()))
                return
            }
            if self.environment.status(manager) == .connecting && !self.operationRunning &&
                (self.stoppedOutsideApp || self.releaseOwed || TunnelController.isMarkedReleased(manager) ||
                    self.blocksWithoutSession) {
                // On-demand trying again, or macOS making a start again that
                // was given up: the provider refuses it, or no attempt has
                // brought a session up yet.
                completion(.success(stopped()))
                return
            }
            let epoch = TunnelController.epoch(manager)
            let connectedAt = self.environment.connectedAt(manager)
            let otherUser = TunnelController.isOfAnotherUser(manager)
            self.sessionStatus { result in
                let status = self.environment.status(manager)
                guard TunnelController.isRunning(status), !self.isFinishingDisconnect else {
                    completion(.success(stopped()))
                    return
                }
                guard let current = self.manager, TunnelController.epoch(current) == epoch,
                      connectionDatesMatch(self.environment.connectedAt(current), connectedAt),
                      TunnelController.isOfAnotherUser(current) == otherUser else {
                    completion(.failure(TunnelError("runtime_status_unavailable")))
                    return
                }
                var reply = inactive
                reply["active"] = .bool(true)
                reply["killSwitch"] = .bool(self.savedKillSwitch)
                reply["ownedByAnotherUser"] = .bool(
                    self.manager.map { TunnelController.isOfAnotherUser($0) } ?? false)
                switch result {
                case .success(let session):
                    reply["killSwitch"] = .bool(TunnelController.holdsKillSwitch(
                        session, saved: self.savedKillSwitch, includeAllNetworks: self.savedIncludeAllNetworks))
                    guard family.reports(session.owner) else {
                        completion(.success(inactive))
                        return
                    }
                    let tunnel = status == .connected && session.phase == .tunnel
                    reply["sessionOwner"] = .string(session.owner.rawValue)
                    if let generation = session.sessionGeneration, !generation.isEmpty {
                        reply["sessionGeneration"] = .string(generation)
                        if status == .connected, let applied = session.appliedProtection,
                           (session.phase == .standby && !session.engineRunning || tunnel && session.engineRunning) {
                            reply["appliedSplitMode"] = .string(applied.splitMode)
                            reply["appliedIpv4Only"] = .bool(session.ipv4Only)
                            reply["hasRouteExceptions"] = .bool(applied.hasRouteExceptions)
                            let requested = reply["killSwitch"]?.boolValue == true && session.killSwitch
                            reply["killSwitchVerified"] = .bool(requested && applied.killSwitchVerified)
                        }
                    }
                    reply["phase"] = .string(tunnel ? "tunnel" : "prepared")
                    reply["splitTunnelRangesUnrouted"] = .bool(tunnel && session.splitTunnelRangesUnrouted == true)
                case .failure:
                    guard family.reports(self.savedOwner ?? TunnelOwner.none) else {
                        completion(.success(inactive))
                        return
                    }
                    reply["phase"] = .string("prepared")
                }
                completion(.success(reply))
            }
        }
    }

    /// isConnected: a verified tunnel of the family (phase tunnel, engine
    /// running, healthy peer). A status read failure is
    /// `runtime_status_unavailable`, which Dart counts as a failure, not a
    /// drop.
    func isConnected(family: TunnelFamily, completion: @escaping (Result<Bool, TunnelError>) -> Void) {
        withManager(allowInactiveGroup: true, unavailable: {
            completion(.failure(TunnelError("runtime_status_unavailable")))
        }) { manager in
            guard let manager = manager, self.environment.status(manager) == .connected else {
                completion(.success(false))
                return
            }
            self.sessionStatus { result in
                switch result {
                case .failure:
                    completion(.failure(TunnelError("runtime_status_unavailable")))
                case .success(let status):
                    let tunnel = status.phase == .tunnel && status.engineRunning
                    switch family {
                    case .wireguard:
                        completion(.success(tunnel && status.owner.isWireGuardFamily && status.peerHealthy == true))
                    case .openvpn:
                        completion(.success(tunnel && status.owner == .openvpn && status.peerHealthy != false))
                    }
                }
            }
        }
    }

    /// trafficStatistics: {received, sent} from the provider, or null.
    func trafficStatistics(
        family: TunnelFamily,
        allowsReasserting: Bool,
        completion: @escaping (JSONValue) -> Void
    ) {
        withManager { manager in
            let status = manager.map(self.environment.status) ?? .invalid
            // The provider checks its current owner. The last prepare in
            // preferences can belong to a different engine after a restore.
            guard status == .connected || (allowsReasserting && status == .reasserting) else {
                completion(.null)
                return
            }
            self.send(
                method: family.method("trafficStatistics"), args: nil, secret: nil,
                timeout: Timeout.traffic
            ) { result in
                guard case .success(let value) = result,
                      let received = value["received"]?.intValue, received >= 0,
                      let sent = value["sent"]?.intValue, sent >= 0 else {
                    completion(.null)
                    return
                }
                completion(.object(["received": .int(received), "sent": .int(sent)]))
            }
        }
    }

    private func disconnectStatus(
        _ manager: NETunnelProviderManager,
        asks: Bool,
        expectedUser: String?,
        completion: @escaping (Result<TunnelSessionStatus?, TunnelError>) -> Void
    ) {
        guard asks, TunnelController.isRunning(self.environment.status(manager)) else {
            completion(.success(nil))
            return
        }
        sessionStatus(mutationProbe: true, expectedUser: expectedUser) { result in
            completion(result.map(Optional.some))
        }
    }

    /// Main-queue identity of the observed configuration. The extension
    /// separately checks the owner of the running engine. Only the comparison
    /// result goes into the diagnostic, never the uid or epoch.
    struct DiagnosticSession: Equatable {
        let manager: ObjectIdentifier
        let epoch: String?
        let user: String?

        var ownedByAnotherUser: Bool? {
            guard let user = user, !user.isEmpty else { return nil }
            return AutomaticResume.isAnotherUser(user)
        }
    }

    var diagnosticSession: DiagnosticSession? {
        dispatchPrecondition(condition: .onQueue(.main))
        guard let manager = manager, TunnelController.isRunning(manager.connection.status) else { return nil }
        let saved = TunnelController.providerConfiguration(manager)
        return DiagnosticSession(manager: ObjectIdentifier(manager), epoch: SavedEpoch.of(saved),
                                 user: saved?[TunnelIPC.configurationUserKey] as? String)
    }

    /// `network_extension` of the local diagnostic: why no connection may be
    /// possible, known without a session nor an attempt. Closed words and
    /// flags only (lib/core/diagnostics_support.dart). Main queue.
    func diagnosticReport() -> [String: Any] {
        dispatchPrecondition(condition: .onQueue(.main))
        let activator = SystemExtensionActivator.shared
        var result: [String: Any] = [
            "state": activator.state.rawValue,
            "removed": activator.isRemoved,
            "configured": manager != nil && managerSaved,
            "on_demand": hasArmedRule,
            "stopped_outside_app": stoppedOutsideApp,
        ]
        if let error = activator.lastError { result["last_error"] = error.code }
        return result
    }

    static func isRunning(_ status: NEVPNStatus) -> Bool {
        switch status {
        case .invalid, .disconnected: return false
        default: return true
        }
    }

    private static func isInTransition(_ status: NEVPNStatus) -> Bool {
        status == .connecting || status == .disconnecting
    }

    // MARK: Notifications

    private func statusDidChange(of connection: NEVPNConnection?) {
        if manager == nil && started && !managerLoaded {
            // Every read creates connections, whose first status is announced
            // too. Only a session can select one of several configurations.
            if let connection = connection, TunnelController.isRunning(connection.status) {
                loadManager(create: false) { _ in }
            }
            return
        }
        storeStatus()
        // Before the waits that this status ends: they look at its outcome.
        observeExternalStop()
        runPollers()
        checkOnDemandRule()
    }

    /// A session that ends, or a start that the provider refuses, without a
    /// request of this application (ExternalStop). Every .disconnected
    /// notification reads the last disconnect error: a refused start can go
    /// from connecting to disconnected before its first notification is
    /// handled, so no edge is required for the provider's refusal, but one
    /// that may be an earlier refusal is not trusted (ObservedSessions).
    /// A clean stop needs a session that was up and is decided like the
    /// other stops by the running operation (noteExternalStop), unless the
    /// system extension may have been replaced meanwhile (an update also
    /// stops the session cleanly). Never while this application stops the
    /// session, or while the user session ends or is switched out (logout,
    /// restart, shutdown, fast user switch: the protection comes back
    /// afterwards). Not on .invalid: a removed configuration is seen by
    /// loadManager.
    private func observeExternalStop() {
        let status = vpnStatus
        let wasUp = sessions.isUp
        let notice = sessions.note(status)
        // Once activated, the extension is not replaced again; an operation
        // that began before that may have replaced it.
        let extensionKept = environment.extensionActivated() &&
            (!operationRunning || extensionActivatedBeforeOperation)
        if status == .connected || status == .reasserting {
            startFailedUnderRule = false
            if appStops == 0 { resumesSession = true }
            if !wasUp {
                ruleCheckPending = true
                // The release may have been saved while the session was
                // already coming up.
                if afterSessionCameUp != .nothing {
                    finishOwedDisconnect()
                } else if !operationRunning {
                    // Another account may have connected, with its own
                    // settings.
                    configurationDidChange()
                }
            }
        } else if notice.endedRunning && !extensionKept {
            // macOS may give the stop of an update the user's reason.
            resumesSession = false
        }
        if isAutomaticResume { outsideChangeSeen = true }
        if !TunnelController.isRunning(status) { disableOnDemandAfterExternalStop() }
        guard status == .disconnected, let manager = manager, mayObserveExternalStop else { return }
        // A disabled configuration is not restarted on demand.
        let restarts = manager.isOnDemandEnabled && manager.isEnabled
        let expected = Self.profileIdentity(manager)
        refusalChecks += 1
        environment.startFailure(manager) { error in
            DispatchQueue.main.async {
                self.refusalChecks -= 1
                let refused = TunnelError(systemError: error)?.code == RestorePolicy.stoppedOutsideApp
                let trusted = self.sessions.settle(notice, refused: refused)
                guard self.manager.map(Self.profileIdentity) == expected else { return }
                guard ExternalStop.latches(
                    error: error, endedRunning: refused ? !trusted : notice.endedRunning, restartsOnDemand: restarts
                ) else { return }
                if error == nil {
                    guard extensionKept, !TunnelController.isRunning(self.vpnStatus),
                          self.environment.extensionActivated() else { return }
                    self.noteExternalStop("user_stop")
                } else if self.vpnStatus != .connected && self.vpnStatus != .reasserting {
                    // Definitive, even while on-demand already tries again.
                    self.noteExternalStop(RestorePolicy.stoppedOutsideApp)
                }
            }
        }
    }

    /// No stop of this application is under way, and the user session is
    /// neither ending nor switched out.
    private var mayObserveExternalStop: Bool {
        appStops == 0 && !AppLifecycle.shared.isSessionEnding && !AppLifecycle.shared.isUserSessionInactive
    }

    /// A stop made outside the application (configuration removed or
    /// disabled, on-demand turned off, the provider's refusal of a start, a
    /// clean stop), as the running operation decides
    /// (ExternalStop.handling).
    private func noteExternalStop(_ cause: String) {
        // Refused starts after a Disconnect whose release is not saved yet
        // are that Disconnect's.
        guard mayObserveExternalStop, !releaseOwed else { return }
        switch ExternalStop.handling(during: operationRunning ? operationKind : nil) {
        case .latchNow: latchStoppedOutsideApp(cause)
        case .latchAfterOperation: deferredExternalStop = (cause, manager.map(Self.profileIdentity))
        case .ignore: break
        }
    }

    /// A stop made outside the application during the operation that just
    /// ended: latched, unless a session is up again.
    private func latchDeferredExternalStop() {
        guard let deferred = deferredExternalStop else { return }
        deferredExternalStop = nil
        guard mayObserveExternalStop, vpnStatus != .connected, vpnStatus != .reasserting,
              manager.map(Self.profileIdentity) == deferred.profile else { return }
        latchStoppedOutsideApp(deferred.cause)
    }

    /// Latches a stop made outside the application: reported to Dart by
    /// networkProtectionStatus, and on-demand goes off so that the system
    /// does not start the session again.
    private func latchStoppedOutsideApp(_ cause: String) {
        statusLock.lock()
        let first = !stoppedOutsideAppLatched
        stoppedOutsideAppLatched = true
        statusLock.unlock()
        if first {
            stoppedProfile = manager.map(Self.profileIdentity)
            log.info("stopped outside the application: \(cause, privacy: .public)")
        }
        disableOnDemandAfterExternalStop()
    }

    private func clearStoppedOutsideApp() {
        stoppedProfile = nil
        statusLock.lock()
        stoppedOutsideAppLatched = false
        statusLock.unlock()
    }

    /// While latched, or while a Disconnect still owes its release, and no
    /// session runs, the release is saved as after a Disconnect: on-demand
    /// off, and without includeAllNetworks, under which macOS may keep
    /// dropping traffic after the extension refused a start. Tried again on
    /// every status change until it holds.
    private func disableOnDemandAfterExternalStop() {
        guard !onDemandDisablePending, let manager = manager, owesRelease(manager) else { return }
        // An uninstall remembered at launch is latched before the first
        // manager is known. Bind once, before this work enters the queue.
        let expected = Self.profileIdentity(manager)
        if stoppedOutsideApp && stoppedProfile == nil { stoppedProfile = expected }
        guard (releaseOwed ? owedProfile : stoppedProfile) == expected else { return }
        onDemandDisablePending = true
        let accepted = enqueue { done in
            self.loadManager(create: false) { result in
                guard case .success(let loaded?) = result, Self.profileIdentity(loaded) == expected,
                      (self.releaseOwed ? self.owedProfile : self.stoppedProfile) == expected,
                      self.owesRelease(loaded) else {
                    self.onDemandDisablePending = false
                    done()
                    return
                }
                self.saveRelease(loaded) { _ in
                    self.onDemandDisablePending = false
                    done()
                }
            }
        }
        if !accepted { onDemandDisablePending = false }
    }

    private func owesRelease(_ manager: NETunnelProviderManager) -> Bool {
        guard stoppedOutsideApp || releaseOwed, managerSaved,
              !TunnelController.isRunning(self.environment.status(manager)) else { return false }
        return ExternalStop.owesRelease(
            onDemand: manager.isOnDemandEnabled,
            released: TunnelController.isMarkedReleased(manager),
            // The user's own Disconnect is saved whoever connected.
            ofAnotherUser: !releaseOwed && TunnelController.isOfAnotherUser(manager)
        )
    }

    /// Turns the on-demand rule on again for a kill-switch session left
    /// without it (OnDemandRule.isMissing): at launch, and when a session
    /// comes up. A rule turned off in System Settings while the session runs
    /// is left alone until the next of these.
    private func checkOnDemandRule() {
        guard ruleCheckPending, !operationRunning, operations.isEmpty, !reloadAfterOperation else { return }
        ruleCheckPending = false
        guard let manager = manager, isRuleMissing(manager) else { return }
        DispatchQueue.main.asyncAfter(deadline: .now() + TunnelController.ruleCheckDelay) {
            guard let manager = self.manager, self.isRuleMissing(manager) else { return }
            _ = self.enqueue { done in
                self.loadManager(create: false) { result in
                    guard case .success(let loaded?) = result, self.isRuleMissing(loaded) else {
                        done()
                        return
                    }
                    self.saveConfiguration(
                        loaded, stage: "on_demand_enable",
                        configure: { $0.isOnDemandEnabled = true }
                    ) { error in
                        self.log.info("on-demand rule put back: \(error?.code ?? "saved", privacy: .public)")
                        done()
                    }
                }
            }
        }
    }

    private func configurationDidChange() {
        guard started || managerLoaded else { return }
        if operationRunning {
            reloadAfterOperation = true
        } else {
            loadManager(create: false) { _ in }
        }
    }

    private func refreshStatus() {
        storeStatus()
        runPollers()
    }

    private func storeStatus() {
        let status = vpnStatus
        statusLock.lock()
        lockedStatus = status
        // A session came up: whatever stopped the last one is over.
        if status == .connected { stoppedOutsideAppLatched = false }
        statusLock.unlock()
        ruleIsUnanswered()
    }

    // MARK: Manager

    private func onMain(_ work: @escaping () -> Void) {
        if Thread.isMainThread { work() } else { DispatchQueue.main.async(execute: work) }
    }

    /// The cached manager (loaded once, then refreshed on configuration
    /// change notifications).
    private func withManager(
        allowInactiveGroup: Bool = false,
        unavailable: (() -> Void)? = nil,
        _ body: @escaping (NETunnelProviderManager?) -> Void
    ) {
        if managerLoaded {
            body(manager)
            return
        }
        loadManager(create: false, allowInactiveGroup: allowInactiveGroup) { result in
            switch result {
            case .success(let manager): body(manager)
            case .failure:
                if let unavailable = unavailable { unavailable() } else { body(nil) }
            }
        }
    }

    /// A preferences read is passive, including if interrupted saves have
    /// left extra copies. Only an explicit uninstall removes configurations.
    /// With `create`, a new unsaved manager is returned when none exists.
    private func loadManager(
        create: Bool,
        allowInactiveGroup: Bool = false,
        completion: @escaping (Result<NETunnelProviderManager?, TunnelError>) -> Void
    ) {
        loadManagers(create: create) { result in
            switch result {
            case .failure(let error): completion(.failure(error))
            case .success(let ours):
                guard self.managerLoaded else {
                    // Passive status can prove inactivity without choosing
                    // a manager. Never promote this aggregate to a cached
                    // absence that could authorize creating a new profile.
                    if allowInactiveGroup && !create && !ours.isEmpty && ours.allSatisfy({
                        Self.isMarkedReleased($0) && !$0.isOnDemandEnabled &&
                            !Self.isRunning(self.environment.status($0))
                    }) {
                        self.storeStatus()
                        completion(.success(nil))
                        return
                    }
                    completion(.failure(TunnelError("runtime_status_unavailable")))
                    return
                }
                completion(.success(create || !ours.isEmpty ? self.manager : nil))
            }
        }
    }

    /// A single running session takes precedence, then an armed rule, then
    /// a profile that has not been released. Between equals, the one that is
    /// enabled: macOS enables one VPN configuration at a time. Ties that
    /// remain cannot authorize a command.
    /// Invalidation and uninstall still need the complete set of managers.
    private func loadManagers(
        create: Bool,
        completion: @escaping (Result<[NETunnelProviderManager], TunnelError>) -> Void
    ) {
        nextRead &+= 1
        let read = nextRead
        self.environment.loadAll { managers, error in
            DispatchQueue.main.async {
                guard read > self.lastAnsweredRead else {
                    // Launch, a status probe and a preferences notification
                    // can all read concurrently. Never commit an older view.
                    completion(.failure(TunnelError("runtime_status_unavailable")))
                    return
                }
                self.lastAnsweredRead = read
                if let error = error {
                    self.managerLoaded = false
                    completion(.failure(TunnelController.configurationError(error, stage: "vpn_configuration", isNew: false)))
                    return
                }
                let identifier = TunnelController.providerBundleIdentifier
                let ours = (managers ?? []).filter {
                    ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == identifier
                }
                let running = ours.filter { TunnelController.isRunning(self.environment.status($0)) }
                let armed = ours.filter(Self.isRuleArmed)
                let unreleased = ours.filter { !Self.isMarkedReleased($0) }
                let candidates = [
                    running, armed, unreleased.filter { $0.isEnabled }, unreleased, ours.filter { $0.isEnabled }, ours,
                ].first { !$0.isEmpty } ?? []
                guard candidates.count <= 1 else {
                    self.manager = nil
                    self.managerSaved = false
                    self.managerLoaded = false
                    if self.retryRemovalAtLaunch {
                        self.retryRemovalAtLaunch = false
                        self.reconcileRemoval(ours)
                    }
                    completion(.success(ours))
                    return
                }
                let selected = candidates.first
                var externalStop: String?
                if let selected = selected {
                    let identity = Self.profileIdentity(selected)
                    if self.stoppedOutsideApp, let stopped = self.stoppedProfile, stopped != identity,
                       !Self.isMarkedReleased(selected) {
                        self.clearStoppedOutsideApp()
                    }
                    if self.releaseOwed, self.owedProfile != identity, !Self.isMarkedReleased(selected) {
                        self.releaseOwed = false
                    }
                    let sameProfile = self.managerSaved && self.manager.map(Self.profileIdentity) == identity
                    if sameProfile, self.manager?.isEnabled == true, !selected.isEnabled {
                        // Disabled outside the application (another VPN
                        // configuration was enabled), whatever the status:
                        // the extension releases, and a disabled
                        // configuration cannot run.
                        externalStop = "configuration_disabled"
                    } else if sameProfile, self.manager?.isOnDemandEnabled == true, !selected.isOnDemandEnabled,
                              !TunnelController.isRunning(self.environment.status(selected)) {
                        // On-demand turned off outside the application while
                        // no session runs (System Settings; macOS may also do
                        // it at a manual disconnect). While a session runs,
                        // its clean stop latches later (ExternalStop).
                        externalStop = "on_demand_disabled"
                    }
                    self.manager = selected
                    self.managerSaved = true
                } else if create {
                    if self.manager == nil || self.managerSaved {
                        // A saved configuration that is gone was removed
                        // outside the application: an automatic resume does
                        // not recreate it.
                        if self.managerSaved && self.manager != nil { externalStop = "configuration_removed" }
                        self.manager = NETunnelProviderManager()
                        self.managerSaved = false
                    }
                } else if self.managerSaved || !self.operationRunning {
                    // Removed from System Settings (or never created).
                    if self.managerSaved && self.manager != nil { externalStop = "configuration_removed" }
                    self.manager = nil
                    self.managerSaved = false
                }
                self.managerLoaded = true
                self.refreshStatus()
                if !self.sessions.isObserving {
                    // Nothing but the removal remembered at launch can be
                    // latched yet. A configuration of another account was
                    // saved after it: its block is not this removal's.
                    if let selected = selected, TunnelController.isOfAnotherUser(selected) {
                        self.clearStoppedOutsideApp()
                    }
                    self.sessions.note(self.vpnStatus)
                    self.resumesSession = self.sessions.isUp
                    self.ruleCheckPending = self.sessions.isUp
                    self.finishInterruptedDisconnect()
                    if self.environment.isRemoved() && self.stoppedOutsideApp {
                        // start() latched before there was a manager to release.
                        self.disableOnDemandAfterExternalStop()
                    }
                }
                if self.retryRemovalAtLaunch {
                    self.retryRemovalAtLaunch = false
                    self.reconcileRemoval(ours)
                }
                if let cause = externalStop { self.noteExternalStop(cause) }
                completion(.success(ours))
                self.checkOnDemandRule()
            }
        }
    }

    private func configure(
        _ manager: NETunnelProviderManager, plan: SessionPlan, onDemand: Bool,
        retainingUser: String? = nil
    ) {
        let configuration = (manager.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
        configuration.providerBundleIdentifier = TunnelController.providerBundleIdentifier
        configuration.serverAddress = TunnelController.configurationDescription
        var saved = plan.providerConfiguration(over: configuration.providerConfiguration)
        if let retainingUser = retainingUser { saved[TunnelIPC.configurationUserKey] = retainingUser }
        configuration.providerConfiguration = saved
        configuration.includeAllNetworks = plan.includeAllNetworks
        configuration.excludeLocalNetworks = plan.excludeLocalNetworks
        configuration.enforceRoutes = plan.enforceRoutes
        configuration.disconnectOnSleep = false
        if #available(macOS 13.3, *) {
            // With includeAllNetworks, APNs and the cellular services
            // (Wi-Fi calling, SMS, MMS) stay in the tunnel (Windows parity).
            // macOS still exempts its control plane, captive portal
            // negotiation, companion devices and, from macOS 14.4, device
            // communication (excludeDeviceCommunication keeps its default, as
            // Apple TN3158 asks): network-protection.md, "Known limitations".
            // Under enforceRoutes these flags do not apply: the routes decide.
            configuration.excludeAPNs = false
            configuration.excludeCellularServices = false
        }
        manager.protocolConfiguration = configuration
        manager.localizedDescription = TunnelController.configurationDescription
        manager.isEnabled = true
        let rule = NEOnDemandRuleConnect()
        rule.interfaceTypeMatch = .any
        manager.onDemandRules = [rule]
        manager.isOnDemandEnabled = onDemand
    }

    /// Settings that only take effect at session start.
    private func sessionSettingsDiffer(_ manager: NETunnelProviderManager, plan: SessionPlan) -> Bool {
        guard let configuration = manager.protocolConfiguration as? NETunnelProviderProtocol else { return true }
        return configuration.includeAllNetworks != plan.includeAllNetworks ||
            configuration.excludeLocalNetworks != plan.excludeLocalNetworks ||
            configuration.enforceRoutes != plan.enforceRoutes
    }

    private func configurationMatches(_ manager: NETunnelProviderManager, plan: SessionPlan, onDemand: Bool) -> Bool {
        guard let configuration = manager.protocolConfiguration as? NETunnelProviderProtocol,
              !sessionSettingsDiffer(manager, plan: plan),
              manager.isEnabled, manager.isOnDemandEnabled == onDemand,
              let saved = configuration.providerConfiguration else { return false }
        let expected = NSDictionary(dictionary: plan.providerConfiguration(over: saved))
        return NSDictionary(dictionary: saved).isEqual(expected)
    }

    /// Applies `configure`, saves and reloads (NE requires the reload before
    /// a start), as ConfigurationSave. Another VPN client saw macOS 26 and 27
    /// write the first configuration of a Mac again, about 50 ms after its
    /// save and without includeAllNetworks, and keep the next save. This was
    /// never tried with this application. So a new configuration is read half
    /// a second after its save, or once `attempt` is cancelled, and saved once
    /// more if macOS changed it.
    private func saveConfiguration(
        _ manager: NETunnelProviderManager,
        stage: String,
        attempt: ConnectAttempt? = nil,
        invalidationRead: UInt64? = nil,
        retryStale: Bool = true,
        refused: ((TunnelError) -> Void)? = nil,
        configure: @escaping (NETunnelProviderManager) -> Void,
        completion: @escaping (TunnelError?) -> Void
    ) {
        let isNew = invalidationRead == nil && !managerSaved
        // A provider probe or restart announcement can outlast the user's
        // decision to disable this profile. A release must remain possible.
        if isAutomaticResume, !isNew, invalidationRead == nil, stage != "on_demand_disable",
           !manager.isEnabled || stoppedOutsideApp {
            completion(TunnelError("connection_cancelled"))
            return
        }
        func current() -> Bool {
            if let read = invalidationRead { return self.lastAnsweredRead == read }
            return self.managerLoaded && self.manager === manager
        }
        guard current() else {
            completion(TunnelError("runtime_status_unavailable"))
            return
        }
        let before = ConfigurationContext(manager)
        let previousProfile = Self.profileIdentity(manager)
        let status = environment.status(manager)
        let connectedAt = environment.connectedAt(manager)
        var submitted: ConfigurationContext?
        ConfigurationSave.run(
            apply: {
                let onDemand = manager.isOnDemandEnabled
                let enabled = manager.isEnabled
                let rules = manager.onDemandRules
                let description = manager.localizedDescription
                // A copy: `configure` changes the object in place.
                let settings = manager.protocolConfiguration?.copy() as? NEVPNProtocol
                configure(manager)
                submitted = ConfigurationContext(manager)
                return {
                    manager.protocolConfiguration = settings
                    manager.localizedDescription = description
                    manager.onDemandRules = rules
                    manager.isEnabled = enabled
                    manager.isOnDemandEnabled = onDemand
                }
            },
            save: { done in
                self.configurationRequestOpen = isNew
                let submittedProfile = Self.profileIdentity(manager)
                self.environment.save(manager) { error in
                    DispatchQueue.main.async {
                        self.configurationRequestOpen = false
                        if error == nil {
                            if invalidationRead == nil { self.managerSaved = true }
                            self.didSaveProfile(from: previousProfile, to: submittedProfile)
                        }
                        guard isNew, error == nil else { done(error); return }
                        self.waitForStatus(manager, timeout: 0.5, attempt: attempt, decide: { _, _ in .pending }) { _ in
                            done(nil)
                        }
                    }
                }
            },
            reload: { done in
                // Nothing to read back from a configuration never saved.
                guard !isNew || self.managerSaved else {
                    done(nil)
                    return
                }
                self.environment.reload(manager) { error in
                    DispatchQueue.main.async {
                        if error != nil { self.managerLoaded = false }
                        self.refreshStatus()
                        done(error)
                    }
                }
            },
            isStale: { error in
                let nsError = error as NSError
                return retryStale && nsError.domain == TunnelController.vpnErrorDomain &&
                    nsError.code == TunnelController.configurationStale &&
                    !isNew && current() &&
                    ConfigurationContext(manager) == before &&
                    self.environment.status(manager) == status &&
                    self.environment.connectedAt(manager) == connectedAt &&
                    !(self.isAutomaticResume && self.stoppedOutsideApp)
            }
        ) { outcome in
            switch outcome {
            case .saved:
                // A successful write can also race another writer's change
                // before loadFromPreferences answers. It is not our plan.
                let read = ConfigurationContext(manager)
                guard current(), submitted == read else {
                    // Not saved again if this was cancelled, or if someone
                    // removed, disabled or took the configuration meanwhile.
                    // Nor under a session: it may run with what macOS had
                    // written, and would then pass for protected.
                    guard isNew, current(), attempt?.isCancelled == false,
                          !TunnelController.isRunning(self.environment.status(manager)),
                          read.enabled, read.values == submitted?.values else {
                        completion(TunnelError("connection_cancelled"))
                        return
                    }
                    self.log.info("macOS changed the new configuration: saving it again")
                    let unprotected = TunnelError.stage("network_protection_failed", "ne_options_mismatch")
                    self.saveConfiguration(manager, stage: stage, configure: configure) { error in
                        // Changed again, or a session started outside the
                        // application may run with what macOS had written.
                        // Nobody cancelled: the window says so.
                        let started = TunnelController.isRunning(self.environment.status(manager))
                        completion(started || error?.code == "connection_cancelled" ? unprotected : error)
                    }
                    return
                }
                completion(nil)
            case .reloadFailed(let error):
                self.log.error("configuration reload failed: \((error as NSError).code, privacy: .public)")
                completion(TunnelController.configurationError(error, stage: stage, isNew: false))
            case .refused(let error):
                self.log.error("configuration save failed: \((error as NSError).code, privacy: .public)")
                let failure = TunnelController.configurationError(error, stage: stage, isNew: isNew)
                refused?(failure)
                completion(failure)
            }
        }
    }

    // NEVPNErrorDomain codes (NEVPNError.Code).
    private static let vpnErrorDomain = "NEVPNErrorDomain"
    private static let configurationStale = 4
    private static let configurationReadWriteFailed = 5

    /// A refused "Add VPN Configurations" prompt surfaces as
    /// configurationReadWriteFailed on the first save.
    private static func configurationError(_ error: Error, stage: String, isNew: Bool) -> TunnelError {
        let nsError = error as NSError
        if isNew && nsError.domain == vpnErrorDomain && nsError.code == configurationReadWriteFailed {
            return TunnelError.stage("vpn_permission_denied", "vpn_configuration")
        }
        return TunnelError.stage("network_protection_failed", stage, osError: nsError.code)
    }

    // MARK: Session start and stop

    /// Waits while the session is connecting or disconnecting: a start or a
    /// stop made outside the running operation (outsideChangeSeen).
    private func settle(
        _ manager: NETunnelProviderManager,
        attempt: ConnectAttempt,
        completion: @escaping (Result<NETunnelProviderManager, TunnelError>) -> Void
    ) {
        var waited = false
        waitForStatus(manager, timeout: Timeout.sessionStart, attempt: attempt, decide: { status, _ in
            switch status {
            case .connecting, .disconnecting:
                waited = true
                self.outsideChangeSeen = true
                return .pending
            default:
                return .satisfied
            }
        }) { outcome in
            switch outcome {
            case .cancelled:
                completion(.failure(TunnelError("connection_cancelled")))
            case .timedOut, .failed:
                completion(.failure(TunnelError.stage("network_protection_failed", "session_start")))
            case .satisfied where !waited:
                completion(.success(manager))
            case .satisfied:
                // A notification about changed preferences can be deferred
                // while this operation is waiting. The completed transition
                // may now belong to a different user or configuration.
                self.loadManager(create: false) { result in
                    if case .failure(let error) = result { completion(.failure(error)); return }
                    guard !attempt.isCancelled, case .success(let current?) = result else {
                        completion(.failure(TunnelError("connection_cancelled")))
                        return
                    }
                    // Started again meanwhile, on demand for example: nobody
                    // cancelled this request.
                    guard !TunnelController.isInTransition(self.environment.status(current)) else {
                        completion(.failure(TunnelError.stage("network_protection_failed", "session_start")))
                        return
                    }
                    completion(.success(current))
                }
            }
        }
    }

    /// Starts a session with `prepare` as its first request, keeping an
    /// on-demand rule that is on (OnDemandRule.staysOn).
    private func startNewSession(
        _ manager: NETunnelProviderManager,
        plan: SessionPlan,
        prepare: TunnelRequest,
        attempt: ConnectAttempt,
        completion: @escaping (Result<Bool, TunnelError>) -> Void
    ) {
        if OnDemandRule.staysOn(killSwitch: plan.onDemand, armed: TunnelController.isRuleArmed(manager)) {
            startUnderRule(manager, plan: plan, prepare: prepare, attempt: attempt) { error in
                if let error = error {
                    let status = self.environment.status(manager)
                    self.startFailedUnderRule = status != .connected && status != .reasserting
                    completion(.failure(error))
                } else {
                    // On-demand may have started it first, without `prepare`.
                    completion(.success(false))
                }
            }
            return
        }
        // On-demand stays off until the session runs: an on-demand start
        // would race this start and lose its first request.
        saveConfiguration(
            manager, stage: "vpn_configuration", attempt: attempt,
            configure: { self.configure($0, plan: plan, onDemand: false) }
        ) { error in
            if let error = error {
                completion(.failure(error))
                return
            }
            guard !attempt.isCancelled else {
                completion(.failure(TunnelError("connection_cancelled")))
                return
            }
            self.isArmingRule = plan.onDemand
            let finish: (Result<Bool, TunnelError>) -> Void = { result in
                self.isArmingRule = false
                completion(result)
            }
            let starting = ConfigurationContext(manager)
            self.startSession(manager, request: prepare, attempt: attempt, underRule: false) { error in
                if let error = error {
                    guard self.managerLoaded, self.manager === manager,
                          ConfigurationContext(manager) == starting else {
                        finish(.failure(error))
                        return
                    }
                    self.retireFailedStart(manager, error: error) { finish(.failure(error)) }
                    return
                }
                guard plan.onDemand else {
                    finish(.success(true))
                    return
                }
                let epoch = TunnelController.epoch(manager)
                let connectedAt = self.environment.connectedAt(manager)
                self.saveConfiguration(
                    manager, stage: "on_demand_enable",
                    configure: { self.configure($0, plan: plan, onDemand: true) }
                ) { error in
                    guard let error = error else {
                        finish(.success(true))
                        return
                    }
                    self.settleFailedEnable(
                        error, plan: plan, epoch: epoch, connectedAt: connectedAt, completion: finish)
                }
            }
        }
    }

    /// A first session did not start: nothing blocked before it, and the
    /// failure is about to be reported. macOS may still make that start again
    /// by itself, with the same options, once a network is back: traffic
    /// would then stop, minutes later, behind a window that shows no VPN. The
    /// release is saved as after a Disconnect, so that the provider refuses
    /// it (RestorePolicy.isAbandoned), and a session that is up after all is
    /// stopped. The next prepare or connect saves the configuration again.
    /// Not for a resume, which goes on trying and which a release would
    /// refuse. One that startOnce stopped because it took too long no longer
    /// counts as a resume (stopSession): it is given up like a first start,
    /// and the next attempt may start again. Nor for a cancelled start whose
    /// session is already coming up: the kill switch then holds it.
    private func retireFailedStart(
        _ manager: NETunnelProviderManager,
        error: TunnelError,
        completion: @escaping () -> Void
    ) {
        guard OnDemandRule.retires(
            error, resumes: resumesSession, running: TunnelController.isRunning(self.environment.status(manager))
        ) else {
            completion()
            return
        }
        let before = ConfigurationContext(manager)
        saveRelease(manager) { failure in
            guard self.managerLoaded, self.manager === manager,
                  !TunnelController.isOfAnotherUser(manager),
                  failure == nil || ConfigurationContext(manager) == before else {
                completion()
                return
            }
            self.stopSession(manager, timeout: Timeout.failedConnectStop) { _ in completion() }
        }
    }

    /// Runs `body` once no session waits for its on-demand rule
    /// (isArmingRule), or after `timeout`: ending the application before
    /// that would leave a kill switch that a crash of the extension or a
    /// restart of the Mac ends.
    func whenRuleIsArmed(timeout: TimeInterval, _ body: @escaping () -> Void) {
        let timer = AwakeTimer()
        poll {
            guard !self.isArmingRule || timer.elapsed >= timeout else { return false }
            body()
            return true
        }
    }

    /// The rule could not be saved on, or the save could not be read back:
    /// what the preferences hold decides (OnDemandRule.afterFailedEnable). A
    /// kill switch that would not survive a crash or a reboot is not
    /// reported as prepared.
    private func settleFailedEnable(
        _ error: TunnelError,
        plan: SessionPlan,
        epoch: String?,
        connectedAt: Date?,
        completion: @escaping (Result<Bool, TunnelError>) -> Void
    ) {
        loadManager(create: false) { result in
            var saved: NETunnelProviderManager?
            if case .success(let loaded) = result { saved = loaded }
            if let manager = saved {
                guard TunnelController.epoch(manager) == epoch,
                      connectionDatesMatch(self.environment.connectedAt(manager), connectedAt),
                      self.configurationMatches(manager, plan: plan, onDemand: manager.isOnDemandEnabled) else {
                    completion(.failure(error))
                    return
                }
            }
            let running = saved.map { TunnelController.isRunning(self.environment.status($0)) } ?? false
            switch OnDemandRule.afterFailedEnable(saved: saved?.isOnDemandEnabled, running: running) {
            case .ready:
                completion(.success(true))
            case .keepSession:
                completion(.failure(error))
            case .stopSession:
                guard let manager = saved else {
                    completion(.failure(error))
                    return
                }
                self.stopSession(manager, timeout: Timeout.failedConnectStop) { _ in
                    completion(.failure(error))
                }
            }
        }
    }

    /// A start with the on-demand rule left on: nothing opens the block, not
    /// even the end of this application. Completes with nil once a session
    /// is up, started by on-demand or here.
    private func startUnderRule(
        _ manager: NETunnelProviderManager,
        plan: SessionPlan,
        prepare: TunnelRequest,
        attempt: ConnectAttempt,
        completion: @escaping (TunnelError?) -> Void
    ) {
        let start: () -> Void = {
            self.startSession(manager, request: prepare, attempt: attempt, underRule: true, completion: completion)
        }
        if configurationMatches(manager, plan: plan, onDemand: true) {
            start()
            return
        }
        saveConfiguration(
            manager, stage: "vpn_configuration",
            configure: { self.configure($0, plan: plan, onDemand: true) }
        ) { error in
            if let error = error { completion(error) } else { start() }
        }
    }

    private func updateRunningSession(
        _ manager: NETunnelProviderManager,
        plan: SessionPlan,
        prepare: TunnelRequest,
        attempt: ConnectAttempt,
        completion: @escaping (Result<Bool, TunnelError>) -> Void
    ) {
        // A prepare message can leave a running engine intact. Merely
        // changing the saved UID would misattribute it to the new desktop.
        let takeover = operationKind == .userRequest && TunnelController.isOfAnotherUser(manager)
        if takeover || sessionSettingsDiffer(manager, plan: plan) {
            restartSession(manager, plan: plan, prepare: prepare, attempt: attempt, completion: completion)
            return
        }
        if configurationMatches(manager, plan: plan, onDemand: plan.onDemand) {
            completion(.success(false))
            return
        }
        saveConfiguration(
            manager, stage: "vpn_configuration",
            configure: { self.configure($0, plan: plan, onDemand: plan.onDemand) }
        ) { error in
            if let error = error {
                completion(.failure(error))
            } else {
                completion(.success(false))
            }
        }
    }

    /// includeAllNetworks, excludeLocalNetworks and enforceRoutes apply at
    /// session start only: a running session with other values is stopped
    /// (its engine suspended first when a tunnel is up) and started again.
    /// With the kill switch, the on-demand rule stays on in between: macOS
    /// brings a session back whatever happens here and, without a split
    /// policy, is expected to drop traffic until then (OnDemandRule). The
    /// provider is told, because on-demand's start would be refused after a
    /// stop of the user: first, since nothing may change when it does not
    /// answer, and again once the settings are saved, since that can outlast
    /// the short time an announcement counts (RestorePolicy.restartWindowMs).
    private func restartSession(
        _ manager: NETunnelProviderManager,
        plan: SessionPlan,
        prepare: TunnelRequest,
        attempt: ConnectAttempt,
        completion: @escaping (Result<Bool, TunnelError>) -> Void
    ) {
        log.info("restarting the session for new protection settings")
        let unconfirmed = TunnelError.stage("network_protection_failed", "ne_options_mismatch")
        let original = ConfigurationContext(manager)
        let connectedAt = environment.connectedAt(manager)
        let previousUser = TunnelController.providerConfiguration(manager)?[TunnelIPC.configurationUserKey] as? String
        let takeover = operationKind == .userRequest && AutomaticResume.isAnotherUser(previousUser)
        // The same NE manager object can receive different preferences
        // while the provider answers a probe, suspension or announcement.
        func stillOriginal() -> Bool {
            guard self.managerLoaded, self.manager === manager else {
                completion(.failure(TunnelError("runtime_status_unavailable")))
                return false
            }
            guard ConfigurationContext(manager) == original,
                  self.environment.connectedAt(manager) == connectedAt else {
                completion(.failure(TunnelError(TunnelController.isOfAnotherUser(manager) ?
                    "runtime_owned_by_another_user" : "connection_cancelled")))
                return false
            }
            return true
        }
        let announce: (@escaping (TunnelError?) -> Void) -> Void = { done in
            guard plan.onDemand else {
                done(nil)
                return
            }
            self.send(
                method: TunnelMethod.sessionRestarting, args: nil, secret: nil, timeout: Timeout.cancel,
                boundTo: manager
            ) { reply in
                if case .failure(let error) = reply { done(error) } else { done(nil) }
            }
        }
        let restart: () -> Void = {
            guard stillOriginal() else { return }
            // Until stop is confirmed, a failed reload or timeout must
            // leave the live engine attributed to the old desktop. Keep the
            // fresh epoch so an on-demand start cannot restore its record.
            self.saveConfiguration(
                manager, stage: "vpn_configuration",
                configure: {
                    self.configure($0, plan: plan, onDemand: plan.onDemand, retainingUser: previousUser)
                }
            ) { error in
                if let error = error {
                    completion(.failure(error))
                    return
                }
                let expected = ConfigurationContext(manager)
                announce { _ in
                    self.verifyTransition(manager, expected: expected, connectedAt: connectedAt) { error in
                        if let error = error { completion(.failure(error)); return }
                        self.stopSession(manager, timeout: self.environment.sessionStopTimeout) { stopped in
                            guard stopped else {
                                completion(.failure(unconfirmed))
                                return
                            }
                            let start = {
                                self.startNewSession(
                                    manager, plan: plan, prepare: prepare, attempt: attempt, completion: completion
                                )
                            }
                            guard takeover else { start(); return }
                            // Only now may startNewSession write our UID.
                            self.verifyTransition(
                                manager, expected: expected, connectedAt: self.environment.connectedAt(manager)
                            ) { error in
                                if let error = error { completion(.failure(error)) } else { start() }
                            }
                        }
                    }
                }
            }
        }
        let begin: () -> Void = {
            guard stillOriginal() else { return }
            announce { error in
                if let error = error {
                    // Nothing changed: the session keeps its settings.
                    self.log.error("restart not announced: \(error.code, privacy: .public)")
                    completion(.failure(unconfirmed))
                } else {
                    restart()
                }
            }
        }
        // An explicitly requested takeover may replace the whole NE
        // session, but cannot suspend an engine owned by the other user
        // separately. Leave it running until the replacement was saved.
        if takeover {
            begin()
            return
        }
        sessionStatus { result in
            guard stillOriginal() else { return }
            guard case .success(let status) = result, status.phase == .tunnel else {
                begin()
                return
            }
            self.send(
                method: TunnelFamily.of(status.owner).method("suspendForMigration"),
                args: nil, secret: nil, timeout: Timeout.control, boundTo: manager
            ) { reply in
                if case .failure(let error) = reply {
                    completion(.failure(error))
                } else {
                    begin()
                }
            }
        }
    }

    /// A preferences notification can remain deferred for the full duration
    /// of a start or restart. Verify the actual manager before acting on it.
    private func verifyTransition(
        _ manager: NETunnelProviderManager, expected: ConfigurationContext, connectedAt: Date?,
        completion: @escaping (TunnelError?) -> Void
    ) {
        environment.reload(manager) { error in
            DispatchQueue.main.async {
                guard error == nil, self.manager === manager else {
                    self.managerLoaded = false
                    completion(TunnelError("runtime_status_unavailable"))
                    return
                }
                self.refreshStatus()
                guard ConfigurationContext(manager) == expected, self.environment.connectedAt(manager) == connectedAt else {
                    completion(TunnelError(TunnelController.isOfAnotherUser(manager) ?
                        "runtime_owned_by_another_user" : "connection_cancelled"))
                    return
                }
                completion(nil)
            }
        }
    }

    /// Starts the session with `request` as its first request, as often as
    /// OnDemandRule.afterFailedStart decides, and completes with nil once one
    /// is up. An automatic resume that would undo a stop made outside the
    /// application is refused, here for one seen while the configuration was
    /// saved, and by the provider for one that macOS did not report.
    /// `underRule`: the on-demand rule is on.
    private func startSession(
        _ manager: NETunnelProviderManager,
        request: TunnelRequest,
        attempt: ConnectAttempt,
        underRule: Bool,
        starts: Int = 1,
        completion: @escaping (TunnelError?) -> Void
    ) {
        guard !attempt.isCancelled else {
            completion(TunnelError("connection_cancelled"))
            return
        }
        let refuse: () -> Void = {
            self.log.info("automatic resume refused: stopped outside the application")
            completion(TunnelError("connection_cancelled"))
        }
        guard !isAutomaticResume || !stoppedOutsideApp else {
            refuse()
            return
        }
        let resumes = isAutomaticResume && resumesSession
        startOnce(manager, request: request, attempt: attempt, underRule: underRule, resumes: resumes) { outcome in
            guard case .failed(let error, trusted: let trusted) = outcome else {
                self.resumesSession = true
                completion(nil)
                return
            }
            // Without the rule, only a start that said so was refused.
            let refusable = self.isAutomaticResume && (underRule || resumes)
            switch OnDemandRule.afterFailedStart(
                error, automaticResume: refusable, trusted: trusted, starts: starts
            ) {
            case .startAgain:
                self.startSession(
                    manager, request: request, attempt: attempt, underRule: underRule,
                    starts: starts + 1, completion: completion
                )
            case .refuse:
                self.noteExternalStop(RestorePolicy.stoppedOutsideApp)
                refuse()
            case .fail(let error):
                completion(error)
            }
        }
    }

    /// One start with `request` in its start options, and `resumes`
    /// (TunnelIPC.startResumeKey), then a wait for the session to come up
    /// (SessionStartWait). A provider failure is read back with
    /// fetchLastDisconnectError, unless the session came up during that read.
    /// macOS may have started the session first, without `request`, or
    /// started it again since a failed start of this request: it is waited
    /// for. Under the rule, it goes on after a start that takes too long:
    /// that one is not stopped, since the provider would take the stop for
    /// the user's and refuse on-demand's next start.
    private func startOnce(
        _ manager: NETunnelProviderManager,
        request: TunnelRequest,
        attempt: ConnectAttempt,
        underRule: Bool,
        resumes: Bool,
        completion: @escaping (StartOutcome) -> Void
    ) {
        let expected = ConfigurationContext(manager)
        func verify(_ body: @escaping () -> Void) {
            self.verifyTransition(manager, expected: expected, connectedAt: self.environment.connectedAt(manager)) { error in
                if let error = error { completion(.failed(error, trusted: false)) } else { body() }
            }
        }
        var request = request
        request.epoch = TunnelController.epoch(manager)
        guard let data = try? request.encoded(), let json = String(data: data, encoding: .utf8) else {
            completion(.failed(TunnelError("invalid_request"), trusted: false))
            return
        }
        do {
            let status = self.environment.status(manager)
            let alreadyStarted = status == .connecting || status == .connected || status == .reasserting
            if !alreadyStarted {
                var options: [String: NSObject] = [TunnelIPC.startOptionKey: json as NSString]
                // A manual takeover can intentionally replace an older
                // configuration still visible to NetworkExtension. An
                // automatic start must match the saved desktop and epoch.
                if isAutomaticResume { options[TunnelIPC.startUserKey] = AutomaticResume.currentUser as NSString }
                if resumes { options[TunnelIPC.startResumeKey] = NSNumber(value: true) }
                try self.environment.start(manager, options)
            }
        } catch {
            log.error("session start refused: \((error as NSError).code, privacy: .public)")
            // On-demand's own start may be the reason: it is waited for.
            guard underRule, TunnelController.isRunning(self.environment.status(manager)) else {
                completion(.failed(TunnelError.stage(
                    "network_protection_failed", "session_start", osError: (error as NSError).code
                ), trusted: false))
                return
            }
        }
        refreshStatus()
        var wait = SessionStartWait()
        waitForStatus(manager, timeout: Timeout.sessionStart, attempt: attempt, decide: { status, elapsed in
            // The notification of this start may read a later status.
            if status == .connecting { self.sessions.note(status) }
            switch wait.step(status: status, elapsed: elapsed) {
            case .up: return .satisfied
            case .failed: return .failed
            case .pending: return .pending
            }
        }) { outcome in
            switch outcome {
            case .satisfied:
                verify { completion(.up) }
            case .failed:
                // As it is now: a start that comes during the read is not the
                // one that this error answers.
                let trusted = self.sessions.trustsRefusalOfFailedStart
                self.environment.startFailure(manager) { error in
                    DispatchQueue.main.async {
                        // This answer can lead to another start, a release
                        // or a stop. Never carry it to a replacement profile.
                        verify {
                            let status = self.environment.status(manager)
                            guard status != .connected, status != .reasserting else {
                                completion(.up)
                                return
                            }
                            let mapped = TunnelController.sessionStartError(error)
                            self.log.error("session start failed: \(mapped.code, privacy: .public)")
                            completion(.failed(mapped, trusted: trusted))
                        }
                    }
                }
            case .timedOut:
                verify {
                    if !underRule { self.stopSession(manager, timeout: self.environment.sessionStopTimeout) { _ in } }
                    completion(.failed(
                        TunnelError.stage("network_protection_failed", "session_start"), trusted: false))
                }
            case .cancelled:
                completion(.failed(TunnelError("connection_cancelled"), trusted: false))
            }
        }
    }

    /// A session that did not start, without an answer of the provider
    /// (sessionStartError): the extension may not run at all.
    static func isUnexplainedStartFailure(_ error: TunnelError) -> Bool {
        error.code == "network_protection_failed" && error.details?["stage"]?.stringValue == "session_start"
    }

    /// The provider's startTunnel error (TunnelError.nsError), directly or as
    /// the underlying error; anything else is a session start failure.
    static func sessionStartError(_ error: Error?) -> TunnelError {
        if let mapped = TunnelError(systemError: error) { return mapped }
        guard let nsError = error as NSError? else {
            return TunnelError.stage("network_protection_failed", "session_start")
        }
        return TunnelError.stage("network_protection_failed", "session_start", osError: nsError.code)
    }

    /// Stops the session and waits until it has ended. Completes with false
    /// on timeout. Counted as a stop of this application until its status
    /// notifications have passed (ExternalStop). The next session may
    /// already be starting when the rule is on (SessionStop).
    private func stopSession(
        _ manager: NETunnelProviderManager,
        timeout: TimeInterval,
        completion: @escaping (Bool) -> Void
    ) {
        guard TunnelController.isRunning(self.environment.status(manager)) else {
            completion(true)
            return
        }
        appStops += 1
        // The provider cannot tell this stop from the user's.
        resumesSession = false
        var stop = SessionStop(
            status: self.environment.status(manager), connectedAt: self.environment.connectedAt(manager),
            restartsOnDemand: manager.isOnDemandEnabled && manager.isEnabled
        )
        self.environment.stop(manager)
        waitForStatus(manager, timeout: timeout, attempt: nil, decide: { status, _ in
            stop.hasEnded(status: status, connectedAt: self.environment.connectedAt(manager)) ? .satisfied : .pending
        }) { outcome in
            // An unconfirmed stop may still end later.
            let grace = TunnelController.appStopGrace + (outcome == .satisfied ? 0 : timeout)
            DispatchQueue.main.asyncAfter(deadline: .now() + grace) {
                self.appStops -= 1
            }
            completion(outcome == .satisfied)
        }
    }

    /// The release (SavedEpoch.released), saved with on-demand off by an
    /// explicit Disconnect, an uninstall or a first start that failed.
    /// Without includeAllNetworks, macOS has no reason left to drop traffic,
    /// neither until the stop is over nor after it; the next start saves it
    /// again.
    private static func markReleased(_ manager: NETunnelProviderManager, activation: String? = nil) {
        guard let configuration = manager.protocolConfiguration as? NETunnelProviderProtocol else { return }
        var saved = SavedEpoch.released(configuration.providerConfiguration)
        saved[TunnelIPC.configurationReleasedGenerationKey] = activation
        saved[TunnelIPC.configurationReleasedEpochKey] = activation == nil
            ? nil : SavedEpoch.of(configuration.providerConfiguration)
        configuration.providerConfiguration = saved
        configuration.includeAllNetworks = false
        manager.protocolConfiguration = configuration
    }

    private static func isMarkedReleased(_ manager: NETunnelProviderManager) -> Bool {
        providerConfiguration(manager)?[TunnelIPC.configurationReleasedKey] as? Bool ?? false
    }

    // MARK: Waiting

    /// Re-evaluates `decide` on every status notification and every 250 ms
    /// until it settles, the attempt is cancelled or `timeout` elapses, in
    /// time awake: a Mac that slept during a start has not waited for it.
    private func waitForStatus(
        _ manager: NETunnelProviderManager,
        timeout: TimeInterval,
        attempt: ConnectAttempt?,
        decide: @escaping (NEVPNStatus, TimeInterval) -> WaitDecision,
        completion: @escaping (WaitOutcome) -> Void
    ) {
        let timer = AwakeTimer()
        var finished = false
        poll {
            if finished { return true }
            let elapsed = timer.elapsed
            var outcome: WaitOutcome?
            if attempt?.isCancelled == true {
                outcome = .cancelled
            } else {
                switch decide(self.environment.status(manager), elapsed) {
                case .satisfied: outcome = .satisfied
                case .failed: outcome = .failed
                case .pending: outcome = elapsed >= timeout ? .timedOut : nil
                }
            }
            guard let result = outcome else { return false }
            finished = true
            completion(result)
            return true
        }
    }

    private func poll(interval: TimeInterval = 0.25, _ step: @escaping () -> Bool) {
        if step() { return }
        let identifier = UUID()
        pollers[identifier] = step
        schedulePoll(identifier, interval: interval)
    }

    private func schedulePoll(_ identifier: UUID, interval: TimeInterval) {
        DispatchQueue.main.asyncAfter(deadline: .now() + interval) { [weak self] in
            guard let self = self, let step = self.pollers[identifier] else { return }
            if step() {
                self.pollers[identifier] = nil
            } else {
                self.schedulePoll(identifier, interval: interval)
            }
        }
    }

    private func runPollers() {
        for identifier in Array(pollers.keys) {
            guard let step = pollers[identifier] else { continue }
            if step() { pollers[identifier] = nil }
        }
    }

    // MARK: Provider messages

    private func sendMessage(
        _ session: NETunnelProviderSession,
        method: String,
        args: JSONValue?,
        secret: JSONValue?,
        timeout: TimeInterval,
        requestID: String? = nil,
        mutation: SessionMutation? = nil,
        completion: @escaping (Result<TunnelReply, TunnelError>) -> Void
    ) {
        var request = TunnelRequest(
            method: method, args: args, secret: secret, epoch: SavedEpoch.of(savedProviderConfiguration))
        request.mutation = mutation
        if let requestID = requestID { request.id = requestID }
        let responseID = request.id
        let replyDeadline = DispatchTime.now() + timeout
        if TunnelMethod.usesWireGuardDeadline(method) {
            request.wireGuardDeadlineMs = replyDeadline.uptimeNanoseconds / 1_000_000
        }
        var message: Data
        do {
            message = try request.encoded()
        } catch {
            completion(.failure(TunnelError("invalid_request")))
            return
        }
        let shouldWipe = secret != nil
        var pending: ((Result<TunnelReply, TunnelError>) -> Void)? = completion
        let finish: (Result<TunnelReply, TunnelError>) -> Void = { result in
            guard let callback = pending else { return }
            pending = nil
            if shouldWipe { IdentityKeychain.wipe(&message) }
            callback(result)
        }
        DispatchQueue.main.asyncAfter(deadline: replyDeadline) { [weak self, weak session] in
            guard pending != nil else { return }
            let timeoutError = TunnelError.stage("broker_response_timeout", "provider_message")
            guard TunnelMethod.usesWireGuardDeadline(method), let self = self, let session = session else {
                finish(.failure(timeoutError))
                return
            }
            // Ask once on the concurrent queue. A successful replay of a
            // saved connect still answers the original reconnect with true.
            self.sendMessage(session, method: TunnelMethod.sessionWireGuardResult, args: .string(responseID),
                             secret: nil, timeout: Timeout.status) { confirmation in
                guard case .success(let receipt) = confirmation else {
                    finish(.failure(timeoutError))
                    return
                }
                let value: JSONValue = method == TunnelMethod.wireguard("reconnect") ? .bool(true) : receipt.result ?? .null
                finish(.success(.success(responseID, value, mutationGeneration: receipt.mutationGeneration)))
            }
        }
        do {
            try environment.sendProviderMessage(session, message) { response in
                DispatchQueue.main.async {
                    guard let response = response else {
                        finish(.failure(TunnelError.stage("broker_unavailable", "provider_message")))
                        return
                    }
                    guard let reply = try? TunnelReply.decode(response), reply.id == responseID else {
                        finish(.failure(TunnelError("broker_protocol_error")))
                        return
                    }
                    if reply.ok {
                        finish(.success(reply))
                    } else {
                        finish(.failure(reply.error ?? TunnelError("broker_protocol_error")))
                    }
                }
            }
        } catch {
            finish(.failure(TunnelError.stage(
                "broker_unavailable", "provider_message", osError: (error as NSError).code
            )))
        }
    }

    // MARK: Uninstall

    /// Only the non-secret identity of an unfinished removal survives launch.
    /// Never finish it over a replacement configuration or a running session.
    private var pendingRemovals: [[String: String]] {
        get { environment.defaults.array(forKey: "PendingVPNRemoval") as? [[String: String]] ?? [] }
        set {
            if newValue.isEmpty {
                environment.defaults.removeObject(forKey: "PendingVPNRemoval")
            } else {
                environment.defaults.set(newValue, forKey: "PendingVPNRemoval")
            }
        }
    }

    private func reconcileRemoval(_ ours: [NETunnelProviderManager]) {
        let tickets = pendingRemovals
        pendingRemovals = ours.filter {
            !TunnelController.isOfAnotherUser($0) && tickets.contains(TunnelController.profileIdentity($0))
        }.map(TunnelController.profileIdentity)
        guard !pendingRemovals.isEmpty,
              !ours.contains(where: { TunnelController.isRunning(self.environment.status($0)) }) else { return }
        _ = enqueue { done in
            self.environment.loadAll { managers, error in
                DispatchQueue.main.async {
                    guard error == nil, let managers = managers else {
                        self.managerLoaded = false
                        done()
                        return
                    }
                    let remaining = managers.filter {
                        ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier ==
                            TunnelController.providerBundleIdentifier &&
                        self.pendingRemovals.contains(TunnelController.profileIdentity($0))
                    }
                    // Finish only the matching preference removals. A system
                    // extension deactivation may require admin approval.
                    self.removeConfigurations(remaining, firstError: nil) { _ in
                        self.managerLoaded = false
                        self.loadManager(create: false) { _ in done() }
                    }
                }
            }
        }
    }

    private func performUninstall(completion: @escaping (Result<ExtensionRemoval, TunnelError>) -> Void) {
        self.environment.loadAll { managers, error in
            DispatchQueue.main.async {
                if let error = error {
                    self.managerLoaded = false
                    completion(.failure(
                        TunnelController.configurationError(error, stage: "vpn_configuration", isNew: false)))
                    return
                }
                let identifier = TunnelController.providerBundleIdentifier
                let ours = (managers ?? []).filter {
                    ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == identifier
                }
                if let running = ours.first(where: { TunnelController.isRunning(self.environment.status($0)) }) {
                    // A session returned since the window checked. Only an
                    // explicit Disconnect may end it.
                    self.manager = running
                    self.managerSaved = true
                    self.managerLoaded = true
                    self.refreshStatus()
                    completion(.failure(TunnelError("tunnel_active")))
                    return
                }
                if let selected = ours.first {
                    self.manager = selected
                    self.managerSaved = true
                    self.pendingRemovals = ours.map(TunnelController.profileIdentity)
                }
                self.removeConfigurations(ours, firstError: nil) { error in
                    // Even a refused step can be followed by a successful
                    // removal. Verify the store before deactivating anything.
                    self.managerLoaded = false
                    self.loadManager(create: false) { result in
                        switch result {
                        case .failure(let readError):
                            completion(.failure(error ?? readError))
                        case .success(.some):
                            completion(.failure(error ?? TunnelError.stage(
                                "network_protection_failed", "vpn_configuration")))
                        case .success(nil):
                            self.pendingRemovals = []
                            self.environment.deactivate { removal in
                                if case .success = removal { self.latchStoppedOutsideApp("extension_uninstalled") }
                                completion(removal)
                            }
                        }
                    }
                }
            }
        }
    }

    private func removeConfigurations(
        _ managers: [NETunnelProviderManager],
        firstError: TunnelError?,
        completion: @escaping (TunnelError?) -> Void
    ) {
        guard let manager = managers.first else {
            completion(firstError)
            return
        }
        guard !TunnelController.isRunning(environment.status(manager)) else {
            completion(TunnelError("tunnel_active"))
            return
        }
        let ticket = TunnelController.profileIdentity(manager)
        guard pendingRemovals.contains(ticket) else {
            completion(TunnelError("connection_cancelled"))
            return
        }
        let remaining = Array(managers.dropFirst())
        let remove = { (stepError: TunnelError?) in
            guard !TunnelController.isRunning(self.environment.status(manager)) else {
                completion(TunnelError("tunnel_active"))
                return
            }
            let removing = TunnelController.profileIdentity(manager)
            self.environment.remove(manager) { removeError in
                DispatchQueue.main.async {
                    if removeError == nil, let index = self.pendingRemovals.firstIndex(of: removing) {
                        self.pendingRemovals.remove(at: index)
                    }
                    var error = firstError ?? stepError
                    if error == nil, let removeError = removeError as NSError? {
                        error = TunnelError.stage(
                            "network_protection_failed", "vpn_configuration", osError: removeError.code
                        )
                    }
                    self.removeConfigurations(remaining, firstError: error, completion: completion)
                }
            }
        }
        guard manager.isOnDemandEnabled else {
            remove(nil)
            return
        }
        let original = manager.protocolConfiguration?.copy() as? NEVPNProtocol
        let before = ConfigurationContext(manager)
        manager.isOnDemandEnabled = false
        TunnelController.markReleased(manager)
        let submitted = ConfigurationContext(manager)
        self.environment.save(manager) { error in
            DispatchQueue.main.async {
                if error != nil {
                    manager.protocolConfiguration = original
                    manager.isOnDemandEnabled = true
                } else if let index = self.pendingRemovals.firstIndex(of: ticket) {
                    self.pendingRemovals[index] = TunnelController.profileIdentity(manager)
                }
                self.environment.reload(manager) { readError in
                    DispatchQueue.main.async {
                        guard readError == nil, ConfigurationContext(manager) == (error == nil ? submitted : before) else {
                            completion(TunnelError("runtime_status_unavailable"))
                            return
                        }
                        remove(error.map {
                            TunnelError.stage("network_protection_failed", "on_demand_disable", osError: ($0 as NSError).code)
                        })
                    }
                }
            }
        }
    }
}

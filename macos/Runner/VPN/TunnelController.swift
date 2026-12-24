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

    /// Owners whose protection this family's explicit disconnect releases.
    func releases(_ owner: TunnelOwner) -> Bool {
        reports(owner) || owner == .none
    }

    static func of(_ owner: TunnelOwner) -> TunnelFamily {
        owner == .openvpn ? .openvpn : .wireguard
    }
}

/// A prepare or connect-class call that `cancelConnect` can interrupt.
/// Main queue only.
final class ConnectAttempt {
    let family: TunnelFamily
    private(set) var isCancelled = false
    /// The request is being handled by the provider: cancelling it goes
    /// through the provider's own token (`<family>.cancelConnect`).
    var inProvider = false
    private var handlers: [() -> Void] = []

    init(family: TunnelFamily) {
        self.family = family
    }

    /// Runs `handler` when the attempt is cancelled locally (immediately if
    /// it already was).
    func onCancel(_ handler: @escaping () -> Void) {
        if isCancelled { handler() } else { handlers.append(handler) }
    }

    func cancel() {
        guard !isCancelled else { return }
        isCancelled = true
        let pending = handlers
        handlers = []
        pending.forEach { $0() }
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
        var finished = false
        let finish: (TunnelError?) -> Void = { error in
            guard !finished else { return }
            finished = true
            completion(error)
        }
        attempt.onCancel { finish(TunnelError("connection_cancelled")) }
        if !finished { step(finish) }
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
    /// "user" is for the application alone (AutomaticResume).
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

    /// providerConfiguration as it is saved over `saved`: it keeps the epoch
    /// (SavedEpoch).
    func providerConfiguration(over saved: [String: Any]?) -> [String: Any] {
        var result = providerConfiguration
        result[TunnelIPC.configurationEpochKey] = SavedEpoch.of(saved)
        return result
    }
}

/// TunnelIPC.configurationEpochKey in providerConfiguration. A prepare or a
/// connect keeps the one it finds, none included: the record of a connection
/// made before the first epoch then stays valid.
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
        if running { return anotherUser ? .usedByAnotherUser : .allowed }
        if saved && !enabled { return .stopped }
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

    /// Applies the change, saves and reloads. A configuration that another
    /// process changed meanwhile (`isStale`) is reloaded and saved once more.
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
            reload { _ in
                if !retried && isStale(error) {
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
    /// very one that the user disconnected (`isTheOneDisconnected`): nothing
    /// in the configuration tells whether that account connected again, but
    /// it takes a user switch, except for a desktop opened through Screen
    /// Sharing, whose new connection can end here.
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

// MARK: - Controller

final class TunnelController {
    static let shared = TunnelController()

    /// Bundle identifier of the packet tunnel extension (Info.plist
    /// `FuzeTunnelBundleIdentifier`, else "<app id>.tunnel").
    static let providerBundleIdentifier: String = {
        if let value = Bundle.main.object(forInfoDictionaryKey: "FuzeTunnelBundleIdentifier") as? String,
           !value.isEmpty, !value.contains("$(") {
            return value
        }
        return (Bundle.main.bundleIdentifier ?? "com.fuzevpn.mac") + ".tunnel"
    }()

    enum Timeout {
        /// prepare*, connect*, reconnect, importAndConnect.
        static let connect: TimeInterval = 80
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

    private let log = Logger(subsystem: "com.fuzevpn.mac", category: "tunnel")

    // Main-queue state.
    private var manager: NETunnelProviderManager?
    private var managerLoaded = false
    private var managerSaved = false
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
    private var releaseOwed = false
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
    private var deferredExternalStop: String?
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

    private init() {
        let center = NotificationCenter.default
        observers.append(center.addObserver(
            forName: .NEVPNStatusDidChange, object: nil, queue: .main
        ) { [weak self] _ in
            self?.statusDidChange()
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
            if SystemExtensionActivator.shared.isRemoved {
                // Neither the launch nor an automatic resume asks macOS for
                // it again: only a connection of the user does. It releases
                // the configuration that a failed removal left, not one that
                // another account saved since (loadManager).
                self.latchStoppedOutsideApp("extension_uninstalled")
            } else {
                SystemExtensionActivator.shared.activate { error in
                    if let error = error {
                        self.log.error("extension activation: \(error.code, privacy: .public)")
                    }
                }
            }
            self.loadManager(create: false) { _ in }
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
        completion: @escaping (Result<JSONValue, TunnelError>) -> Void
    ) {
        onMain {
            self.withManager { manager in
                guard let manager = manager,
                      TunnelController.isRunning(manager.connection.status),
                      let session = manager.connection as? NETunnelProviderSession else {
                    completion(.failure(TunnelError.stage("broker_unavailable", "provider_message")))
                    return
                }
                self.sendMessage(
                    session, method: method, args: args, secret: secret,
                    timeout: timeout, completion: completion
                )
            }
        }
    }

    /// Disables on-demand, stops the session, removes the configuration and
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
        extensionActivatedBeforeOperation = SystemExtensionActivator.shared.state == .activated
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
        attempts.removeAll { $0 === attempt }
    }

    /// `cancelConnect`: cancels this family's attempts that are queued or in
    /// a local step (system extension, configuration save, session start)
    /// and asks the provider to cancel the one it is handling. Completes
    /// with whether anything was cancelled; never fails.
    func cancelConnect(family: TunnelFamily, completion: @escaping (Bool) -> Void) {
        var cancelledLocally = false
        var inProvider = false
        for attempt in attempts where attempt.family == family && !attempt.isCancelled {
            if attempt.inProvider {
                inProvider = true
            } else {
                attempt.cancel()
                cancelledLocally = true
            }
        }
        runPollers()
        guard inProvider else {
            completion(cancelledLocally)
            return
        }
        send(method: family.method("cancelConnect"), args: nil, secret: nil, timeout: Timeout.cancel) { result in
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
        CancellableStep.run(attempt, SystemExtensionActivator.shared.activate) { error in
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
                CancellableStep.run(attempt, SystemExtensionActivator.shared.activateAgain) { extensionError in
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
                    case .cancelled:
                        completion(.failure(TunnelError("connection_cancelled")))
                    case .timedOut, .failed:
                        completion(.failure(TunnelError.stage("network_protection_failed", "session_start")))
                    case .satisfied:
                        if TunnelController.isRunning(manager.connection.status) {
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
        guard automaticResume else {
            operationKind = .userRequest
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
            guard !self.stoppedOutsideApp, !self.releaseOwed, !SystemExtensionActivator.shared.isRemoved else {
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
        let decision = AutomaticResume.decide(
            running: TunnelController.isRunning(manager.connection.status),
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
                  manager.connection.status == .disconnected else {
                completion(nil)
                return
            }
            manager.connection.fetchLastDisconnectError { error in
                DispatchQueue.main.async {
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
    /// the session was already running.
    func prepare(
        plan: SessionPlan,
        request: TunnelRequest,
        attempt: ConnectAttempt,
        completion: @escaping (Result<JSONValue, TunnelError>) -> Void
    ) {
        ensureSession(plan: plan, prepare: request, attempt: attempt) { result in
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
                attempt.inProvider = true
                self.send(
                    method: request.method, args: request.args, secret: nil,
                    timeout: Timeout.connect
                ) { reply in
                    attempt.inProvider = false
                    completion(reply)
                }
            }
        }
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
                self.endFailedConnect(error, retainsProtection: retains, startedNow: true, completion: completion)
            case .success(let startedNow):
                guard !attempt.isCancelled else {
                    self.endFailedConnect(
                        TunnelError("connection_cancelled"), retainsProtection: retains,
                        startedNow: startedNow, completion: completion
                    )
                    return
                }
                attempt.inProvider = true
                self.send(
                    method: request.method, args: request.arguments, secret: request.secret,
                    timeout: Timeout.connect
                ) { reply in
                    attempt.inProvider = false
                    switch reply {
                    case .success(let value):
                        completion(.success(value))
                    case .failure(let error):
                        self.endFailedConnect(
                            error, retainsProtection: retains,
                            startedNow: startedNow, completion: completion
                        )
                    }
                }
            }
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
        loadManager(create: false) { result in
            var current = self.manager
            if case .success(let loaded) = result { current = loaded }
            guard let manager = current else {
                completion(.success(.bool(false)))
                return
            }
            let status = manager.connection.status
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
            guard !attempt.isCancelled else {
                completion(.failure(TunnelError("connection_cancelled")))
                return
            }
            attempt.inProvider = true
            self.send(
                method: family.method("reconnect"), args: arguments, secret: secret,
                timeout: Timeout.connect
            ) { reply in
                attempt.inProvider = false
                switch reply {
                case .success(let value):
                    guard value.boolValue != nil else {
                        completion(.failure(TunnelError("broker_protocol_error")))
                        return
                    }
                    completion(.success(value))
                case .failure(let error):
                    self.endFailedConnect(error, retainsProtection: retains, startedNow: false, completion: completion)
                }
            }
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
        completion: @escaping (Result<JSONValue, TunnelError>) -> Void
    ) {
        let transport = error.code.hasPrefix("broker_")
        guard !retainsProtection, !transport, startedNow || error.code != "tunnel_active",
              let manager = manager, TunnelController.isRunning(manager.connection.status),
              !manager.isOnDemandEnabled else {
            completion(.failure(error))
            return
        }
        log.info("ending the session after a failed connect: \(error.code, privacy: .public)")
        keepTrace {
            self.stopSession(manager, timeout: Timeout.failedConnectStop) { _ in
                completion(.failure(error))
            }
        }
    }

    /// Copies the trace of the extension, which no longer answers once its
    /// session has ended: a diagnostic opened after a failure then shows it.
    private func keepTrace(_ next: @escaping () -> Void) {
        BoundedStep.run(
            limit: Timeout.trace,
            { done in NativeTrace.refreshMirror(timeout: Timeout.trace, completion: done) },
            then: next
        )
    }

    // MARK: Explicit stop

    /// Explicit disconnect of `family`: disables on-demand and saves the
    /// release marker (first, so that the stop is not followed by an
    /// automatic restart), sends `<family>.disconnect`, stops the session
    /// and waits for it to end. The stop is owed even when macOS refuses to
    /// read or save the configuration (ExplicitDisconnect). A session owned
    /// by the other family is left untouched.
    func disconnect(
        family: TunnelFamily,
        stopTimeoutCode: String,
        completion: @escaping (TunnelError?) -> Void
    ) {
        loadManager(create: false) { result in
            let current: NETunnelProviderManager?
            switch result {
            case .success(let manager):
                current = manager
            case .failure(let error):
                // The configuration last read still stops the session.
                guard let manager = self.manager else {
                    completion(error)
                    return
                }
                current = manager
            }
            guard let loaded = current else {
                completion(nil)
                return
            }
            self.currentOwner(loaded) { owner in
                if let owner = owner, !family.releases(owner) {
                    completion(nil)
                    return
                }
                self.releaseOwed = true
                self.disconnectedAnotherUserAt =
                    TunnelController.isOfAnotherUser(loaded) ? ProcessInfo.processInfo.systemUptime : nil
                var saves = 0
                ExplicitDisconnect.run(
                    ruleIsOn: loaded.isOnDemandEnabled,
                    save: { done in
                        saves += 1
                        if saves == 1 {
                            self.saveRelease(loaded, completion: done)
                        } else {
                            // As the preferences are after the stop.
                            self.loadManager(create: false) { result in
                                switch result {
                                case .success(let manager?): self.saveRelease(manager, completion: done)
                                case .success(nil): done(nil)
                                case .failure: self.saveRelease(loaded, completion: done)
                                }
                            }
                        }
                    },
                    stop: { done in
                        guard TunnelController.isRunning(loaded.connection.status) else {
                            done(nil)
                            return
                        }
                        self.send(
                            method: family.method("disconnect"), args: nil, secret: nil,
                            timeout: Timeout.control
                        ) { reply in
                            let stop: () -> Void = {
                                self.stopSession(loaded, timeout: Timeout.sessionStop) { stopped in
                                    done(stopped ? nil : TunnelError(stopTimeoutCode))
                                }
                            }
                            if case .failure(let error) = reply {
                                // An extension that does not answer has no
                                // trace to give either.
                                self.log.error("disconnect message: \(error.code, privacy: .public)")
                                stop()
                            } else {
                                self.keepTrace(stop)
                            }
                        }
                    },
                    completion: completion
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
    private func saveRelease(_ manager: NETunnelProviderManager, completion: @escaping (TunnelError?) -> Void) {
        guard ExplicitDisconnect.owesRelease(
            saved: managerSaved, onDemand: manager.isOnDemandEnabled,
            released: TunnelController.isMarkedReleased(manager)
        ) else {
            releaseOwed = false
            completion(nil)
            return
        }
        saveConfiguration(
            manager, stage: "on_demand_disable",
            configure: {
                $0.isOnDemandEnabled = false
                TunnelController.markReleased($0)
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
    /// that one. Best effort, within an operation.
    func forgetRestoreRecord(completion: @escaping () -> Void) {
        loadManager(create: false) { result in
            guard case .success(let loaded?) = result, self.managerSaved,
                  !TunnelController.isMarkedReleased(loaded), !TunnelController.isOfAnotherUser(loaded) else {
                completion()
                return
            }
            self.saveConfiguration(
                loaded, stage: "vpn_configuration",
                configure: {
                    guard let configuration = $0.protocolConfiguration as? NETunnelProviderProtocol else { return }
                    configuration.providerConfiguration = SavedEpoch.renewed(configuration.providerConfiguration)
                    $0.protocolConfiguration = configuration
                }
            ) { error in
                self.log.info("restore record given up: \(error?.code ?? "saved", privacy: .public)")
                completion()
            }
        }
    }

    /// The configuration read last carries the release marker while its
    /// session still runs.
    private var disconnectUnfinished: Bool {
        guard let manager = manager else { return false }
        return ExternalStop.leavesDisconnectUnfinished(
            released: TunnelController.isMarkedReleased(manager), status: manager.connection.status)
    }

    /// At launch: a Disconnect that an earlier process of the application
    /// did not finish is finished first, before any request of Dart. The
    /// user's own connection, when it came first, has removed the marker.
    private func finishInterruptedDisconnect() {
        guard disconnectUnfinished else { return }
        let accepted = enqueue { done in
            guard self.disconnectUnfinished else {
                done()
                return
            }
            self.finishDisconnect(completion: done)
        }
        if !accepted { log.error("interrupted disconnect not finished: too many operations") }
    }

    /// ExplicitDisconnect.afterSessionCameUp for the configuration read last.
    private var afterSessionCameUp: ExplicitDisconnect.AfterSessionCameUp {
        ExplicitDisconnect.afterSessionCameUp(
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
        let accepted = enqueue { done in
            self.isFinishingDisconnect = true
            let end: () -> Void = {
                self.isFinishingDisconnect = false
                done()
            }
            // Read again: another account may have saved its connection.
            self.loadManager(create: false) { result in
                if case .failure = result, !self.releaseOwed {
                    // The marker read last may be older than that connection.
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
        log.info("finishing an interrupted disconnect")
        let owed = releaseOwed
        let finish: (TunnelError?) -> Void = { error in
            if let error = error {
                self.log.error("interrupted disconnect: \(error.code, privacy: .public)")
            }
            if !TunnelController.isRunning(self.vpnStatus), !(owed && self.releaseOwed) {
                self.latchStoppedOutsideApp("interrupted_disconnect")
            }
            completion()
        }
        let family = TunnelFamily.of(savedOwner ?? TunnelOwner.none)
        disconnect(family: family, stopTimeoutCode: "tunnel_failure") { error in
            guard error == nil, TunnelController.isRunning(self.vpnStatus) else {
                finish(error)
                return
            }
            let other: TunnelFamily = family == .wireguard ? .openvpn : .wireguard
            self.disconnect(family: other, stopTimeoutCode: "tunnel_failure", completion: finish)
        }
    }

    /// suspendForMigration: stops the engine and keeps the session (no
    /// session: nothing to do).
    func suspendForMigration(family: TunnelFamily, completion: @escaping (TunnelError?) -> Void) {
        withManager { manager in
            guard let manager = manager, TunnelController.isRunning(manager.connection.status) else {
                completion(nil)
                return
            }
            self.send(
                method: family.method("suspendForMigration"), args: nil, secret: nil,
                timeout: Timeout.control
            ) { reply in
                if case .failure(let error) = reply { completion(error) } else { completion(nil) }
            }
        }
    }

    // MARK: Status

    /// Status of the configuration's connection (main queue).
    var vpnStatus: NEVPNStatus { manager?.connection.status ?? .invalid }

    /// Status of the configuration's connection, loading the configuration
    /// first when it has not been read yet.
    func currentStatus(completion: @escaping (NEVPNStatus) -> Void) {
        withManager { manager in
            completion(manager?.connection.status ?? .invalid)
        }
    }

    var isOnDemandEnabled: Bool { manager?.isOnDemandEnabled ?? false }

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

    /// The on-demand rule is on, and macOS and the provider act on it: the
    /// configuration is enabled and no Disconnect released it.
    private static func isRuleArmed(_ manager: NETunnelProviderManager) -> Bool {
        manager.isOnDemandEnabled && manager.isEnabled && !isMarkedReleased(manager)
    }

    /// OnDemandRule.isMissing for `manager`, unless the session was asked to
    /// end or belongs to another account's desktop, which looks after it.
    private func isRuleMissing(_ manager: NETunnelProviderManager) -> Bool {
        guard !releaseOwed, !AppLifecycle.shared.isUserSessionInactive else { return false }
        let protection = TunnelController.providerConfiguration(manager)?[TunnelIPC.configurationProtectionKey]
            as? [String: Any]
        return OnDemandRule.isMissing(
            status: manager.connection.status,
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

    /// Whether a session that answers blocks traffic while it is not
    /// tunnelled. Its own options say so rather than the saved ones: the
    /// session may have been started by another process. A session that has
    /// taken no request yet has none.
    static func holdsKillSwitch(_ session: TunnelSessionStatus, saved: Bool, includeAllNetworks: Bool) -> Bool {
        guard session.owner != .none else { return saved }
        return includeAllNetworks || session.killSwitch
    }

    /// session.status of the running provider.
    func sessionStatus(
        timeout: TimeInterval = Timeout.status,
        completion: @escaping (Result<TunnelSessionStatus, TunnelError>) -> Void
    ) {
        send(method: TunnelMethod.sessionStatus, args: nil, secret: nil, timeout: timeout) { result in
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
        withManager { manager in
            guard let manager = manager, TunnelController.isRunning(manager.connection.status) else {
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
    /// channel's family. Never fails and never reports a tunnel it cannot
    /// confirm. `stoppedOutsideApp` (macOS only) is true while no session
    /// runs after a stop made outside the application, and while the
    /// system's own restart attempt of such a session is being refused;
    /// false whenever a session runs. Traffic that macOS is expected to block
    /// without a session, after a failed start or because none answers the
    /// on-demand rule, is reported like a standby, so that the window says so
    /// and offers Disconnect. `onDemandArmed` (macOS only): nothing runs nor
    /// is reported as blocked, but the rule may start this account's session
    /// at any moment.
    /// `configurationRequestOpen` (macOS only): the operation under way waits
    /// for the user to answer macOS, which asks to add the configuration.
    /// `ownedByAnotherUser`: the session that runs, or
    /// that this rule asks for, was connected from another macOS account,
    /// with the settings of that one.
    func networkProtectionStatus(family: TunnelFamily, completion: @escaping ([String: JSONValue]) -> Void) {
        let inactive: [String: JSONValue] = [
            "active": .bool(false),
            "killSwitch": .bool(false),
            "phase": .string("inactive"),
            "ownedByAnotherUser": .bool(false),
            "runtimeAbsent": .bool(false),
            "stoppedOutsideApp": .bool(false),
            "onDemandArmed": .bool(false),
            "configurationRequestOpen": .bool(false),
            "splitTunnelRangesUnrouted": .bool(false),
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
        withManager { manager in
            guard let manager = manager, TunnelController.isRunning(manager.connection.status) else {
                completion(stopped())
                return
            }
            if self.isFinishingDisconnect {
                // Its end is a moment away.
                completion(stopped())
                return
            }
            if manager.connection.status == .connecting && !self.operationRunning &&
                (self.stoppedOutsideApp || self.releaseOwed || TunnelController.isMarkedReleased(manager)) {
                // On-demand trying again, or macOS making a start again that
                // was given up: the provider refuses it.
                completion(stopped())
                return
            }
            self.sessionStatus { result in
                let status = manager.connection.status
                guard TunnelController.isRunning(status), !self.isFinishingDisconnect else {
                    completion(stopped())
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
                        completion(inactive)
                        return
                    }
                    let tunnel = status == .connected && session.phase == .tunnel
                    reply["phase"] = .string(tunnel ? "tunnel" : "prepared")
                    reply["splitTunnelRangesUnrouted"] = .bool(tunnel && session.splitTunnelRangesUnrouted == true)
                case .failure:
                    guard family.reports(self.savedOwner ?? TunnelOwner.none) else {
                        completion(inactive)
                        return
                    }
                    reply["phase"] = .string("prepared")
                }
                completion(reply)
            }
        }
    }

    /// isConnected: a verified tunnel of the family (phase tunnel, engine
    /// running, healthy peer). A status read failure is
    /// `runtime_status_unavailable`, which Dart counts as a failure, not a
    /// drop.
    func isConnected(family: TunnelFamily, completion: @escaping (Result<Bool, TunnelError>) -> Void) {
        withManager { manager in
            guard let manager = manager, manager.connection.status == .connected else {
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
            let status = manager?.connection.status ?? .invalid
            let owner = self.savedOwner ?? TunnelOwner.none
            let owned = family == .openvpn ? owner == .openvpn : owner.isWireGuardFamily
            guard owned, status == .connected || (allowsReasserting && status == .reasserting) else {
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

    /// Owner of the session: session.status when it runs, else the saved
    /// configuration.
    private func currentOwner(_ manager: NETunnelProviderManager, completion: @escaping (TunnelOwner?) -> Void) {
        guard TunnelController.isRunning(manager.connection.status) else {
            completion(savedOwner)
            return
        }
        sessionStatus { result in
            if case .success(let status) = result {
                completion(status.owner)
            } else {
                completion(self.savedOwner)
            }
        }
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

    // MARK: Notifications

    private func statusDidChange() {
        if manager == nil && started && !managerLoaded {
            loadManager(create: false) { _ in }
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
        let extensionKept = SystemExtensionActivator.shared.state == .activated &&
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
        refusalChecks += 1
        manager.connection.fetchLastDisconnectError { error in
            DispatchQueue.main.async {
                self.refusalChecks -= 1
                let refused = TunnelError(systemError: error)?.code == RestorePolicy.stoppedOutsideApp
                let trusted = self.sessions.settle(notice, refused: refused)
                guard ExternalStop.latches(
                    error: error, endedRunning: refused ? !trusted : notice.endedRunning, restartsOnDemand: restarts
                ) else { return }
                if error == nil {
                    guard extensionKept, !TunnelController.isRunning(self.vpnStatus),
                          SystemExtensionActivator.shared.state == .activated else { return }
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
        case .latchAfterOperation: deferredExternalStop = cause
        case .ignore: break
        }
    }

    /// A stop made outside the application during the operation that just
    /// ended: latched, unless a session is up again.
    private func latchDeferredExternalStop() {
        guard let cause = deferredExternalStop else { return }
        deferredExternalStop = nil
        guard mayObserveExternalStop, vpnStatus != .connected, vpnStatus != .reasserting else { return }
        latchStoppedOutsideApp(cause)
    }

    /// Latches a stop made outside the application: reported to Dart by
    /// networkProtectionStatus, and on-demand goes off so that the system
    /// does not start the session again.
    private func latchStoppedOutsideApp(_ cause: String) {
        statusLock.lock()
        let first = !stoppedOutsideAppLatched
        stoppedOutsideAppLatched = true
        statusLock.unlock()
        if first { log.info("stopped outside the application: \(cause, privacy: .public)") }
        disableOnDemandAfterExternalStop()
    }

    private func clearStoppedOutsideApp() {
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
        onDemandDisablePending = true
        let accepted = enqueue { done in
            self.loadManager(create: false) { result in
                guard case .success(let loaded?) = result, self.owesRelease(loaded) else {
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
              !TunnelController.isRunning(manager.connection.status) else { return false }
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
    private func withManager(_ body: @escaping (NETunnelProviderManager?) -> Void) {
        if managerLoaded {
            body(manager)
            return
        }
        loadManager(create: false) { result in
            switch result {
            case .success(let manager): body(manager)
            case .failure: body(nil)
            }
        }
    }

    /// Loads our configuration (provider bundle identifier match). Extra
    /// copies, which only an interrupted earlier save could leave, are
    /// removed. With `create`, a new unsaved manager is returned when none
    /// exists.
    private func loadManager(
        create: Bool,
        completion: @escaping (Result<NETunnelProviderManager?, TunnelError>) -> Void
    ) {
        NETunnelProviderManager.loadAllFromPreferences { managers, error in
            DispatchQueue.main.async {
                if let error = error {
                    completion(.failure(TunnelController.configurationError(error, stage: "vpn_configuration", isNew: false)))
                    return
                }
                let identifier = TunnelController.providerBundleIdentifier
                let ours = (managers ?? []).filter {
                    ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == identifier
                }
                let selected = ours.first(where: { TunnelController.isRunning($0.connection.status) }) ?? ours.first
                for extra in ours where extra !== selected {
                    extra.removeFromPreferences(completionHandler: nil)
                }
                var externalStop: String?
                if let selected = selected {
                    if self.managerSaved, self.manager?.isEnabled == true, !selected.isEnabled {
                        // Disabled outside the application (another VPN
                        // configuration was enabled), whatever the status:
                        // the extension releases, and a disabled
                        // configuration cannot run.
                        externalStop = "configuration_disabled"
                    } else if self.managerSaved, self.manager?.isOnDemandEnabled == true, !selected.isOnDemandEnabled,
                              !TunnelController.isRunning(selected.connection.status) {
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
                }
                if let cause = externalStop { self.noteExternalStop(cause) }
                completion(.success(self.manager))
                self.checkOnDemandRule()
            }
        }
    }

    private func configure(_ manager: NETunnelProviderManager, plan: SessionPlan, onDemand: Bool) {
        let configuration = (manager.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
        configuration.providerBundleIdentifier = TunnelController.providerBundleIdentifier
        configuration.serverAddress = TunnelController.configurationDescription
        configuration.providerConfiguration = plan.providerConfiguration(over: configuration.providerConfiguration)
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
        return NSDictionary(dictionary: saved).isEqual(to: plan.providerConfiguration(over: saved))
    }

    /// Applies `configure`, saves and reloads (NE requires the reload before
    /// a start), as ConfigurationSave.
    private func saveConfiguration(
        _ manager: NETunnelProviderManager,
        stage: String,
        configure: @escaping (NETunnelProviderManager) -> Void,
        completion: @escaping (TunnelError?) -> Void
    ) {
        let isNew = !managerSaved
        ConfigurationSave.run(
            apply: {
                let onDemand = manager.isOnDemandEnabled
                let enabled = manager.isEnabled
                // A copy: `configure` changes the object in place.
                let settings = manager.protocolConfiguration?.copy() as? NEVPNProtocol
                configure(manager)
                return {
                    manager.protocolConfiguration = settings
                    manager.isEnabled = enabled
                    manager.isOnDemandEnabled = onDemand
                }
            },
            save: { done in
                self.configurationRequestOpen = isNew
                manager.saveToPreferences { error in
                    DispatchQueue.main.async {
                        self.configurationRequestOpen = false
                        if error == nil { self.managerSaved = true }
                        done(error)
                    }
                }
            },
            reload: { done in
                // Nothing to read back from a configuration never saved.
                guard self.managerSaved else {
                    done(nil)
                    return
                }
                manager.loadFromPreferences { error in
                    DispatchQueue.main.async {
                        self.refreshStatus()
                        done(error)
                    }
                }
            },
            isStale: { error in
                let nsError = error as NSError
                return nsError.domain == TunnelController.vpnErrorDomain &&
                    nsError.code == TunnelController.configurationStale
            }
        ) { outcome in
            switch outcome {
            case .saved:
                completion(nil)
            case .reloadFailed(let error):
                self.log.error("configuration reload failed: \((error as NSError).code, privacy: .public)")
                completion(TunnelController.configurationError(error, stage: stage, isNew: false))
            case .refused(let error):
                self.log.error("configuration save failed: \((error as NSError).code, privacy: .public)")
                completion(TunnelController.configurationError(error, stage: stage, isNew: isNew))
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
        completion: @escaping (WaitOutcome) -> Void
    ) {
        waitForStatus(manager, timeout: Timeout.sessionStart, attempt: attempt, decide: { status, _ in
            switch status {
            case .connecting, .disconnecting:
                self.outsideChangeSeen = true
                return .pending
            default:
                return .satisfied
            }
        }, completion: completion)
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
                    let status = manager.connection.status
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
            manager, stage: "vpn_configuration",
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
            self.startSession(manager, request: prepare, attempt: attempt, underRule: false) { error in
                if let error = error {
                    self.retireFailedStart(manager, error: error) { finish(.failure(error)) }
                    return
                }
                guard plan.onDemand else {
                    finish(.success(true))
                    return
                }
                self.saveConfiguration(
                    manager, stage: "on_demand_enable",
                    configure: { self.configure($0, plan: plan, onDemand: true) }
                ) { error in
                    guard let error = error else {
                        finish(.success(true))
                        return
                    }
                    self.settleFailedEnable(error, completion: finish)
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
    /// refuse, nor for a cancelled start whose session is already coming up:
    /// the kill switch then holds it.
    private func retireFailedStart(
        _ manager: NETunnelProviderManager,
        error: TunnelError,
        completion: @escaping () -> Void
    ) {
        guard OnDemandRule.retires(
            error, resumes: resumesSession, running: TunnelController.isRunning(manager.connection.status)
        ) else {
            completion()
            return
        }
        saveRelease(manager) { _ in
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
        completion: @escaping (Result<Bool, TunnelError>) -> Void
    ) {
        loadManager(create: false) { result in
            var saved: NETunnelProviderManager?
            if case .success(let loaded) = result { saved = loaded }
            let running = saved.map { TunnelController.isRunning($0.connection.status) } ?? false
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
        if sessionSettingsDiffer(manager, plan: plan) {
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
        let announce: (@escaping (TunnelError?) -> Void) -> Void = { done in
            guard plan.onDemand else {
                done(nil)
                return
            }
            self.send(
                method: TunnelMethod.sessionRestarting, args: nil, secret: nil, timeout: Timeout.cancel
            ) { reply in
                if case .failure(let error) = reply { done(error) } else { done(nil) }
            }
        }
        let restart: () -> Void = {
            self.saveConfiguration(
                manager, stage: "vpn_configuration",
                configure: { self.configure($0, plan: plan, onDemand: plan.onDemand) }
            ) { error in
                if let error = error {
                    completion(.failure(error))
                    return
                }
                // Whatever the answer: the saved settings need the restart.
                announce { _ in
                    self.stopSession(manager, timeout: Timeout.sessionStop) { stopped in
                        guard stopped else {
                            completion(.failure(unconfirmed))
                            return
                        }
                        self.startNewSession(
                            manager, plan: plan, prepare: prepare, attempt: attempt, completion: completion
                        )
                    }
                }
            }
        }
        let begin: () -> Void = {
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
        sessionStatus { result in
            guard case .success(let status) = result, status.phase == .tunnel else {
                begin()
                return
            }
            self.send(
                method: TunnelFamily.of(status.owner).method("suspendForMigration"),
                args: nil, secret: nil, timeout: Timeout.control
            ) { reply in
                if case .failure(let error) = reply {
                    completion(.failure(error))
                } else {
                    begin()
                }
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
        var request = request
        request.epoch = TunnelController.epoch(manager)
        guard let data = try? request.encoded(), let json = String(data: data, encoding: .utf8) else {
            completion(.failed(TunnelError("invalid_request"), trusted: false))
            return
        }
        do {
            let status = manager.connection.status
            let alreadyStarted = status == .connecting || status == .connected || status == .reasserting
            if !alreadyStarted {
                var options: [String: NSObject] = [TunnelIPC.startOptionKey: json as NSString]
                if resumes { options[TunnelIPC.startResumeKey] = NSNumber(value: true) }
                try manager.connection.startVPNTunnel(options: options)
            }
        } catch {
            log.error("session start refused: \((error as NSError).code, privacy: .public)")
            // On-demand's own start may be the reason: it is waited for.
            guard underRule, TunnelController.isRunning(manager.connection.status) else {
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
                completion(.up)
            case .failed:
                // As it is now: a start that comes during the read is not the
                // one that this error answers.
                let trusted = self.sessions.trustsRefusalOfFailedStart
                manager.connection.fetchLastDisconnectError { error in
                    DispatchQueue.main.async {
                        let status = manager.connection.status
                        guard status != .connected, status != .reasserting else {
                            completion(.up)
                            return
                        }
                        let mapped = TunnelController.sessionStartError(error)
                        self.log.error("session start failed: \(mapped.code, privacy: .public)")
                        completion(.failed(mapped, trusted: trusted))
                    }
                }
            case .timedOut:
                if !underRule { self.stopSession(manager, timeout: Timeout.sessionStop) { _ in } }
                completion(.failed(
                    TunnelError.stage("network_protection_failed", "session_start"), trusted: false))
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
        guard TunnelController.isRunning(manager.connection.status) else {
            completion(true)
            return
        }
        appStops += 1
        // The provider cannot tell this stop from the user's.
        resumesSession = false
        var stop = SessionStop(
            status: manager.connection.status, connectedAt: manager.connection.connectedDate,
            restartsOnDemand: manager.isOnDemandEnabled && manager.isEnabled
        )
        manager.connection.stopVPNTunnel()
        waitForStatus(manager, timeout: timeout, attempt: nil, decide: { status, _ in
            stop.hasEnded(status: status, connectedAt: manager.connection.connectedDate) ? .satisfied : .pending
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
    private static func markReleased(_ manager: NETunnelProviderManager) {
        guard let configuration = manager.protocolConfiguration as? NETunnelProviderProtocol else { return }
        configuration.providerConfiguration = SavedEpoch.released(configuration.providerConfiguration)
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
                switch decide(manager.connection.status, elapsed) {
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
        completion: @escaping (Result<JSONValue, TunnelError>) -> Void
    ) {
        let request = TunnelRequest(
            method: method, args: args, secret: secret, epoch: SavedEpoch.of(savedProviderConfiguration))
        var message: Data
        do {
            message = try request.encoded()
        } catch {
            completion(.failure(TunnelError("invalid_request")))
            return
        }
        var finished = false
        let finish: (Result<JSONValue, TunnelError>) -> Void = { result in
            guard !finished else { return }
            finished = true
            if secret != nil { IdentityKeychain.wipe(&message) }
            completion(result)
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + timeout) {
            finish(.failure(TunnelError.stage("broker_response_timeout", "provider_message")))
        }
        do {
            try session.sendProviderMessage(message) { response in
                DispatchQueue.main.async {
                    guard let response = response else {
                        finish(.failure(TunnelError.stage("broker_unavailable", "provider_message")))
                        return
                    }
                    guard let reply = try? TunnelReply.decode(response), reply.id == request.id else {
                        finish(.failure(TunnelError("broker_protocol_error")))
                        return
                    }
                    if reply.ok {
                        finish(.success(reply.result ?? .null))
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

    private func performUninstall(completion: @escaping (Result<ExtensionRemoval, TunnelError>) -> Void) {
        NETunnelProviderManager.loadAllFromPreferences { managers, error in
            DispatchQueue.main.async {
                if let error = error {
                    completion(.failure(
                        TunnelController.configurationError(error, stage: "vpn_configuration", isNew: false)))
                    return
                }
                let identifier = TunnelController.providerBundleIdentifier
                let ours = (managers ?? []).filter {
                    ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == identifier
                }
                if let running = ours.first(where: { TunnelController.isRunning($0.connection.status) }) {
                    self.manager = running
                }
                self.removeConfigurations(ours, firstError: nil) { error in
                    self.manager = nil
                    self.managerSaved = false
                    self.managerLoaded = true
                    self.refreshStatus()
                    SystemExtensionActivator.shared.deactivate { removal in
                        if case .success = removal { self.latchStoppedOutsideApp("extension_uninstalled") }
                        if let error = error {
                            completion(.failure(error))
                        } else {
                            completion(removal)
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
        let remaining = Array(managers.dropFirst())
        let remove = { (stepError: TunnelError?) in
            let release: () -> Void = {
                self.stopSession(manager, timeout: Timeout.sessionStop) { stopped in
                    manager.removeFromPreferences { removeError in
                        DispatchQueue.main.async {
                            var error = firstError ?? stepError
                            if error == nil && !stopped { error = TunnelError("tunnel_failure") }
                            if error == nil, let removeError = removeError as NSError? {
                                error = TunnelError.stage(
                                    "network_protection_failed", "vpn_configuration", osError: removeError.code
                                )
                            }
                            self.removeConfigurations(remaining, firstError: error, completion: completion)
                        }
                    }
                }
            }
            guard manager === self.manager, TunnelController.isRunning(manager.connection.status),
                  let session = manager.connection as? NETunnelProviderSession else {
                release()
                return
            }
            // Lets the provider drop its restore record before it stops.
            let family = TunnelFamily.of(self.savedOwner ?? TunnelOwner.none)
            self.sendMessage(
                session, method: family.method("disconnect"), args: nil, secret: nil,
                timeout: Timeout.control
            ) { _ in release() }
        }
        guard manager.isOnDemandEnabled else {
            remove(nil)
            return
        }
        manager.isOnDemandEnabled = false
        TunnelController.markReleased(manager)
        manager.saveToPreferences { error in
            DispatchQueue.main.async {
                remove(error.map {
                    TunnelError.stage("network_protection_failed", "on_demand_disable", osError: ($0 as NSError).code)
                })
            }
        }
    }
}

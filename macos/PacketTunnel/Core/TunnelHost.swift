// SPDX-License-Identifier: MPL-2.0
//
// Contract between the provider session (PacketTunnelProvider, which owns the
// tunnel session, its phases and its network settings) and the engine
// controllers (WireGuard family, OpenVPN) that run inside it.

import Foundation
import NetworkExtension

/// One bounded wait for an asynchronous settings change. Only the first
/// completion counts. The outer nil means timeout, even when a successful
/// callback can itself supply nil (no settings error).
final class TunnelWaitSlot<Value> {
    private let semaphore = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var value: Value?
    private var filled = false

    func fill(_ newValue: Value) {
        lock.lock()
        let first = !filled
        if first {
            filled = true
            value = newValue
        }
        lock.unlock()
        if first { semaphore.signal() }
    }

    /// The value, or nil after `timeout` seconds.
    func wait(timeout: TimeInterval) -> Value?? {
        guard semaphore.wait(timeout: .now() + timeout) == .success else { return nil }
        lock.lock()
        defer { lock.unlock() }
        return .some(value)
    }
}

/// Services the provider session offers to the engine controllers.
/// Implemented by `PacketTunnelProvider`. Every method is thread-safe.
protocol TunnelHost: AnyObject {
    /// Packet flow of the session. Only the OpenVPN controller reads it, and
    /// only while it owns the session in the `connecting` or `tunnel` phase;
    /// the provider drains it in `standby`. The Go engine never uses it: it
    /// reads the utun descriptor directly.
    var packetFlow: NEPacketTunnelFlow { get }

    /// Descriptor of the session's utun interface (WireGuardKit-style scan),
    /// or nil when none is found or once the session stops. The descriptor
    /// stays owned by the system.
    func utunFileDescriptor() -> Int32?

    /// Name of the utun interface ("utunN") once settings are applied.
    func utunInterfaceName() -> String?

    /// Applies tunnel network settings. Settings are applied one after the
    /// other: `isCurrent` is asked when their turn comes, on another queue,
    /// and settings that a change of the session overtook are not applied
    /// (ECANCELED). A plan already in force is accepted without applying it
    /// again: macOS can break the connections that send while it does. The
    /// completion runs once, on an arbitrary queue, with ETIMEDOUT when the
    /// system does not answer in time; it must not wait for other settings.
    func applyNetworkSettings(
        _ plan: RoutePlan,
        ifCurrent isCurrent: @escaping () -> Bool,
        completion: @escaping (Error?) -> Void
    )

    /// Returns the session to standby: stops draining nothing, re-applies the
    /// standby settings for the current protection options and sets the
    /// owner phase to `standby`. Used after a failed or cancelled connect, a
    /// migration suspend or an engine stop that keeps the protection.
    func enterStandby(completion: @escaping (TunnelError?) -> Void)

    /// Protection options currently applied to the session.
    var protection: TunnelProtectionSettings { get }

    /// Records the owner and phase reported by `session.status`. The provider
    /// drains the packet flow only while the phase is `standby`.
    func updateSession(owner: TunnelOwner, phase: TunnelPhase, engineRunning: Bool)

    /// Peer health of the running engine (nil = unknown), for `session.status`.
    func updatePeerHealth(_ healthy: Bool?)

    /// Whether included split-tunnel ranges are of a family that the tunnel
    /// does not carry and stay blocked, for `session.status`. Set just before
    /// the tunnel phase, forgotten with the engine.
    func updateUnroutedRanges(_ unrouted: Bool)

    /// Appends a fixed-vocabulary event to the native local trace. Never pass
    /// addresses, keys, profile text or system error strings.
    func trace(area: String, event: String, code: String?)

    /// Withdraw a stopped WireGuard tunnel before its relay finishes closing.
    /// The caller still serializes observations and engine replacements.
    func engineReleasedTunnel(owner: TunnelOwner)

    /// An engine stopped without being asked to (peer loss is not a stop).
    /// The provider keeps the session in standby when the kill switch is on,
    /// and otherwise cancels it with `error`. It acts later, on its work
    /// queue, between two requests: `isCurrent` is asked there, and false
    /// (another tunnel or a stop came since) leaves the session alone.
    func engineDidStopUnexpectedly(
        owner: TunnelOwner,
        error: TunnelError,
        ifCurrent isCurrent: @escaping () -> Bool
    )

    /// Physical interface to bind outer sockets to (IP_BOUND_IF), 0 = none.
    func physicalInterfaceIndex() -> UInt32

    /// Whether a physical network is available, whatever it can reach.
    func isPhysicalNetworkAvailable() -> Bool
}

/// The synchronous commit point on the provider's work queue. Neither a
/// delayed stop nor a rejected standby may leave a tunnel advertised or
/// let its successor start. The old owner keeps its protection on a stop
/// failure (Core detaches the packet bridge even in that case).
enum EngineHandoff {
    /// State of a spontaneous shutdown while the relay is closing. The
    /// provider owns the locks and increments its serial on every transition.
    struct Interruption {
        private var withdrawnAt: UInt64?

        mutating func withdraw(stopped: TunnelOwner, owner: TunnelOwner, serial: inout UInt64,
                               phase: inout TunnelPhase, running: inout Bool,
                               healthy: inout Bool?, unrouted: inout Bool) {
            guard owner == stopped, phase == .tunnel, running else { return }
            serial &+= 1
            withdrawnAt = serial
            phase = .connecting
            running = false
            healthy = nil
            unrouted = false
        }

        func pending(serial: UInt64, phase: TunnelPhase) -> Bool {
            withdrawnAt == serial && phase == .connecting
        }
    }

    /// Before standby, the relay is already needed to reach the API.
    static func canOfferRelay(in phase: TunnelPhase) -> Bool { phase != .tunnel }

    static func prepare(
        from previous: TunnelOwner, to next: TunnelOwner,
        publish: (TunnelOwner, TunnelPhase, Bool) -> Void,
        stop: () -> Bool, configure: () -> Void, armStandby: () -> TunnelError?
    ) -> TunnelError? {
        if previous != .none { publish(previous, .connecting, false) }
        let stopped = stop()
        if stopped { configure() }
        // The relay and recovery follow the phase even if macOS refuses
        // the settings below. Only the next engine can publish .tunnel.
        publish(stopped ? next : previous, .standby, false)
        if let error = armStandby() { return error }
        return stopped ? nil : TunnelError("tunnel_active")
    }
}

/// One engine family inside the provider. The provider routes requests whose
/// method starts with `methodPrefix` to the controller.
protocol EngineController: AnyObject {
    /// "wireguard." or "openvpn."
    var methodPrefix: String { get }

    /// Methods answered on the concurrent status queue (never behind a
    /// connect), for example "wireguard.cancelConnect".
    var concurrentMethods: Set<String> { get }

    /// Serves one request on the calling thread and returns its reply: the
    /// work queue starts nothing else meanwhile. The waits inside have their
    /// own limits (settings, lookups, connection attempts, the stop of
    /// OpenVPN and of the Stealth relay). The whole call has none: giving it
    /// up would let the next request meet an engine that is still changing.
    func handle(_ request: TunnelRequest) -> TunnelReply

    /// Stops this controller's engine at the end of the session. No new
    /// engine may start on a timeout. Transfers use EngineHandoff instead.
    func stopEngine(completion: @escaping () -> Void)

    /// Whether this controller's engine currently runs.
    var isEngineRunning: Bool { get }

    /// System sleep and wake notifications from the provider.
    func systemWillSleep(completion: @escaping () -> Void)
    func systemDidWake()

    /// The physical network changed (interface, availability, addresses).
    func defaultPathDidChange()

    /// Diagnostic fragment for `session.snapshot` (no secrets).
    func diagnosticSnapshot() -> [String: JSONValue]
}

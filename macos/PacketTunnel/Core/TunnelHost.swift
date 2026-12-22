// SPDX-License-Identifier: MPL-2.0
//
// Contract between the provider session (PacketTunnelProvider, which owns the
// tunnel session, its phases and its network settings) and the engine
// controllers (WireGuard family, OpenVPN) that run inside it.

import Foundation
import NetworkExtension

/// Services the provider session offers to the engine controllers.
/// Implemented by `PacketTunnelProvider`. Every method is thread-safe.
protocol TunnelHost: AnyObject {
    /// Packet flow of the session. Only the OpenVPN controller reads it, and
    /// only while it owns the session in the `connecting` or `tunnel` phase;
    /// the provider drains it in `standby`. The Go engine never uses it: it
    /// reads the utun descriptor directly.
    var packetFlow: NEPacketTunnelFlow { get }

    /// Descriptor of the session's utun interface (WireGuardKit-style scan),
    /// or nil when none is found. The descriptor stays owned by the system.
    func utunFileDescriptor() -> Int32?

    /// Name of the utun interface ("utunN") once settings are applied.
    func utunInterfaceName() -> String?

    /// Applies tunnel network settings; nil removes them. Settings are
    /// applied one after the other: `isCurrent` is asked when their turn
    /// comes, on another queue, and settings that a change of the session
    /// overtook are not applied (ECANCELED). The completion runs on an
    /// arbitrary queue.
    func applyNetworkSettings(
        _ settings: NEPacketTunnelNetworkSettings?,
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

    /// Appends a fixed-vocabulary event to the native local trace. Never pass
    /// addresses, keys, profile text or system error strings.
    func trace(area: String, event: String, code: String?)

    /// An engine stopped without being asked to (peer loss is not a stop).
    /// The provider keeps the session in standby when the kill switch or
    /// IPv4-only is on, and otherwise cancels the session with `error`.
    func engineDidStopUnexpectedly(owner: TunnelOwner, error: TunnelError)

    /// Physical interface to bind outer sockets to (IP_BOUND_IF), 0 = none.
    func physicalInterfaceIndex() -> UInt32
}

/// One engine family inside the provider. The provider routes requests whose
/// method starts with `methodPrefix` to the controller.
protocol EngineController: AnyObject {
    /// "wireguard." or "openvpn."
    var methodPrefix: String { get }

    /// Methods answered on the concurrent status queue (never behind a
    /// connect), for example "wireguard.cancelConnect".
    var concurrentMethods: Set<String> { get }

    /// Handles one request. `reply` must be called exactly once.
    func handle(_ request: TunnelRequest, reply: @escaping (TunnelReply) -> Void)

    /// Stops this controller's engine (no-op when none runs), keeping the
    /// session. Called before another family takes the session and from
    /// `stopTunnel`.
    func stopEngine(completion: @escaping () -> Void)

    /// Whether this controller's engine currently runs.
    var isEngineRunning: Bool { get }

    /// System sleep and wake notifications from the provider.
    func systemWillSleep(completion: @escaping () -> Void)
    func systemDidWake()

    /// The default network path changed (interface switch, wake).
    func defaultPathDidChange()

    /// Diagnostic fragment for `session.snapshot` (no secrets).
    func diagnosticSnapshot() -> [String: JSONValue]
}

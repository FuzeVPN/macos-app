// SPDX-License-Identifier: MPL-2.0
//
// Peer health of a running tunnel (port of wireguard_runtime_state.h). A
// historical handshake is valid on an idle link; only ongoing, unanswered
// outbound traffic with no new handshake is evidence of an unresponsive
// peer.

import Foundation

struct WireGuardPeerStats: Equatable {
    var tx: UInt64 = 0
    var rx: UInt64 = 0
    var handshake: UInt64 = 0
    var handshakeNanoseconds: UInt32 = 0
    var receivedIPPackets: UInt64 = 0
    /// Sends the system refused, which `tx` does not count.
    var refused: UInt64 = 0

    init(tx: UInt64 = 0, rx: UInt64 = 0, handshake: UInt64 = 0, refused: UInt64 = 0,
         receivedIPPackets: UInt64 = 0) {
        self.tx = tx
        self.rx = rx
        self.handshake = handshake
        self.refused = refused
        self.receivedIPPackets = receivedIPPackets
    }

    init(_ status: EngineStatus) {
        tx = status.txBytes
        rx = status.rxBytes
        handshake = status.handshake
        handshakeNanoseconds = status.lastHandshakeNanoseconds
        receivedIPPackets = status.receivedIPPackets
        refused = status.refusedSends
    }

    func sameHandshake(as other: WireGuardPeerStats) -> Bool {
        handshake == other.handshake && handshakeNanoseconds == other.handshakeNanoseconds
    }

    /// A clock correction can put a real exchange in the future. Only an
    /// exchange in the current second has zero age. Reports accept seven days.
    func diagnosticHandshakeAgeMs(nowUnix: UInt64) -> Int64? {
        guard handshake > 0, nowUnix >= handshake else { return nil }
        let seconds = nowUnix - handshake
        guard seconds <= 604_800 else { return nil }
        return Int64(seconds * 1000)
    }
}

struct WireGuardPeerHealth {
    static let pendingGapMs: UInt64 = 60_000
    static let stallMs: UInt64 = 240_000
    /// Longer than a new exchange delayed by the engine's five second limit
    /// between two requests.
    static let renewalMs: UInt64 = 15_000

    private var previous = WireGuardPeerStats()
    private var pendingSince: UInt64 = 0
    private var lastSend: UInt64 = 0
    private var initialized = false
    private var pending = false
    private var stalled = false
    private var renewingSince: UInt64?

    /// One observation; false when the peer is considered unresponsive. With
    /// a physical network, a send the system refuses (no route to the server's
    /// address, no socket) is traffic without an answer too. Without one it
    /// says nothing about the peer: the return of the network settles it.
    mutating func observe(_ current: WireGuardPeerStats, networkAvailable: Bool = true, nowMs: UInt64) -> Bool {
        if current.handshake == 0 {
            // The engine hides a session it renews, after a wake for example.
            // The verdict holds until the peer had time to answer.
            guard initialized, !stalled else { return false }
            let since = renewingSince ?? nowMs
            guard nowMs &- since < WireGuardPeerHealth.renewalMs else { return false }
            renewingSince = networkAvailable ? since : nil
            return true
        }
        renewingSince = nil
        if !initialized || !current.sameHandshake(as: previous) ||
            current.rx != previous.rx || current.tx < previous.tx {
            pending = false
            stalled = false
        } else if !stalled {
            // Two 25 s keepalive intervals plus sampling jitter. A longer
            // pause ends this run of traffic, even if the next sample has new TX.
            if pending && nowMs &- lastSend > WireGuardPeerHealth.pendingGapMs { pending = false }
            if current.tx > previous.tx || (networkAvailable && current.refused > previous.refused) {
                if !pending { pendingSince = nowMs }
                pending = true
                lastSend = nowMs
                // Only a new transmission can establish a stall. It is reported
                // until there is evidence of recovery, even if traffic then stops.
                stalled = nowMs &- pendingSince >= WireGuardPeerHealth.stallMs
            }
        }
        previous = current
        initialized = true
        return !stalled
    }

    mutating func reset() {
        self = WireGuardPeerHealth()
    }
}

/// Observation identity of the active peer (WireGuardActivePeer).
struct WireGuardActivePeer {
    private(set) var publicKey = ""
    private var health = WireGuardPeerHealth()

    var isActive: Bool { !publicKey.isEmpty }

    mutating func activate(publicKey: String, stats: WireGuardPeerStats, nowMs: UInt64) {
        self.publicKey = publicKey
        health.reset()
        _ = health.observe(stats, nowMs: nowMs)
    }

    mutating func stopped() {
        publicKey = ""
        health.reset()
    }

    mutating func observe(_ stats: WireGuardPeerStats, networkAvailable: Bool, nowMs: UInt64) -> Bool {
        if publicKey.isEmpty { return false }
        return health.observe(stats, networkAvailable: networkAvailable, nowMs: nowMs)
    }
}

// SPDX-License-Identifier: MPL-2.0
//
// When a WireGuard peer counts as unresponsive (WireGuardPeerHealth).

import Foundation
import XCTest

final class WireGuardPeerHealthTests: XCTestCase {
    /// One sample every 10 s for `seconds`, each with what `change` adds;
    /// the last verdict.
    private func verdict(after seconds: UInt64, networkAvailable: Bool = true,
                         _ change: (inout WireGuardPeerStats) -> Void) -> Bool {
        var health = WireGuardPeerHealth()
        var stats = WireGuardPeerStats(tx: 1000, rx: 1000, handshake: 1)
        var healthy = health.observe(stats, networkAvailable: networkAvailable, nowMs: 0)
        for second in stride(from: UInt64(10), through: seconds, by: 10) {
            change(&stats)
            healthy = health.observe(stats, networkAvailable: networkAvailable, nowMs: second * 1000)
        }
        return healthy
    }

    func testTrafficWithoutAnswerIsAStall() {
        XCTAssertTrue(verdict(after: 240) { $0.tx += 100 })
        XCTAssertFalse(verdict(after: 250) { $0.tx += 100 })
        XCTAssertTrue(verdict(after: 600) { $0.tx += 100; $0.rx += 1 })
        XCTAssertTrue(verdict(after: 600) { _ in })
    }

    /// A network without a route to the server: nothing leaves, so `tx` stays
    /// where it is.
    func testRefusedSendsAreTrafficWithoutAnswer() {
        XCTAssertTrue(verdict(after: 240) { $0.refused += 1 })
        XCTAssertFalse(verdict(after: 250) { $0.refused += 1 })
        XCTAssertTrue(verdict(after: 600) { $0.refused += 1; $0.rx += 1 })
    }

    func testRefusedSendsWithoutANetworkSayNothingOfThePeer() {
        XCTAssertTrue(verdict(after: 600, networkAvailable: false) { $0.refused += 1 })
    }

    func testAnAnswerEndsTheStall() {
        var health = WireGuardPeerHealth()
        var stats = WireGuardPeerStats(tx: 1000, rx: 1000, handshake: 1)
        for second in stride(from: UInt64(0), through: 300, by: 10) {
            stats.refused += 1
            _ = health.observe(stats, nowMs: second * 1000)
        }
        XCTAssertFalse(health.observe(stats, nowMs: 310_000))
        stats.rx += 1
        XCTAssertTrue(health.observe(stats, nowMs: 320_000))
    }
}

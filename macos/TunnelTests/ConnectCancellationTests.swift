// SPDX-License-Identifier: MPL-2.0
//
// Cancellation of the connect request being served (ConnectCancellation).

import Foundation
import XCTest

final class ConnectCancellationTests: XCTestCase {
    func testOpenVpnCancellationAndHandshakeCommitAreMutuallyExclusive() {
        let token = ConnectCancellation()
        let first = UUID().uuidString
        token.begin(family: "openvpn", requestID: first)
        XCTAssertFalse(token.isRequested)
        // The last poll of Core's wait has already returned.
        XCTAssertTrue(token.request(family: "openvpn", requestID: first))
        XCTAssertFalse(token.finishSuccessfulConnect())
        token.end()

        let next = UUID().uuidString
        token.begin(family: "openvpn", requestID: next)
        XCTAssertTrue(token.finishSuccessfulConnect())
        XCTAssertFalse(token.request(family: "openvpn", requestID: next))
        XCTAssertFalse(token.request())
        XCTAssertFalse(token.isRequested)
        token.end()
        token.begin()
        token.shutdown()
        XCTAssertFalse(token.finishSuccessfulConnect())
        token.end()
    }

    func testCancellingAQueuedRequestNeverCancelsItsPredecessorOrSuccessor() {
        let token = ConnectCancellation()
        let first = UUID().uuidString
        let queued = UUID().uuidString
        let next = UUID().uuidString
        let blocked = DispatchSemaphore(value: 0)
        let resume = DispatchSemaphore(value: 0)
        let completed = expectation(description: "serial queue drained")
        let queue = DispatchQueue(label: "test.provider.queue")
        queue.async {
            token.begin(family: "wireguard", requestID: first)
            blocked.signal()
            XCTAssertEqual(resume.wait(timeout: .now() + 5), .success)
            XCTAssertFalse(token.isRequested)
            token.end()
        }
        queue.async {
            token.begin(family: "wireguard", requestID: queued)
            XCTAssertTrue(token.isRequested)
            XCTAssertFalse(token.waitUnlessCancelled(milliseconds: 0))
            token.end()
            token.begin(family: "wireguard", requestID: next)
            XCTAssertFalse(token.isRequested)
            token.end()
            completed.fulfill()
        }
        XCTAssertEqual(blocked.wait(timeout: .now() + 5), .success)
        XCTAssertTrue(token.request(family: "wireguard", requestID: queued))
        resume.signal()
        wait(for: [completed], timeout: 10)
    }

    func testTargetedCancelBeforeDispatchAndDuringFallback() {
        let token = ConnectCancellation()
        let id = UUID().uuidString
        XCTAssertTrue(token.request(family: "wireguard", requestID: id))
        // A replay of an old record and another family are unrelated.
        token.begin()
        XCTAssertFalse(token.isRequested)
        token.end()
        token.begin(family: "openvpn", requestID: id)
        XCTAssertFalse(token.isRequested)
        token.end()
        token.begin(family: "wireguard", requestID: id)
        XCTAssertTrue(token.isRequested)
        token.end()

        let reconnect = UUID().uuidString
        token.begin(family: "openvpn", requestID: reconnect)
        XCTAssertFalse(token.request(family: "wireguard", requestID: nil))
        XCTAssertFalse(token.isRequested)
        XCTAssertTrue(token.request(family: "openvpn", requestID: reconnect))
        XCTAssertTrue(token.isRequested)
        token.end()
        XCTAssertTrue(token.request(family: "openvpn", requestID: reconnect))
        token.reopen()
        token.begin(family: "openvpn", requestID: reconnect)
        XCTAssertFalse(token.isRequested)
    }

    func testOnlyARequestInFlightIsCancelled() {
        let cancellation = ConnectCancellation()
        XCTAssertFalse(cancellation.request())
        XCTAssertFalse(cancellation.isRequested)

        cancellation.begin()
        XCTAssertTrue(cancellation.isInFlight)
        XCTAssertTrue(cancellation.waitUnlessCancelled(milliseconds: 0))
        XCTAssertTrue(cancellation.waitUnlessCancelled(milliseconds: 1))
        XCTAssertTrue(cancellation.request())
        XCTAssertTrue(cancellation.isRequested)
        XCTAssertFalse(cancellation.waitUnlessCancelled(milliseconds: 0))
        cancellation.end()

        // The next request starts anew.
        XCTAssertFalse(cancellation.isInFlight)
        cancellation.begin()
        XCTAssertFalse(cancellation.isRequested)
    }

    func testAStopCancelsTheLaterRequestsToo() {
        let cancellation = ConnectCancellation()
        cancellation.begin()
        cancellation.shutdown()
        XCTAssertTrue(cancellation.isRequested)
        cancellation.end()
        XCTAssertTrue(cancellation.isRequested)
        cancellation.begin()
        XCTAssertTrue(cancellation.isRequested)
        XCTAssertFalse(cancellation.waitUnlessCancelled(milliseconds: 60_000))
        cancellation.end()

        cancellation.reopen()
        XCTAssertFalse(cancellation.isRequested)
    }

    func testACancellationEndsTheWaitAtOnce() {
        for stop in [false, true] {
            let cancellation = ConnectCancellation()
            cancellation.begin()
            let ended = expectation(description: "the wait ended")
            DispatchQueue.global().async {
                if !cancellation.waitUnlessCancelled(milliseconds: 60_000) { ended.fulfill() }
            }
            if stop { cancellation.shutdown() } else { cancellation.request() }
            wait(for: [ended], timeout: 10)
        }
    }
}

final class EngineHandoffTests: XCTestCase {
    func testAnOpenVpnStopTimeoutNeverLeavesAnAdvertisedTunnel() {
        // Suspension and deletion retain ownership. A disconnect releases
        // it only on a confirmed stop.
        for successor in [TunnelOwner.openvpn, .none] {
            var phases: [TunnelPhase] = []
            var running = true
            var health: Bool? = true
            var standby = false
            let result = EngineHandoff.prepare(
                from: .openvpn, to: successor, publish: { owner, phase, active in
                    XCTAssertEqual(owner, .openvpn)
                    phases.append(phase)
                    running = active
                    if !active { health = nil }
                }, stop: {
                    XCTAssertEqual(phases, [.connecting])
                    XCTAssertFalse(running)
                    XCTAssertNil(health)
                    return false
                }, configure: {
                    XCTFail("Unconfirmed stop cannot release the old protection")
                }, armStandby: {
                    XCTAssertEqual(phases, [.connecting, .standby])
                    standby = true
                    return nil
                })
            XCTAssertNotNil(result)
            XCTAssertTrue(standby)
            XCTAssertFalse(running)
            XCTAssertNil(health)
        }
    }

    func testWireGuardCannotTakeAnUnconfirmedOpenVpnSession() {
        let waiting = DispatchSemaphore(value: 0)
        let finishStop = DispatchSemaphore(value: 0)
        let done = expectation(description: "Core reported its stop")
        DispatchQueue.global().async {
            var states = [TunnelPhase]()
            let error = EngineHandoff.prepare(
                from: .openvpn, to: .wireguard, publish: { owner, phase, running in
                    XCTAssertEqual(owner, .openvpn)
                    XCTAssertFalse(running)
                    states.append(phase)
                }, stop: {
                    XCTAssertEqual(states, [.connecting])
                    waiting.signal()
                    XCTAssertEqual(finishStop.wait(timeout: .now() + 5), .success)
                    return false
                }, configure: {
                    XCTFail("the successor cannot take the interface")
                }, armStandby: {
                    XCTAssertEqual(states, [.connecting, .standby])
                    return nil
                })
            XCTAssertEqual(error?.code, "tunnel_active")
            XCTAssertEqual(states, [.connecting, .standby])
            done.fulfill()
        }
        XCTAssertEqual(waiting.wait(timeout: .now() + 5), .success)
        finishStop.signal()
        wait(for: [done], timeout: 10)
    }

    func testRejectedStandbyNeverRestoresTheStoppedOwner() {
        for owner in [TunnelOwner.wireguard, .stealth] {
            var stopped = false
            var configured = false
            var active = true
            var phase = TunnelPhase.tunnel
            var current = owner
            let error = EngineHandoff.prepare(
                from: owner, to: .openvpn, publish: { newOwner, newPhase, running in
                    current = newOwner
                    phase = newPhase
                    active = running
                }, stop: {
                    XCTAssertEqual(phase, .connecting)
                    XCTAssertFalse(active)
                    stopped = true
                    return true
                }, configure: {
                    XCTAssertTrue(stopped)
                    configured = true
                }, armStandby: {
                    XCTAssertTrue(configured)
                    XCTAssertEqual(phase, .standby)
                    return TunnelError("network_protection_failed")
                })
            XCTAssertEqual(error?.code, "network_protection_failed")
            XCTAssertEqual(phase, .standby)
            XCTAssertEqual(current, .openvpn)
            XCTAssertFalse(active)
        }
    }
}

// SPDX-License-Identifier: MPL-2.0
//
// When a WireGuard peer counts as unresponsive (WireGuardPeerHealth).

import Foundation
import XCTest

final class WireGuardPeerHealthTests: XCTestCase {
    func testDiagnosticHandshakeAgeAfterClockCorrection() {
        let noon: UInt64 = 1_798_113_600
        let sample = WireGuardPeerStats(handshake: noon)
        XCTAssertNil(sample.diagnosticHandshakeAgeMs(nowUnix: noon - 120))
        XCTAssertEqual(sample.diagnosticHandshakeAgeMs(nowUnix: noon), 0)
        XCTAssertEqual(sample.diagnosticHandshakeAgeMs(nowUnix: noon + 120), 120_000)
        XCTAssertEqual(sample.diagnosticHandshakeAgeMs(nowUnix: noon + 604_800), 604_800_000)
        XCTAssertNil(sample.diagnosticHandshakeAgeMs(nowUnix: noon + 604_801))
        XCTAssertNil(WireGuardPeerStats().diagnosticHandshakeAgeMs(nowUnix: noon))
    }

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

    /// The engine hides a session it renews, after a wake for example.
    func testARenewalKeepsTheVerdictForALimitedTime() {
        var health = WireGuardPeerHealth()
        var stats = WireGuardPeerStats(tx: 1000, rx: 1000, handshake: 1)
        let hidden = WireGuardPeerStats(tx: 1000, rx: 1000)
        XCTAssertFalse(health.observe(hidden, nowMs: 0))
        XCTAssertTrue(health.observe(stats, nowMs: 1_000))
        XCTAssertTrue(health.observe(hidden, networkAvailable: false, nowMs: 200_000))
        XCTAssertTrue(health.observe(hidden, networkAvailable: false, nowMs: 230_000))
        // The wait starts once a network can carry the exchange.
        XCTAssertTrue(health.observe(hidden, nowMs: 240_000))
        XCTAssertTrue(health.observe(hidden, nowMs: 246_000))
        stats.handshake = 2
        XCTAssertTrue(health.observe(stats, nowMs: 247_000))

        XCTAssertTrue(health.observe(hidden, nowMs: 300_000))
        XCTAssertTrue(health.observe(hidden, nowMs: 314_999))
        XCTAssertFalse(health.observe(hidden, nowMs: 315_000))
        XCTAssertFalse(health.observe(hidden, networkAvailable: false, nowMs: 400_000))
        stats.handshake = 3
        XCTAssertTrue(health.observe(stats, nowMs: 401_000))
    }

    func testARenewalDoesNotHideAStall() {
        var health = WireGuardPeerHealth()
        var stats = WireGuardPeerStats(tx: 1000, rx: 1000, handshake: 1)
        for second in stride(from: UInt64(0), through: 250, by: 10) {
            stats.tx += 100
            _ = health.observe(stats, nowMs: second * 1000)
        }
        stats.handshake = 0
        XCTAssertFalse(health.observe(stats, nowMs: 251_000))
        XCTAssertFalse(health.observe(stats, networkAvailable: false, nowMs: 252_000))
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

final class WireGuardStartupTests: XCTestCase {
    private let startup = WireGuardStartup(handle: 7, generation: 2)
    private let live = EngineStatus(lastHandshakeUnixSeconds: 100, rxBytes: 80, txBytes: 60,
                                    probePassed: true, stoppedCode: FuzeCode.ok, refusedSends: 0)

    func testSixthCandidateStillGetsTimeAfterFiveHandshakesWithoutTraffic() throws {
        var now: UInt64 = 0
        let limits = WireGuardDeadlines(replyBy: nil, now: now)
        XCTAssertEqual(limits.attempts, 65_000)
        for remaining in stride(from: 6, through: 1, by: -1) {
            let start = now
            let slot = try XCTUnwrap(limits.candidate(now: now, remaining: remaining))
            XCTAssertTrue(slot.wait(windowMs: WireGuardController.handshakeWindowMs, solicit: {},
                                    read: { now >= start + 500 }, running: { true },
                                    nowMs: { now }, pause: { now += $0 }))
            let received = slot.wait(windowMs: WireGuardController.initialTrafficWindowMs, solicit: {},
                                     read: { remaining == 1 && now >= start + 1_000 },
                                     running: { true }, nowMs: { now }, pause: { now += $0 })
            XCTAssertEqual(received, remaining == 1)
            if !received {
                XCTAssertEqual(now - start, slot.budget)
                XCTAssertEqual(now, slot.deadline)
            }
        }
        XCTAssertLessThan(now, limits.attempts)
        let first = try XCTUnwrap(limits.candidate(now: 0, remaining: 6))
        let next = try XCTUnwrap(limits.candidate(now: 500, remaining: 5))
        XCTAssertGreaterThan(next.budget, first.budget)
        XCTAssertNil(limits.candidate(now: limits.attempts, remaining: 1))
    }

    func testSlowFinalRoutesAndFailureCleanupFitRunnerDeadline() throws {
        for name in ["connect", "connectStealth", "connectAmneziaWg", "reconnect"] {
            XCTAssertTrue(TunnelMethod.usesWireGuardDeadline(TunnelMethod.wireguard(name)))
        }
        XCTAssertFalse(TunnelMethod.usesWireGuardDeadline(TunnelMethod.openvpn("reconnect")))
        let reply = TunnelIPC.wireGuardReplyMs
        var request = TunnelRequest(method: TunnelMethod.wireguard("reconnect"))
        request.wireGuardDeadlineMs = reply
        let received = try TunnelRequest.decode(request.encoded())
        let deadlines = WireGuardDeadlines(replyBy: received.wireGuardDeadlineMs, now: 3_000)
        XCTAssertEqual(deadlines.attempts, 65_000) // Three seconds in the queue count.
        for start: UInt64 in [64_000, 65_000] {
            XCTAssertGreaterThanOrEqual(WireGuardDeadlines.settingsWait(until: deadlines.finalSettings,
                                                                       now: start), 18)
            let applied = start + 18_000
            let cancellation = ConnectCancellation()
            cancellation.begin()
            XCTAssertTrue(startup.accepts(live, currentHandle: 7, currentGeneration: 2, now: applied,
                                          deadline: deadlines.finalSettings, cancelled: cancellation.isRequested))
            cancellation.request()
            XCTAssertFalse(startup.accepts(live, currentHandle: 7, currentGeneration: 2, now: applied,
                                           deadline: deadlines.finalSettings, cancelled: cancellation.isRequested))
            // An error or cancellation after the final apply needs a second apply.
            XCTAssertGreaterThanOrEqual(WireGuardDeadlines.settingsWait(until: deadlines.cleanup, now: applied), 18)
            XCTAssertLessThan(applied + 18_000, deadlines.cleanup)
            XCTAssertLessThan(deadlines.cleanup, reply)
        }
        XCTAssertFalse(startup.accepts(live, currentHandle: 7, currentGeneration: 2, now: deadlines.finalSettings,
                                       deadline: deadlines.finalSettings, cancelled: false))
        XCTAssertEqual(WireGuardDeadlines.settingsWait(until: deadlines.cleanup, now: reply), 0)
        XCTAssertNil(WireGuardDeadlines(replyBy: 1_000, now: 2_000).candidate(now: 2_000, remaining: 1))
    }

    func testLateConnectionConfirmationRequiresExactRequestAndStillRunningGeneration() throws {
        var request = TunnelRequest(method: TunnelMethod.wireguard("connect"))
        request.wireGuardDeadlineMs = TunnelIPC.wireGuardReplyMs
        let warning: JSONValue = .object(["splitTunnelUnroutedRanges": .array([.string("2001:db8::/32")])])
        let reply = TunnelReply.success(request.id, warning, mutationGeneration: "activation")
        let receipt = try XCTUnwrap(WireGuardReceipt(request, reply: try TunnelReply.decode(reply.encoded()), generation: 1))
        XCTAssertEqual(receipt.mutationGeneration, "activation")
        XCTAssertEqual(receipt.confirmed(for: request.id, currentGeneration: 1), warning)
        XCTAssertNil(receipt.confirmed(for: UUID().uuidString, currentGeneration: 1))
        XCTAssertNil(receipt.confirmed(for: request.id, currentGeneration: 2))
        XCTAssertNil(WireGuardReceipt(request, reply: .success(UUID().uuidString), generation: 1))
        XCTAssertNil(WireGuardReceipt(request, reply: .failure(request.id, TunnelError("connection_cancelled")),
                                      generation: 1))
        request.method = TunnelMethod.wireguard("reconnect")
        XCTAssertNil(WireGuardReceipt(request, reply: .success(request.id, .bool(false)), generation: 1))
        request.wireGuardDeadlineMs = nil
        XCTAssertNil(WireGuardReceipt(request, reply: .success(request.id, .bool(true)), generation: 1))
    }

    func testHandshakeRenewalNeedsNewTrafficWithinTheOriginalDeadline() {
        var traffic = WireGuardInitialTraffic(baseline: WireGuardPeerStats(rx: 90, handshake: 100, receivedIPPackets: 1))
        XCTAssertFalse(traffic.hasResponse(WireGuardPeerStats(rx: 180, handshake: 106, receivedIPPackets: 2)))
        XCTAssertFalse(traffic.hasResponse(WireGuardPeerStats(rx: 180, handshake: 106, receivedIPPackets: 2)))
        XCTAssertTrue(traffic.hasResponse(WireGuardPeerStats(rx: 240, handshake: 106, receivedIPPackets: 3)))

        var now: UInt64 = 0
        let slot = WireGuardDeadlines.Candidate(budget: 30_000, deadline: 30_000)
        XCTAssertFalse(slot.wait(windowMs: WireGuardController.initialTrafficWindowMs, solicit: {}, read: {
            traffic.hasResponse(WireGuardPeerStats(rx: 240, handshake: 107 + now / 1_000, receivedIPPackets: 3))
        }, running: { true }, nowMs: { now }, pause: { now += $0 }))
        XCTAssertEqual(now, WireGuardController.initialTrafficWindowMs)
    }

    func testTwoHandshakesInOneSecondCannotShareTrafficEvidence() {
        var sample = live
        sample.lastHandshakeNanoseconds = 123
        var traffic = WireGuardInitialTraffic(baseline: WireGuardPeerStats(sample))
        // The UAPI can expose 92 handshake bytes before its new timestamp.
        sample.rxBytes += 92
        XCTAssertFalse(traffic.hasResponse(WireGuardPeerStats(sample)))
        sample.lastHandshakeNanoseconds = 456
        sample.receivedIPPackets += 1
        sample.rxBytes += 60
        XCTAssertFalse(traffic.hasResponse(WireGuardPeerStats(sample)))
        sample.rxBytes += 32 // An empty keepalive is not data either.
        XCTAssertFalse(traffic.hasResponse(WireGuardPeerStats(sample)))
        sample.receivedIPPackets += 1
        sample.rxBytes += 60
        XCTAssertTrue(traffic.hasResponse(WireGuardPeerStats(sample)))

        var down = sample
        down.lastHandshakeUnixSeconds = 0
        down.lastHandshakeNanoseconds = 0
        XCTAssertFalse(traffic.hasResponse(WireGuardPeerStats(down)))
        XCTAssertFalse(traffic.hasResponse(WireGuardPeerStats(sample)))
    }

    func testAmneziaProbeAlreadyAnsweredOnFirstRead() {
        for sample in [live, live] {
            XCTAssertTrue(WireGuardStartup.amneziaProof(sample))
            XCTAssertTrue(startup.accepts(sample, currentHandle: 7, currentGeneration: 2,
                                          now: 10, deadline: 100, cancelled: false))
            XCTAssertFalse(startup.accepts(sample, currentHandle: 8, currentGeneration: 2,
                                           now: 10, deadline: 100, cancelled: false))
        }
        var sample = live
        sample.probePassed = false
        XCTAssertFalse(WireGuardStartup.amneziaProof(sample))
        sample = live
        sample.txBytes = 0
        XCTAssertFalse(WireGuardStartup.amneziaProof(sample))
        sample = live
        sample.rxBytes = 0
        XCTAssertFalse(WireGuardStartup.amneziaProof(sample))
    }

    func testStoppedEngineOrChangedGenerationDuringDomainLookupCannotPublishSuccess() {
        var sample = live
        XCTAssertTrue(startup.accepts(sample, currentHandle: 7, currentGeneration: 2,
                                      now: 10, deadline: 100, cancelled: false))
        sample.stoppedCode = FuzeCode.engineStopped
        XCTAssertFalse(startup.accepts(sample, currentHandle: 7, currentGeneration: 2,
                                       now: 50, deadline: 100, cancelled: false))
        XCTAssertFalse(startup.accepts(live, currentHandle: 7, currentGeneration: 3,
                                       now: 50, deadline: 100, cancelled: false))
        XCTAssertFalse(startup.accepts(live, currentHandle: -1, currentGeneration: 2,
                                       now: 50, deadline: 100, cancelled: false))
    }

    func testLinkDownWithRetainedCountersIsUnhealthyUntilANewHandshake() {
        var peer = WireGuardActivePeer()
        peer.activate(publicKey: "test", stats: WireGuardPeerStats(live), nowMs: 1)
        var sample = live
        sample.lastHandshakeUnixSeconds = 0
        XCTAssertFalse(startup.accepts(sample, currentHandle: 7, currentGeneration: 2,
                                       now: 2, deadline: 100, cancelled: false))
        XCTAssertTrue(peer.observe(WireGuardPeerStats(sample), networkAvailable: true, nowMs: 2))
        let late = 2 + WireGuardPeerHealth.renewalMs
        XCTAssertFalse(peer.observe(WireGuardPeerStats(sample), networkAvailable: true, nowMs: late))
        sample.lastHandshakeUnixSeconds = 101
        XCTAssertTrue(peer.observe(WireGuardPeerStats(sample), networkAvailable: true, nowMs: late + 1))
    }

    func testReopeningSocketsMustFinishBeforeStartupCanSucceed() {
        var ready = live
        ready.receivedIPPackets = 1
        let candidate = WireGuardConnectedCandidate(startup: startup, proof: WireGuardPeerStats(ready))
        var closed = ready
        closed.lastHandshakeUnixSeconds = 0
        let rejected = candidate.finalSample(deadline: 500, read: { closed }, solicit: {}, running: { true },
                                             nowMs: { 500 }, pause: { _ in XCTFail("expired") })
        XCTAssertNil(rejected)
        var now: UInt64 = 0
        let timeout = candidate.finalSample(deadline: 500, read: { closed }, solicit: {}, running: { true },
                                            nowMs: { now }, pause: { now += $0 })
        XCTAssertNil(timeout)
        XCTAssertEqual(now, 500)
        now = 0
        let renewed = candidate.finalSample(deadline: 500, read: {
            if now < 100 { return closed }
            var sample = ready
            if now >= 200 { sample.receivedIPPackets += 1 }
            return sample
        }, solicit: {}, running: { true }, nowMs: { now }, pause: { now += $0 })
        XCTAssertEqual(renewed?.receivedIPPackets, 2)
        XCTAssertEqual(now, 200)
    }

    func testInitialDownAndRestoredLinkRequireTheCurrentAmneziaProbe() {
        var sample = live
        sample.lastHandshakeUnixSeconds = 0
        sample.probePassed = false
        XCTAssertFalse(startup.accepts(sample, currentHandle: 7, currentGeneration: 2,
                                       now: 1, deadline: 100, cancelled: false))
        sample.lastHandshakeUnixSeconds = 101
        XCTAssertFalse(WireGuardStartup.amneziaProof(sample))
        sample.probePassed = true
        XCTAssertTrue(WireGuardStartup.amneziaProof(sample))
    }

    func testFinalSettingsCannotTransferTheProofToAnotherHandshake() {
        var original = live
        original.receivedIPPackets = 1
        original.lastHandshakeNanoseconds = 123
        let candidate = WireGuardConnectedCandidate(startup: startup, proof: WireGuardPeerStats(original))
        let unchanged = candidate.finalSample(deadline: 500, read: { original }, solicit: { XCTFail("same session") },
                                              running: { true }, nowMs: { 0 }, pause: { _ in XCTFail("no new wait") })
        XCTAssertEqual(unchanged, original)
        for sameSecond in [true, false] {
            for newPacket in [true, false] {
                var now: UInt64 = 0
                var requests = 0
                var next = original
                if sameSecond { next.lastHandshakeNanoseconds = 456 }
                else { next.lastHandshakeUnixSeconds += 1 }
                next.rxBytes += 92
                let result = candidate.finalSample(deadline: 500, read: {
                    if newPacket && now >= 200 { next.receivedIPPackets = 2 }
                    return next
                }, solicit: { requests += 1 }, running: { true }, nowMs: { now }, pause: { now += $0 })
                XCTAssertEqual(requests, 1)
                XCTAssertEqual(result?.receivedIPPackets, newPacket ? 2 : nil)
                XCTAssertEqual(now, newPacket ? 200 : 500)
            }
        }
    }

    func testCancellationAndPublicationHaveOnlyOneWinner() {
        for name in ["connect", "connectStealth", "connectAmneziaWg", "reconnect"] {
            for cancelFirst in [true, false] {
                let cancellation = ConnectCancellation()
                var request = TunnelRequest(method: TunnelMethod.wireguard(name))
                request.wireGuardDeadlineMs = 100
                let id = request.id
                cancellation.begin(family: "wireguard", requestID: id)
                let validated = DispatchSemaphore(value: 0)
                let resume = DispatchSemaphore(value: 0)
                let cancelled = expectation(description: "cancellation returned")
                DispatchQueue.global().async {
                    XCTAssertEqual(validated.wait(timeout: .now() + 5), .success)
                    XCTAssertEqual(cancellation.request(family: "wireguard", requestID: id), cancelFirst)
                    resume.signal()
                    cancelled.fulfill()
                }
                let result = startup.commit(live, currentHandle: 7, currentGeneration: 2,
                                            now: 10, deadline: 100, cancelled: cancellation.isRequested) {
                    if cancelFirst {
                        validated.signal()
                        XCTAssertEqual(resume.wait(timeout: .now() + 5), .success)
                    }
                    let success = cancellation.finishSuccessfulConnect()
                    if !cancelFirst {
                        validated.signal()
                        XCTAssertEqual(resume.wait(timeout: .now() + 5), .success)
                    }
                    return success
                }
                wait(for: [cancelled], timeout: 10)
                XCTAssertEqual(result, cancelFirst ? .connectionCancelled : .none)
                let reply: TunnelReply = result == .none ? .success(id) : .failure(id, result.error())
                XCTAssertEqual(WireGuardReceipt(request, reply: reply, generation: 2) != nil, !cancelFirst)
                cancellation.end()
            }
        }
    }

    func testAnInvalidStatusDoesNotCommitOrConsumeTheCancellationToken() {
        let cancellation = ConnectCancellation()
        cancellation.begin()
        let result = startup.commit(live, currentHandle: 7, currentGeneration: 3,
                                    now: 10, deadline: 100, cancelled: false) {
            XCTFail("the generation changed")
            return cancellation.finishSuccessfulConnect()
        }
        XCTAssertEqual(result, .serviceFailure)
        XCTAssertTrue(cancellation.request())
        cancellation.end()
    }

    func testReconnectFallbackCommitsOnlyAfterItsOwnValidation() {
        let token = ConnectCancellation()
        var request = TunnelRequest(method: "wireguard.reconnect")
        request.wireGuardDeadlineMs = 100
        token.begin(family: "wireguard", requestID: request.id)
        // A missing in-memory profile is not a successful connection.
        XCTAssertNil(WireGuardReceipt(request, reply: .success(request.id, .bool(false)), generation: 1))
        XCTAssertFalse(token.request(family: "openvpn", requestID: nil))
        let result = startup.commit(live, currentHandle: 7, currentGeneration: 2,
                                    now: 10, deadline: 100, cancelled: token.isRequested) {
            token.finishSuccessfulConnect()
        }
        XCTAssertEqual(result, .none)
        XCTAssertFalse(token.finishSuccessfulConnect())
        XCTAssertFalse(token.request(family: "wireguard", requestID: request.id))
        token.end()
    }

    func testInterruptedStealthDoesNotAdvertiseHealthAndCannotSettleASuccessor() {
        var interruption = EngineHandoff.Interruption()
        var serial: UInt64 = 4
        var phase = TunnelPhase.tunnel
        var running = true
        var healthy: Bool? = true
        var unrouted = true
        interruption.withdraw(stopped: .stealth, owner: .stealth, serial: &serial, phase: &phase,
                              running: &running, healthy: &healthy, unrouted: &unrouted)
        XCTAssertFalse(running)
        XCTAssertNil(healthy)
        XCTAssertFalse(unrouted)
        XCTAssertEqual(phase, .connecting)
        XCTAssertTrue(EngineHandoff.canOfferRelay(in: phase))
        XCTAssertTrue(interruption.pending(serial: serial, phase: phase))
        serial += 1
        XCTAssertFalse(interruption.pending(serial: serial, phase: phase))
        phase = .tunnel
        running = true
        healthy = true
        interruption.withdraw(stopped: .stealth, owner: .openvpn, serial: &serial, phase: &phase,
                              running: &running, healthy: &healthy, unrouted: &unrouted)
        XCTAssertTrue(running)
        XCTAssertEqual(healthy, true)
        XCTAssertFalse(EngineHandoff.canOfferRelay(in: phase))
    }

    func testWireGuardStopsAdvertisingBeforeBlockingOnTheRelay() {
        for owner in [TunnelOwner.stealth, .wireguard, .amneziawg] {
            for release in [true, false] {
                let operation = release ? "disconnect" : "suspendForMigration"
                XCTAssertFalse(owner.isOtherFamilyStop(TunnelMethod.wireguard(operation)))
                XCTAssertTrue(owner.isOtherFamilyStop(TunnelMethod.openvpn(operation)))
                XCTAssertTrue(TunnelOwner.openvpn.isOtherFamilyStop(TunnelMethod.wireguard(operation)))
                XCTAssertFalse(TunnelOwner.none.isOtherFamilyStop(TunnelMethod.wireguard(operation)))
                var phases = [TunnelPhase]()
                var stopped = false
                let error = WireGuardController.finish(owner: owner, release: release, publish: { current, phase, running in
                    XCTAssertEqual(current, release && stopped ? .none : owner)
                    XCTAssertFalse(running)
                    phases.append(phase)
                }, stop: {
                    // This is the interval in which the relay still owns the
                    // interface and a concurrent status read can arrive.
                    XCTAssertEqual(phases, [.connecting])
                    stopped = true
                }, armStandby: {
                    XCTAssertTrue(stopped)
                    XCTAssertEqual(phases, [.connecting, .standby])
                    return TunnelError("network_protection_failed")
                })
                XCTAssertEqual(error?.code, "network_protection_failed")
                XCTAssertEqual(phases.last, .standby)
            }
        }
        XCTAssertNil(WireGuardController.finish(owner: .openvpn, release: false,
                                                publish: { _, _, _ in XCTFail("other owner") },
                                                stop: { XCTFail("other engine") },
                                                armStandby: { XCTFail("other protection"); return nil }))
    }

    func testOnlyActiveOwnerReportsTrafficAfterRestore() {
        for owner in TunnelOwner.allCases {
            for method in [TunnelMethod.wireguard("trafficStatistics"), TunnelMethod.openvpn("trafficStatistics")] {
                let expected = method.hasPrefix("openvpn.") ? owner == .openvpn :
                    [TunnelOwner.wireguard, .amneziawg, .stealth].contains(owner)
                XCTAssertEqual(owner.reportsTraffic(for: method, phase: .tunnel, running: true), expected)
                XCTAssertFalse(owner.reportsTraffic(for: method, phase: .tunnel, running: false))
                XCTAssertFalse(owner.reportsTraffic(for: method, phase: .standby, running: true))
                XCTAssertFalse(owner.reportsTraffic(for: method, phase: .connecting, running: true))
            }
        }
    }

    func testIncludedIPv6RangeReportFollowsIPv4OnlyOnConnectAndResume() throws {
        let range = "2001:db8::/32"
        var protection = SessionProtection()
        protection.split = try XCTUnwrap(SplitTunnelPolicy.decode(mode: "include", ranges: [range],
                                                                  domains: [], allowLan: false))
        var wg = WireGuardConfiguration()
        wg.address = "10.0.0.2/32"
        wg.addresses = [wg.address, "fd00::2/128"]
        wg.allowedIps = ["0.0.0.0/0", "::/0"]
        var ovpn = OpenVpnActivationArguments(
            certificatePem: "", caCertificatePem: "", tlsCryptV2ClientKey: "", endpoint: "",
            address: wg.address, serverName: "", addresses: wg.addresses, allowedIps: wg.allowedIps,
            ciphers: [], dns: [], ipv6Enabled: true, remoteCertTlsServer: true, protection: protection)
        for ipv4Only in [true, false] {
            protection.ipv4Only = ipv4Only
            let resumed = protection.resumed(by: ArgumentMap(["ipv4Only": .bool(!ipv4Only)]))
            for options in [protection, resumed] {
                wg.protection = options
                ovpn.protection = options
                for stealth in [false, true] {
                    wg.stealth = stealth
                    for routes in [wg.fullTunnel, ovpn.fullTunnel] {
                        let reply = options.split.connectReply(fullTunnel: routes)
                        XCTAssertEqual(options.split.unroutedPrefixes(fullTunnel: routes).map { $0.text },
                                       options.ipv4Only ? [range] : [])
                        if options.ipv4Only {
                            XCTAssertEqual(reply["splitTunnelUnroutedRanges"], .array([.string(range)]))
                        } else {
                            XCTAssertEqual(reply, .null)
                        }
                    }
                }
            }
        }
    }
}

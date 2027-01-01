// SPDX-License-Identifier: MPL-2.0
//
// The C++ decisions of the OpenVPN bridge that need neither OpenVPN 3 Core
// nor a server: what PUSH_REPLY must and may carry
// (FZActivationContract.hpp) and how an attempt ends (FZOpenVPNFailure.hpp).

#import <XCTest/XCTest.h>

#if FUZE_WITH_OPENVPN

#include <atomic>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "../PacketTunnel/OpenVPN/FZActivationContract.hpp"
#include "../PacketTunnel/OpenVPN/FZOpenVPNEngine.hpp"
#include "../PacketTunnel/OpenVPN/FZOpenVPNFailure.hpp"

using namespace fuzevpn::ovpn;

@interface OpenVPNContractTests : XCTestCase
@end

@implementation OpenVPNContractTests

- (void)testAnActivationRequiresAFullTunnel {
    ActivationNetworkContract contract;
    XCTAssertTrue(BuildActivationNetworkContract({"10.8.0.2/32"}, {"10.8.0.1"}, false, &contract));
    XCTAssertTrue(contract.enabled);

    NetworkPostcondition pushed;
    pushed.addresses = {"10.8.0.2"};
    pushed.routes = {"0.0.0.0/1", "128.0.0.0/1"};
    pushed.dns = {"10.8.0.1"};
    const std::vector<unsigned> prefixes = {24u};
    XCTAssertEqual(ActivationNetworkContractFailures(contract, pushed, prefixes), 0u);

    NetworkPostcondition otherAddress = pushed;
    otherAddress.addresses = {"10.8.0.3"};
    XCTAssertEqual(ActivationNetworkContractFailures(contract, otherAddress, prefixes), kContractAddresses);

    NetworkPostcondition halfTunnel = pushed;
    halfTunnel.routes = {"0.0.0.0/1"};
    XCTAssertEqual(ActivationNetworkContractFailures(contract, halfTunnel, prefixes), kContractRoutes);

    NetworkPostcondition otherResolver = pushed;
    otherResolver.dns = {"192.0.2.53"};
    XCTAssertEqual(ActivationNetworkContractFailures(contract, otherResolver, prefixes), kContractDns);

    // No contract is no permission.
    const ActivationNetworkContract none{};
    XCTAssertEqual(ActivationNetworkContractFailures(none, pushed, prefixes),
                   kContractAddresses | kContractRoutes | kContractDns);
}

- (void)testAnInvalidActivationHasNoContract {
    ActivationNetworkContract contract;
    XCTAssertFalse(BuildActivationNetworkContract({}, {"10.8.0.1"}, false, &contract));
    XCTAssertFalse(BuildActivationNetworkContract({"10.8.0.2/32"}, {}, false, &contract));
    XCTAssertFalse(BuildActivationNetworkContract({"10.8.0.2"}, {"10.8.0.1"}, false, &contract));
    XCTAssertFalse(BuildActivationNetworkContract({"10.8.0.2/33"}, {"10.8.0.1"}, false, &contract));
    XCTAssertFalse(BuildActivationNetworkContract({"10.8.0.2/32"}, {"10.8.0.1"}, true, &contract));
    XCTAssertFalse(contract.enabled);
}

- (void)testOnlyTheCiphersOfTheActivationAreAccepted {
    const std::vector<std::string> mixed = {"aes-256-gcm", "AES-128-CBC", "DES-EDE3-CBC", "AES-256-GCM",
                                            "CHACHA20-POLY1305"};
    const std::vector<std::string> expected = {"AES-256-GCM", "CHACHA20-POLY1305"};
    XCTAssertTrue(ActivationDataCiphers(mixed) == expected);
    // Core announces AEAD ciphers only: a list without one allows nothing.
    XCTAssertTrue(ActivationDataCiphers({"AES-256-CBC", "none", "AES-256-GCM-SIV"}).empty());

    // The accepted names come before the refusal of every other one.
    XCTAssertTrue(DataCipherFilters(expected) ==
                  "pull-filter accept \"cipher AES-256-GCM\"\n"
                  "pull-filter accept \"cipher CHACHA20-POLY1305\"\n"
                  "pull-filter reject \"cipher\"\n");
}

- (void)testATunnelCountsOnlyOnceItsSettingsAreApplied {
    OpenVpnConnectionState applied;
    applied.Event("CONNECTED", false, false, true);
    XCTAssertTrue(applied.connected);
    XCTAssertFalse(applied.terminal);
    applied.Event("RECONNECTING", false, false);
    XCTAssertFalse(applied.connected);
    XCTAssertFalse(applied.terminal);

    OpenVpnConnectionState notApplied;
    notApplied.Event("CONNECTED", false, false, false);
    XCTAssertFalse(notApplied.connected);
    XCTAssertTrue(notApplied.terminal);
}

- (void)testARestartOfTheServerLeavesCoreItsRetry {
    const auto terminal = [](const char *name, const char *detail, bool fatal) {
        OpenVpnConnectionState state;
        state.Event(name, true, fatal, true, detail);
        return state.terminal;
    };
    XCTAssertFalse(terminal("CLIENT_RESTART", "server restarting", false));
    XCTAssertTrue(terminal("CLIENT_RESTART", "rejected pushed option: cipher AES-256-CBC", false));
    XCTAssertTrue(terminal("CLIENT_HALT", "", false));
    XCTAssertTrue(terminal("AUTH_FAILED", "", false));
    // Core retries after these too, but they are errors of this Mac.
    XCTAssertTrue(terminal("TRANSPORT_ERROR", "", false));
    XCTAssertTrue(terminal("TUN_ERROR", "", false));

    // In a session that was established, too, and then it is not connected.
    OpenVpnConnectionState established;
    established.Event("CONNECTED", false, false, true);
    established.Event("CLIENT_RESTART", true, false, true, "server restarting");
    XCTAssertFalse(established.connected);
    XCTAssertFalse(established.terminal);
    established.Event("CONNECTED", false, false, true);
    XCTAssertTrue(established.connected);
}

- (void)testHealthFallsOnTheErrorBeforeTheDelayedRetry {
    for (const char *name : {"CLIENT_RESTART", "TUN_ERROR", "TRANSPORT_ERROR"}) {
        OpenVpnConnectionState state;
        auto change = state.Event("CONNECTED", false, false);
        XCTAssertTrue(change.has_value() && *change);
        change = state.Event(name, true, false, true, "server restarting");
        XCTAssertTrue(change.has_value() && !*change);
        XCTAssertFalse(state.connected);
        XCTAssertTrue(state.rejected_option == nullptr);
        XCTAssertFalse(state.Event("RECONNECTING", false, false).has_value());
        XCTAssertFalse(state.connected);
        change = state.Event("CONNECTED", false, false);
        XCTAssertTrue(change.has_value() && *change);
        XCTAssertTrue(state.connected);
        XCTAssertFalse(state.Event("CONNECTED", false, false).has_value());
    }
}

- (void)testRefusedPushEndsEvenAnEstablishedSessionAndPreservesTheCause {
    OpenVpnConnectionState state;
    state.Event("CONNECTED", false, false);
    state.Event("CLIENT_RESTART", true, false, true, "server restarting");
    XCTAssertTrue(state.rejected_option == nullptr);
    state.Event("RECONNECTING", false, false);
    state.Event("CLIENT_RESTART", true, false, true, "rejected pushed option: cipher AES-256-CBC");
    XCTAssertTrue(state.terminal);
    XCTAssertTrue(state.rejected_option &&
                  std::string_view(state.rejected_option) == "openvpn_profile_crypto_failed");
    XCTAssertFalse(state.Event("RECONNECTING", false, false).has_value());
    XCTAssertFalse(state.Event("CONNECTED", false, false).has_value());
    state.Event("DISCONNECTED", false, false);
    state.Complete();
    XCTAssertFalse(state.connected);
    XCTAssertTrue(state.rejected_option &&
                  std::string_view(state.rejected_option) == "openvpn_profile_crypto_failed");

    OpenVpnConnectionState ordinary;
    ordinary.Event("CONNECTED", false, false);
    ordinary.Event("CLIENT_RESTART", true, false, true, "server mentions rejected pushed option: cipher");
    XCTAssertTrue(ordinary.rejected_option == nullptr);
    XCTAssertFalse(ordinary.terminal);
    XCTAssertTrue(OpenVpnRejectedPush("AUTH_FAILED", "rejected pushed option: cipher") == nullptr);
    XCTAssertTrue(std::string_view(ClassifyOpenVpnCoreEvent(
                      "CLIENT_RESTART", "rejected pushed option: other")) == "openvpn_profile_rejected");
    XCTAssertTrue(std::string_view(SafeOpenVpnFailure("openvpn_profile_rejected")) == "openvpn_profile_rejected");
}

- (void)testRefusedPushReachesTheControllerBeforeJoinEvenWhenStopWins {
    for (bool committed : {false, true}) {
        for (bool stopping : {false, true}) {
            for (const char *detail : {"server restarting", "rejected pushed option: cipher AES-256-CBC",
                                       "rejected pushed option: other"}) {
                OpenVpnConnectionState state;
                OpenVpnWorkerCompletion completion;
                std::condition_variable ready;
                std::mutex mutex;
                std::unique_lock<std::mutex> lock(mutex);
                bool eventReceived = false;
                bool resume = false;
                bool stop_requested = false;
                std::string reported;
                std::thread worker([&] {
                    completion.Run(mutex, ready, [&] {
                        if (committed) state.Event("CONNECTED", false, false);
                        state.Event("CLIENT_RESTART", true, false, true, detail);
                        std::unique_lock<std::mutex> guard(mutex);
                        eventReceived = true;
                        ready.notify_all();
                        ready.wait(guard, [&] { return resume; });
                        return true;
                    }, [&](bool) { state.Complete(); });
                    if (ReportOpenVpnWorkerEnd(committed, stop_requested, state.rejected_option))
                        reported = state.rejected_option ? state.rejected_option : "unexpected_end";
                });
                // Force the external stop after the event but before worker completion.
                ready.wait(lock, [&] { return eventReceived; });
                stop_requested = stopping;
                resume = true;
                ready.notify_all();
                lock.unlock();
                worker.join();
                XCTAssertTrue(completion.finished());
                XCTAssertFalse(completion.failed());
                const char *rejection = OpenVpnRejectedPush("CLIENT_RESTART", detail);
                if (rejection) {
                    XCTAssertTrue(reported == rejection);
                } else {
                    XCTAssertTrue(reported == (committed && !stopping ? "unexpected_end" : ""));
                }
            }
        }
    }
}

- (void)testCancellationBetweenTheLastPollAndConnectedWins {
    OpenVpnConnectionState state;
    std::mutex mutex;
    std::condition_variable ready;
    bool requested = false;
    bool cancelled = false;
    std::unique_lock<std::mutex> lock(mutex);
    std::thread producer([&] {
        // The waiter holds the lock until its first negative poll.
        std::lock_guard<std::mutex> producerLock(mutex);
        requested = true;
        state.Event("CONNECTED", false, false);
        ready.notify_all();
    });
    const bool success = state.Wait(lock, ready, [&] { return requested; }, &cancelled,
                                    [] { return false; }, std::chrono::seconds(5), std::chrono::seconds(5));
    lock.unlock();
    producer.join();
    XCTAssertTrue(state.connected);
    XCTAssertFalse(success);
    XCTAssertTrue(cancelled);
    lock.lock();
    requested = false;
    XCTAssertTrue(state.Wait(lock, ready, [&] { return requested; }, &cancelled,
                             [] { return false; }, std::chrono::seconds(5), std::chrono::seconds(5)));
    XCTAssertFalse(cancelled);
}

- (void)testTheSleepOfTheMacDoesNotUseUpTheWaitOfAnAttempt {
    OpenVpnConnectionState state;
    std::mutex mutex;
    std::condition_variable ready;
    std::unique_lock<std::mutex> lock(mutex);
    constexpr auto slice = std::chrono::milliseconds(5);
    std::chrono::nanoseconds awake{0};
    int polls = 0;
    bool cancelled = true;
    // Asleep for ten slices, more than the whole wait, then awake.
    const bool success = state.Wait(lock, ready, [&] {
        if (++polls > 10) awake += slice;
        return false;
    }, &cancelled, [] { return false; }, 3 * slice, slice, [&] { return awake; });
    XCTAssertFalse(success);
    XCTAssertFalse(cancelled);
    XCTAssertTrue(awake == 3 * slice);

    // The clock of an attempt is the one that sleep stops. This tells it from
    // the other one only on a Mac that has slept since it started.
    const double before = NSProcessInfo.processInfo.systemUptime;
    const double now = std::chrono::duration<double>(AwakeTime()).count();
    XCTAssertGreaterThan(now, before - 1);
    XCTAssertLessThan(now, NSProcessInfo.processInfo.systemUptime + 1);
}

- (void)testLatePacketBatchesCannotCrossSessionsOrSocketPairs {
    using Batch = OpenVpnBridgeSession::Batch;
    OpenVpnBridgeSession bridge;
    const auto first = bridge.Attach(10);
    const auto read = bridge.BeginRead();
    XCTAssertTrue(read.has_value());
    bridge.Detach(true);
    const auto second = bridge.Attach(11);
    XCTAssertFalse(bridge.CurrentEngine(10));
    XCTAssertTrue(bridge.CurrentEngine(11));
    XCTAssertFalse(bridge.CurrentSocket(first));
    XCTAssertTrue(bridge.CurrentSocket(second));
    XCTAssertFalse(bridge.BeginRead().has_value());
    XCTAssertTrue(bridge.CompleteRead(read.value()) == Batch::discard);
    const auto fresh = bridge.BeginRead();
    XCTAssertTrue(fresh.has_value());
    XCTAssertTrue(bridge.CompleteRead(fresh.value()) == Batch::forward);

    // A transport reconnect within the same session retains system packets,
    // while no packet of the old Core socket reaches the flow.
    const auto pending = bridge.BeginRead();
    bridge.Detach(false);
    XCTAssertFalse(bridge.CurrentSocket(second));
    XCTAssertTrue(bridge.CompleteRead(pending.value()) == Batch::hold);
    XCTAssertFalse(bridge.BeginRead().has_value());
    const auto third = bridge.Attach(11);
    const auto acrossReconnect = bridge.BeginRead();
    bridge.Detach(false);
    const auto fourth = bridge.Attach(11);
    XCTAssertFalse(bridge.CurrentSocket(third));
    XCTAssertTrue(bridge.CurrentSocket(fourth));
    XCTAssertTrue(bridge.CompleteRead(acrossReconnect.value()) == Batch::forward);
    const auto abandoned = bridge.BeginRead();
    bridge.Detach(true);
    XCTAssertTrue(bridge.CompleteRead(abandoned.value()) == Batch::discard);
    XCTAssertFalse(bridge.BeginRead().has_value());
}

- (void)testDetachedCoreCannotFlushAnAlreadyReadBatchToTheSuccessor {
    OpenVpnBridgeSession bridge;
    std::mutex mutex;
    std::condition_variable ready;
    bool batchReady = false;
    bool resume = false;
    int writes = 0;
    const auto oldSocket = bridge.Attach(1);
    std::thread drain([&] {
        std::unique_lock<std::mutex> lock(mutex);
        batchReady = true;
        ready.notify_all();
        ready.wait(lock, [&] { return resume; });
        if (bridge.CurrentSocket(oldSocket)) ++writes;
    });
    {
        std::unique_lock<std::mutex> lock(mutex);
        ready.wait(lock, [&] { return batchReady; });
        bridge.Detach(true);
        const auto newSocket = bridge.Attach(2);
        if (bridge.CurrentSocket(newSocket)) ++writes;
        resume = true;
        ready.notify_all();
    }
    drain.join();
    XCTAssertEqual(writes, 1);
}

- (void)testTransportCountersAndWakeRequestsRemainPerWorker {
    OpenVpnWorkerMailbox mailbox;
    std::int64_t received = -1;
    std::int64_t sent = -1;
    mailbox.Publish(-1, -2);
    mailbox.Read(&received, &sent);
    XCTAssertEqual(received, 0);
    XCTAssertEqual(sent, 0);
    mailbox.RequestReconnect();
    mailbox.RequestReconnect();
    XCTAssertTrue(mailbox.TakeReconnect());
    XCTAssertFalse(mailbox.TakeReconnect());

    std::atomic<bool> started{false};
    std::atomic<bool> coherent{true};
    std::thread status([&] {
        started.store(true);
        for (int i = 0; i < 20000; ++i) {
            std::int64_t incoming, outgoing;
            mailbox.Read(&incoming, &outgoing);
            if (outgoing != 2 * incoming) coherent.store(false);
            mailbox.RequestReconnect();
        }
    });
    while (!started.load()) std::this_thread::yield();
    bool wake = false;
    for (int i = 1; i <= 20000; ++i) {
        mailbox.Publish(i, 2 * i);
        if (mailbox.TakeReconnect()) wake = true;
    }
    status.join();
    XCTAssertTrue(coherent.load());
    XCTAssertTrue(mailbox.TakeReconnect() || wake);
    mailbox.Read(&received, &sent);
    XCTAssertEqual(received, 20000);
    XCTAssertEqual(sent, 40000);
    mailbox.RequestReconnect();
    OpenVpnWorkerMailbox next;
    XCTAssertFalse(next.TakeReconnect());
    next.Read(&received, &sent);
    XCTAssertEqual(received, 0);
    XCTAssertEqual(sent, 0);
}

- (void)testFailuresKeepTheirPublicCodes {
    const auto refused = [](TunApplyFailure failure) {
        return std::string_view(ClassifyOpenVpnAttemptFailure("openvpn_adapter_opened", failure));
    };
    XCTAssertTrue(refused(TunApplyFailure::dns) == "openvpn_dns_configuration_failed");
    XCTAssertTrue(refused(TunApplyFailure::routes) == "openvpn_network_configuration_failed");
    XCTAssertTrue(refused(TunApplyFailure::none) == "openvpn_no_server_response");
    XCTAssertTrue(std::string_view(ClassifyOpenVpnCoreEvent("TLS_ALERT_CERTIFICATE_EXPIRED")) ==
                  "openvpn_certificate_expired");
    XCTAssertTrue(std::string_view(ClassifyOpenVpnCoreEvent(
                      "CLIENT_RESTART", "rejected pushed option: cipher AES-256-CBC")) ==
                  "openvpn_profile_crypto_failed");
    // Decisions of the server, whatever text it adds.
    for (const char *text : {"", "private key refused", "tls-crypt"}) {
        XCTAssertTrue(std::string_view(ClassifyOpenVpnCoreEvent("AUTH_FAILED", text)) == "openvpn_auth_failed");
        XCTAssertTrue(std::string_view(ClassifyOpenVpnCoreEvent("CLIENT_HALT", text)) == "openvpn_client_halted");
        XCTAssertTrue(std::string_view(ClassifyOpenVpnCoreEvent("CLIENT_RESTART", text)) ==
                      "openvpn_client_halted");
    }
    XCTAssertTrue(ClassifyOpenVpnAttemptFailure("openvpn_client_halted", TunApplyFailure::none) == nullptr);
    XCTAssertTrue(std::string_view(ClassifyOpenVpnCoreEvent("TLS_ALERT_HANDSHAKE_FAILURE")) ==
                  "openvpn_tls_handshake_failed");
    XCTAssertTrue(std::string_view(SafeOpenVpnFailure("openvpn_auth_failed")) == "openvpn_auth_failed");
    XCTAssertTrue(std::string_view(SafeOpenVpnFailure("openvpn_client_halted")) == "openvpn_client_halted");
    // Text that comes from Core is never repeated.
    XCTAssertTrue(std::string_view(SafeOpenVpnFailure("vpn.example.org refused")) == "other");
}

- (void)testAnAttemptKeepsItsFirstAndLastErrors {
    OpenVpnDiagnosticState state;
    state.Event("CONNECTING");
    state.Failure("openvpn_transport_started");
    state.Failure("openvpn_tls_handshake_failed");
    state.Event("RECONNECTING");
    state.Failure("openvpn_transport_failed");
    const OpenVpnDiagnosticSnapshot snapshot = state.Snapshot();
    XCTAssertTrue(std::string_view(snapshot.first_error) == "openvpn_tls_handshake_failed");
    XCTAssertTrue(std::string_view(snapshot.last_error) == "openvpn_transport_failed");
    XCTAssertTrue(std::string_view(snapshot.last_event) == "RECONNECTING");
    XCTAssertTrue(std::string_view(OpenVpnDiagnosticStageName(snapshot.stage)) == "packet_received");
    XCTAssertEqual(snapshot.reconnects, 1u);
}

@end

#endif  // FUZE_WITH_OPENVPN

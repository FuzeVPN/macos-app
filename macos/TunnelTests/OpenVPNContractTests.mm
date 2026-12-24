// SPDX-License-Identifier: MPL-2.0
//
// The C++ decisions of the OpenVPN bridge that need neither OpenVPN 3 Core
// nor a server: what PUSH_REPLY must and may carry
// (FZActivationContract.hpp) and how an attempt ends (FZOpenVPNFailure.hpp).

#import <XCTest/XCTest.h>

#if FUZE_WITH_OPENVPN

#include <string>
#include <string_view>
#include <vector>

#include "../PacketTunnel/OpenVPN/FZActivationContract.hpp"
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
        state.Event(name, true, fatal, true, OpenVpnServerRestart(name, detail));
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
    established.Event("CLIENT_RESTART", true, false, true, true);
    XCTAssertFalse(established.connected);
    XCTAssertFalse(established.terminal);
    established.Event("CONNECTED", false, false, true);
    XCTAssertTrue(established.connected);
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

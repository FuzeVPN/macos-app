// SPDX-License-Identifier: MPL-2.0
//
// The client profile that the extension hands to OpenVPN 3 Core
// (FZOpenVPNProfile.hpp): it always asks for the role and the name of the
// server certificate. tools/test-openvpn-core.sh checks that the vendored
// Core then refuses another certificate. Two attempts also run with the real
// Core, towards a port of this Mac that never answers, to be stopped.

#import <XCTest/XCTest.h>

#if FUZE_WITH_OPENVPN

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <future>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <utility>

#include <sys/socket.h>
#include <unistd.h>

#include "../PacketTunnel/OpenVPN/FZOpenVPNProfile.hpp"

using namespace fuzevpn::ovpn;

namespace {

struct Identity {
    std::string certificate;
    std::string key;
};

std::string PemText(BIO *bio) {
    char *data = nullptr;
    const long size = BIO_get_mem_data(bio, &data);
    return size > 0 ? std::string(data, static_cast<size_t>(size)) : std::string();
}

// A self-signed certificate and its key, made for each test.
Identity NewIdentity() {
    Identity identity;
    EVP_PKEY *key = EVP_EC_gen("P-256");
    X509 *certificate = X509_new();
    BIO *certificate_text = BIO_new(BIO_s_mem());
    BIO *key_text = BIO_new(BIO_s_mem());
    if (key && certificate && certificate_text && key_text) {
        X509_set_version(certificate, X509_VERSION_3);
        ASN1_INTEGER_set(X509_get_serialNumber(certificate), 1);
        X509_gmtime_adj(X509_getm_notBefore(certificate), -3600);
        X509_gmtime_adj(X509_getm_notAfter(certificate), 3600);
        X509_set_pubkey(certificate, key);
        if (X509_sign(certificate, key, EVP_sha256()) > 0 &&
            PEM_write_bio_X509(certificate_text, certificate) == 1 &&
            PEM_write_bio_PrivateKey(key_text, key, nullptr, nullptr, 0, nullptr, nullptr) == 1) {
            identity.certificate = PemText(certificate_text);
            identity.key = PemText(key_text);
        }
    }
    BIO_free(key_text);
    BIO_free(certificate_text);
    X509_free(certificate);
    EVP_PKEY_free(key);
    return identity;
}

ActivationInput Activation(const Identity &identity) {
    ActivationInput activation;
    activation.certificate_pem = identity.certificate;
    activation.ca_certificate_pem = identity.certificate;
    activation.tls_crypt_v2_client_key = "-----BEGIN OpenVPN tls-crypt-v2 client key-----\nAAAA\n"
                                         "-----END OpenVPN tls-crypt-v2 client key-----\n";
    activation.endpoint = "192.0.2.10";
    activation.address = "10.8.0.2/32";
    activation.addresses = {"10.8.0.2/32"};
    activation.dns = {"10.8.0.1"};
    activation.ciphers = {"AES-256-GCM"};
    activation.server_name = "vpn.example.org";
    activation.remote_cert_tls_server = true;
    return activation;
}

// The failure code of PrepareProfile, empty when the activation is accepted.
std::string Refusal(const ActivationInput &activation, const Identity &identity) {
    std::string key = identity.key;
    profile::PreparedProfile prepared;
    const char *failure = profile::PrepareProfile(activation, &key, &prepared);
    return failure ? failure : "";
}

size_t Count(const std::string &text, std::string_view part) {
    size_t count = 0;
    for (size_t at = text.find(part); at != std::string::npos; at = text.find(part, at + 1)) ++count;
    return count;
}

// Above the 25 s of a connection and the 20 s of its stop.
constexpr auto kEngineBound = std::chrono::seconds(60);

// The engine is called on threads that nothing joins: one that Core blocked
// for good would fail its test without holding up the others.
template <class Work>
std::future<std::invoke_result_t<Work &>> InBackground(Work work) {
    std::packaged_task<std::invoke_result_t<Work &>()> task(std::move(work));
    auto result = task.get_future();
    std::thread(std::move(task)).detach();
    return result;
}

template <class Result>
bool Ends(const std::future<Result> &result) {
    return result.wait_for(kEngineBound) == std::future_status::ready;
}

// The services of the extension for an attempt that no server answers: Core
// opens its socket and asks for nothing else.
class UnansweredPlatform final : public fuzevpn::ovpn::Platform {
  public:
    explicit UnansweredPlatform(bool hold_socket) : hold_socket_(hold_socket) {}

    bool ApplyTunnelSettings(const TunPlan &, const SettingsContext &, const std::function<bool()> &) override {
        return false;
    }
    // On Core's thread, inside connect(). With hold_socket, Core stays there
    // until the engine begins to stop it.
    void ProtectSocket(int, bool) override {
        std::unique_lock<std::mutex> lock(mutex_);
        opening_ = true;
        detached_ = false;
        changed_.notify_all();
        if (hold_socket_) changed_.wait_for(lock, kEngineBound, [this] { return detached_; });
    }
    int AttachPacketBridge(std::uint64_t) override { return -1; }
    void DetachPacketBridge(bool) override {
        std::lock_guard<std::mutex> lock(mutex_);
        detached_ = true;
        changed_.notify_all();
    }
    void PeerHealthChanged(bool) override {}
    void EngineEnded(const std::string &, std::uint64_t) override { ended.store(true); }

    bool WaitForSocket() {
        std::unique_lock<std::mutex> lock(mutex_);
        return changed_.wait_for(lock, kEngineBound, [this] { return opening_; });
    }

    std::atomic<bool> ended{false};

  private:
    const bool hold_socket_;
    std::mutex mutex_;
    std::condition_variable changed_;
    bool opening_ = false;
    bool detached_ = false;
};

// Deleted only once Core has stopped: the engine waits for it without a limit.
struct UnansweredAttempt {
    explicit UnansweredAttempt(bool hold_socket) : platform(hold_socket) {}

    UnansweredPlatform platform;
    Engine engine{platform};
    std::atomic<bool> cancelled{false};
};

// Towards this Mac, with a tls-crypt-v2 key of the size that Core accepts: 256
// bytes, then the shortest wrapped key.
ActivationInput LocalActivation(const Identity &identity) {
    ActivationInput activation = Activation(identity);
    activation.endpoint = "127.0.0.1";
    std::string key = "-----BEGIN OpenVPN tls-crypt-v2 client key-----\n";
    for (int line = 0; line < 6; ++line) key += std::string(64, 'A') + "\n";
    activation.tls_crypt_v2_client_key = key + "-----END OpenVPN tls-crypt-v2 client key-----\n";
    return activation;
}

}  // namespace

@interface OpenVPNProfileTests : XCTestCase
@end

@implementation OpenVPNProfileTests

- (void)testStoredProtectionFlagsOnlyChangeTheLocalDNSDirective {
    const Identity identity = NewIdentity();
    XCTAssertFalse(identity.certificate.empty());
    std::string reference;
    for (bool dns : {false, true}) {
        for (bool webRTC : {false, true}) {
            ActivationInput activation = Activation(identity);
            activation.protection.dns_protection = dns;
            activation.protection.web_rtc_protection = webRTC;
            std::string key = identity.key;
            profile::PreparedProfile prepared;
            XCTAssertTrue(profile::PrepareProfile(activation, &key, &prepared) == nullptr);
            profile::BuildProfile(activation, &prepared);
            std::string options = prepared.text.substr(0, prepared.text.find("<ca>"));
            const std::string local = "block-outside-dns\n";
            XCTAssertEqual(Count(options, local), dns ? 1u : 0u);
            const auto at = options.find(local);
            if (at != std::string::npos) options.erase(at, local.size());
            if (!dns && !webRTC) reference = options;
            XCTAssertTrue(options == reference);
        }
    }
}

- (void)testTheProfileVerifiesTheServerCertificate {
    const Identity identity = NewIdentity();
    XCTAssertFalse(identity.certificate.empty());
    const ActivationInput activation = Activation(identity);
    std::string key = identity.key;
    profile::PreparedProfile prepared;
    XCTAssertTrue(profile::PrepareProfile(activation, &key, &prepared) == nullptr);
    profile::BuildProfile(activation, &prepared);

    // Each check is one whole line, given once, before the inline material.
    const std::string options = prepared.text.substr(0, prepared.text.find("<ca>"));
    XCTAssertEqual(Count(options, "\nremote-cert-tls server\n"), 1u);
    XCTAssertEqual(Count(prepared.text, "remote-cert-tls"), 1u);
    XCTAssertEqual(Count(options, "\nverify-x509-name vpn.example.org name\n"), 1u);
    XCTAssertEqual(Count(prepared.text, "verify-x509-name"), 1u);
}

- (void)testAnActivationThatDoesNotNameItsServerIsRefused {
    const Identity identity = NewIdentity();
    XCTAssertTrue(Refusal(Activation(identity), identity) == "");

    ActivationInput anyRole = Activation(identity);
    anyRole.remote_cert_tls_server = false;
    XCTAssertTrue(Refusal(anyRole, identity) == "openvpn_profile_rejected");

    for (const char *name : {"", "vpn example.org", "vpn.example.org name\nclient-cert-not-required"}) {
        ActivationInput otherName = Activation(identity);
        otherName.server_name = name;
        XCTAssertTrue(Refusal(otherName, identity) == "openvpn_profile_rejected");
    }
}

- (void)testACancellationWhileCoreWaitsForTheServerStopsIt {
    const Identity identity = NewIdentity();
    // The port of the profile. Nothing reads it, so Core waits for an answer.
    const int server = ::socket(AF_INET, SOCK_DGRAM, 0);
    sockaddr_in address{};
    address.sin_len = sizeof(address);
    address.sin_family = AF_INET;
    address.sin_port = htons(1194);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    const bool bound = ::bind(server, reinterpret_cast<const sockaddr *>(&address), sizeof(address)) == 0;
    if (!bound) ::close(server);
    XCTSkipUnless(bound, @"UDP port 1194 of this Mac is in use");

    auto *attempt = new UnansweredAttempt(false);
    const auto packetArrived = [server] {
        char first = 0;
        return ::recv(server, &first, sizeof(first), MSG_PEEK | MSG_DONTWAIT) > 0;
    };
    auto connection = InBackground(
        [attempt, packetArrived, activation = LocalActivation(identity), key = identity.key]() mutable {
            return attempt->engine.Connect(activation, &key, packetArrived, nullptr, nullptr);
        });
    const bool returned = Ends(connection);
    XCTAssertTrue(returned);
    if (!returned) return;
    const Outcome outcome = connection.get();
    ::close(server);
    XCTAssertFalse(outcome.succeeded);
    XCTAssertTrue(outcome.code == "connection_cancelled");
    XCTAssertTrue(outcome.attempt.has_value());
    XCTAssertFalse(attempt->platform.ended.load());
    const bool running = attempt->engine.Running();
    XCTAssertFalse(running);
    if (!running) delete attempt;
}

- (void)testAStopWhileCoreOpensItsSocketEndsTheAttempt {
    const Identity identity = NewIdentity();
    auto *attempt = new UnansweredAttempt(true);
    auto connection = InBackground(
        [attempt, activation = LocalActivation(identity), key = identity.key]() mutable {
            return attempt->engine.Connect(activation, &key, [attempt] { return attempt->cancelled.load(); },
                                           nullptr, nullptr);
        });
    XCTAssertTrue(attempt->platform.WaitForSocket());
    // In the order of the extension: the request, then the stop, which waits
    // for the end of the connection.
    attempt->cancelled.store(true);
    auto stop = InBackground([attempt] {
        std::string code;
        return attempt->engine.Stop(&code);
    });
    const bool returned = Ends(connection) && Ends(stop);
    XCTAssertTrue(returned);
    if (!returned) return;
    const Outcome outcome = connection.get();
    XCTAssertFalse(outcome.succeeded);
    XCTAssertTrue(outcome.code == "connection_cancelled");
    XCTAssertTrue(stop.get());
    XCTAssertFalse(attempt->platform.ended.load());
    const bool running = attempt->engine.Running();
    XCTAssertFalse(running);
    if (!running) delete attempt;
}

@end

#endif  // FUZE_WITH_OPENVPN

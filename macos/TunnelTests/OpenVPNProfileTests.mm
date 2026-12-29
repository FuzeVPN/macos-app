// SPDX-License-Identifier: MPL-2.0
//
// The client profile that the extension hands to OpenVPN 3 Core
// (FZOpenVPNProfile.hpp): it always asks for the role and the name of the
// server certificate. tools/test-openvpn-core.sh checks that the vendored
// Core then refuses another certificate.

#import <XCTest/XCTest.h>

#if FUZE_WITH_OPENVPN

#include <string>
#include <string_view>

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

@end

#endif  // FUZE_WITH_OPENVPN

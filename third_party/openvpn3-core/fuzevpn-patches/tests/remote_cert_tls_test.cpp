// SPDX-License-Identifier: MPL-2.0
// FuzeVPN regression test for CVE-2026-106017 / GHSA-rr4q-p38q-3hw2 in the
// vendored OpenVPN 3 Core: a profile's "remote-cert-tls server" must be
// enforced through SSLConfigAPI::load(), so a server certificate from the
// trusted CA without the TLS server role is refused. Affected Core versions
// (3.4 through 3.11.7 and master before the 3.11.8 merge) accepted it.
// "verify-x509-name" is checked the same way: a server certificate of the
// trusted CA for another name must be refused too.
//
// All key material is generated at run time; no private key is stored in the
// repository. Build with the definitions of fuzevpn_openvpn_core
// (FUZEVPN_OPENVPN3_DEFINITIONS) and link libssl/libcrypto. With
// ENABLE_EXTERNAL_PKI, also link openvpn/openssl/xkey/xkey_helper.c and
// xkey_provider.c, or leave that definition out. Compiles with /W4 /WX when the
// Core and vcpkg include directories are /external:I at /external:W1 and
// C4100/C4701/C4702 are disabled, as for openvpn_core_module.cpp.

#include <cstdlib>
#include <functional>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

namespace fuzevpn_remote_cert_test {
inline std::ostringstream &log_stream()
{
    static std::ostringstream stream;
    return stream;
}
} // namespace fuzevpn_remote_cert_test

#define OPENVPN_LOG_STREAM ::fuzevpn_remote_cert_test::log_stream()
#include <openvpn/log/logsimple.hpp>

#include <openvpn/io/io.hpp>
#include <openvpn/common/options.hpp>
#include <openvpn/frame/frame.hpp>
#include <openvpn/init/initprocess.hpp>
#include <openvpn/ssl/kuparse.hpp>
#include <openvpn/ssl/sslchoose.hpp>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

using namespace openvpn;

namespace {

int failures = 0;

void Check(bool condition, const char *message)
{
    if (!condition)
    {
        std::cerr << "FAILED: " << message << '\n';
        ++failures;
    }
}

struct PkeyFree
{
    void operator()(EVP_PKEY *key) const
    {
        EVP_PKEY_free(key);
    }
};
struct X509Free
{
    void operator()(X509 *cert) const
    {
        X509_free(cert);
    }
};
struct BioFree
{
    void operator()(BIO *bio) const
    {
        BIO_free(bio);
    }
};
using Pkey = std::unique_ptr<EVP_PKEY, PkeyFree>;
using Cert = std::unique_ptr<X509, X509Free>;

void Require(bool condition, const char *what)
{
    if (!condition)
    {
        std::cerr << "test setup failed: " << what << '\n';
        std::exit(EXIT_FAILURE);
    }
}

Pkey NewKey()
{
    Pkey key(EVP_EC_gen("P-256"));
    Require(key != nullptr, "EC key generation");
    return key;
}

std::string Pem(const std::function<int(BIO *)> &write)
{
    std::unique_ptr<BIO, BioFree> bio(BIO_new(BIO_s_mem()));
    Require(bio && write(bio.get()) == 1, "PEM encoding");
    char *data = nullptr;
    const long size = BIO_get_mem_data(bio.get(), &data);
    return std::string(data, static_cast<size_t>(size));
}

std::string KeyPem(EVP_PKEY *key)
{
    return Pem([key](BIO *bio)
               { return PEM_write_bio_PrivateKey(bio, key, nullptr, nullptr, 0, nullptr, nullptr); });
}

std::string CertPem(X509 *cert)
{
    return Pem([cert](BIO *bio)
               { return PEM_write_bio_X509(bio, cert); });
}

void AddExtension(X509 *cert, X509 *issuer, int nid, const char *value)
{
    X509V3_CTX context;
    X509V3_set_ctx_nodb(&context);
    X509V3_set_ctx(&context, issuer, cert, nullptr, nullptr, 0);
    X509_EXTENSION *extension = X509V3_EXT_conf_nid(nullptr, &context, nid, value);
    Require(extension != nullptr && X509_add_ext(cert, extension, -1) == 1, "certificate extension");
    X509_EXTENSION_free(extension);
}

// key_usage / extended_key_usage == nullptr omits the extension.
Cert NewCert(const char *common_name, long serial, EVP_PKEY *key, X509 *issuer, EVP_PKEY *issuer_key,
             bool ca, const char *key_usage, const char *extended_key_usage)
{
    Cert cert(X509_new());
    Require(cert != nullptr, "certificate allocation");
    X509_set_version(cert.get(), X509_VERSION_3);
    ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), serial);
    X509_gmtime_adj(X509_getm_notBefore(cert.get()), -3600);
    X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3600L * 24);
    X509_NAME *name = X509_get_subject_name(cert.get());
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char *>(common_name), -1, -1, 0);
    X509 *signer = issuer ? issuer : cert.get();
    Require(X509_set_issuer_name(cert.get(), X509_get_subject_name(signer)) == 1, "issuer name");
    Require(X509_set_pubkey(cert.get(), key) == 1, "public key");
    AddExtension(cert.get(), signer, NID_basic_constraints, ca ? "critical,CA:TRUE" : "CA:FALSE");
    if (key_usage)
        AddExtension(cert.get(), signer, NID_key_usage, key_usage);
    if (extended_key_usage)
        AddExtension(cert.get(), signer, NID_ext_key_usage, extended_key_usage);
    Require(X509_sign(cert.get(), issuer_key, EVP_sha256()) > 0, "certificate signature");
    return cert;
}

struct Pki
{
    Pkey ca_key = NewKey();
    Cert ca = NewCert("FuzeVPN test CA", 1, ca_key.get(), nullptr, ca_key.get(), true,
                      "critical,keyCertSign,cRLSign", nullptr);

    struct Leaf
    {
        std::string cert;
        std::string key;
    };

    Leaf Issue(const char *common_name, long serial, const char *key_usage, const char *extended_key_usage) const
    {
        Pkey key = NewKey();
        Cert cert = NewCert(common_name, serial, key.get(), ca.get(), ca_key.get(), false,
                            key_usage, extended_key_usage);
        return {CertPem(cert.get()), KeyPem(key.get())};
    }

    std::string Profile(const std::string &directives, const Leaf &leaf) const
    {
        return directives + "<ca>\n" + CertPem(ca.get()) + "</ca>\n<cert>\n" + leaf.cert + "</cert>\n<key>\n"
               + leaf.key + "</key>\n";
    }
};

struct Endpoint
{
    explicit Endpoint(const std::string &profile)
        : config(new SSLLib::SSLAPI::Config)
    {
        config->set_frame(Frame::Ptr(new Frame(Frame::Context(128, 4096, 4096 - 128, 0, 16, BufAllocFlags::NO_FLAGS))));
        config->set_rng(StrongRandomAPI::Ptr(new SSLLib::RandomAPI()));
        // The production client loads its profile through this same call.
        config->load(OptionList::parse_from_config_static(profile, nullptr), SSLConfigAPI::LF_PARSE_MODE);
        factory = config->new_factory();
        ssl = factory->ssl();
    }

    SSLLib::SSLAPI::Config::Ptr config;
    SSLFactoryAPI::Ptr factory;
    SSLAPI::Ptr ssl;
    std::string received;
};

bool Deliver(Endpoint &from, Endpoint &to)
{
    bool moved = false;
    while (from.ssl->read_ciphertext_ready())
    {
        to.ssl->write_ciphertext(from.ssl->read_ciphertext());
        moved = true;
    }
    while (to.ssl->read_cleartext_ready())
    {
        char buffer[256];
        const auto count = to.ssl->read_cleartext(buffer, sizeof(buffer));
        if (count <= 0)
            break;
        to.received.append(buffer, static_cast<size_t>(count));
    }
    return moved;
}

bool Connect(Endpoint &client, Endpoint &server)
{
    const std::string message = "ping";
    try
    {
        client.ssl->start_handshake();
        server.ssl->start_handshake();
        for (int round = 0; round < 64 && (Deliver(client, server) || Deliver(server, client)); ++round)
        {
        }
        if (client.ssl->write_cleartext_unbuffered(message.data(), message.size())
            != static_cast<decltype(client.ssl->write_cleartext_unbuffered(nullptr, 0))>(message.size()))
            return false;
        for (int round = 0; round < 64 && (Deliver(client, server) || Deliver(server, client)); ++round)
        {
        }
    }
    catch (const std::exception &)
    {
        return false;
    }
    return server.received == message;
}

// The exact certificate-related directives of the FuzeVPN client profile
// (Windows: windows/runner/openvpn_core_module.cpp; macOS:
// macos/PacketTunnel/OpenVPN/FZOpenVPNProfile.hpp).
const std::string kClientDirectives = "client\nremote-cert-tls server\nverify-x509-name vpn.test name\n";
const std::string kServerAuth = "TLS Web Server Authentication";

bool HandshakeWithServer(const Pki &pki, const Pki::Leaf &server_leaf, const std::string &client_directives,
                         const char *expected_log)
{
    const auto client_leaf = pki.Issue("client", 100, "critical,digitalSignature", "clientAuth");
    Endpoint server(pki.Profile("", server_leaf));
    Endpoint client(pki.Profile(client_directives, client_leaf));
    ::fuzevpn_remote_cert_test::log_stream().str({});
    const bool connected = Connect(client, server);
    if (expected_log)
        Check(::fuzevpn_remote_cert_test::log_stream().str().find(expected_log) != std::string::npos,
              expected_log);
    return connected;
}

void ParsedProfileKeepsRemoteCertTls()
{
    std::vector<unsigned int> ku;
    std::string eku;
    KUParse::remote_cert(OptionList::parse_from_config_static(kClientDirectives, nullptr), "", ku, eku);
    Check(ku.size() == 1 && ku.front() == KUParse::KU_REQUIRED,
          "remote-cert-tls server requires a key usage extension after parsing");
    Check(eku == kServerAuth, "remote-cert-tls server requires the TLS server EKU after parsing");
}

void EnforcedDuringHandshake()
{
    const int level = SSLFactoryAPI::log_level();
    SSLFactoryAPI::set_log_level(logging::LOG_LEVEL_INFO > level ? logging::LOG_LEVEL_INFO : level);
    const Pki pki;

    const auto good = pki.Issue("vpn.test", 10, "critical,digitalSignature", "serverAuth");
    Check(HandshakeWithServer(pki, good, kClientDirectives, nullptr),
          "server certificate with the TLS server role is accepted");

    const auto no_eku = pki.Issue("vpn.test", 11, "critical,digitalSignature", nullptr);
    Check(!HandshakeWithServer(pki, no_eku, kClientDirectives, "bad X509 extended key usage"),
          "CVE-2026-106017: server certificate without EKU is refused");

    const auto client_role = pki.Issue("vpn.test", 12, "critical,digitalSignature", "clientAuth");
    Check(!HandshakeWithServer(pki, client_role, kClientDirectives, nullptr),
          "client certificate presented by the server is refused");

    const auto no_ku = pki.Issue("vpn.test", 13, nullptr, "serverAuth");
    Check(!HandshakeWithServer(pki, no_ku, kClientDirectives, "bad X509 key usage"),
          "server certificate without key usage extension is refused");

    // Control: the same certificate is accepted without the directive, so the
    // refusal above comes from remote-cert-tls and not from the test setup.
    Check(HandshakeWithServer(pki, no_eku, "client\nverify-x509-name vpn.test name\n", nullptr),
          "control: without remote-cert-tls a server certificate without EKU connects");

    const auto other_name = pki.Issue("other.vpn.test", 14, "critical,digitalSignature", "serverAuth");
    Check(!HandshakeWithServer(pki, other_name, kClientDirectives, "verify-x509-name failed"),
          "server certificate of the same CA for another name is refused");
    Check(HandshakeWithServer(pki, other_name, "client\nremote-cert-tls server\n", nullptr),
          "control: without verify-x509-name a server certificate for another name connects");

    SSLFactoryAPI::set_log_level(level);
}

} // namespace

int main()
{
    const InitProcess::Init init;
    ParsedProfileKeepsRemoteCertTls();
    EnforcedDuringHandshake();
    if (failures)
    {
        std::cerr << failures << " server certificate check(s) failed\n";
        return EXIT_FAILURE;
    }
    std::cout << "remote-cert-tls (CVE-2026-106017 fixed) and verify-x509-name enforced\n";
    return EXIT_SUCCESS;
}

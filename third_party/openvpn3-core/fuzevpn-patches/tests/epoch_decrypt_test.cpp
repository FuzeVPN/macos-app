// SPDX-License-Identifier: MPL-2.0
// FuzeVPN regression test for CVE-2026-126707 and CVE-2026-126709 in the
// vendored OpenVPN 3 Core (patch 0008). With the epoch data format, which a
// server turns on with "protocol-flags aead-epoch", a packet that cannot be
// decrypted must be reported and leave nothing in the buffer: the client sends
// to the tunnel whatever is left there. Core 3.11 through 3.11.8 left the bytes
// of a packet of an unknown epoch, or too short, and read a null pointer on a
// DATA_V1 packet, which has no 32 bit op.
//
// The keys are fixed test values. Build it like remote_cert_tls_test.cpp and
// link libcrypto.

#include <cstdlib>
#include <cstring>
#include <exception>
#include <iostream>
#include <string>
#include <utility>

#include <openvpn/log/logsimple.hpp>

#include <openvpn/io/io.hpp>
#include <openvpn/crypto/cryptodcsel.hpp>
#include <openvpn/crypto/data_epoch.cpp>
#include <openvpn/frame/frame.hpp>
#include <openvpn/init/initprocess.hpp>
#include <openvpn/ssl/sslchoose.hpp>

using namespace openvpn;

namespace {

int failures = 0;

void Check(bool condition, const std::string &message)
{
    if (!condition)
    {
        std::cerr << "FAILED: " << message << '\n';
        ++failures;
    }
}

// DATA_V2, key 0, peer 1: the op that precedes the packet on the wire.
const unsigned char kOp32[4] = {9 << 3, 0, 0, 1};
const std::string kPayload = "an IP packet of the tunnel";

StaticKey Key(unsigned char value)
{
    unsigned char data[64];
    std::memset(data, value, sizeof(data));
    return StaticKey(data, sizeof(data));
}

// The data channel that the client selects once the server pushed aead-epoch.
CryptoDCInstance::Ptr NewDataChannel(unsigned char encrypt_key, unsigned char decrypt_key)
{
    const Frame::Ptr frame(new Frame(Frame::Context(128, 4096, 4096 - 128, 0, 16, BufAllocFlags::NO_FLAGS)));
    const SessionStats::Ptr stats(new SessionStats());
    CryptoDCSettingsData settings;
    settings.set_cipher(CryptoAlgs::AES_256_GCM);
    settings.set_use_epoch_keys(true);
    const CryptoDCFactory::Ptr factory(new CryptoDCSelect<SSLLib::CryptoAPI>(nullptr, frame, stats, nullptr));
    CryptoDCInstance::Ptr channel = factory->new_obj(settings)->new_obj(0);
    channel->init_cipher(Key(encrypt_key), Key(decrypt_key));
    return channel;
}

BufferAllocated Packet(const std::string &bytes)
{
    BufferAllocated packet(2048, BufAllocFlags::NO_FLAGS);
    packet.init_headroom(128);
    packet.write(bytes.data(), bytes.size());
    return packet;
}

// A packet ID (16 bit epoch, 48 bit counter) and a payload in clear text, long
// enough to hold an authentication tag.
std::string Forged(unsigned int epoch)
{
    const char packet_id[8] = {static_cast<char>(epoch >> 8), static_cast<char>(epoch), 0, 0, 0, 0, 0, 7};
    return std::string(packet_id, sizeof(packet_id)) + kPayload;
}

void Accepted(CryptoDCInstance &server, CryptoDCInstance &client, const std::string &what)
{
    BufferAllocated packet = Packet(kPayload);
    server.encrypt(packet, kOp32);
    const Error::Type error = client.decrypt(packet, 1, kOp32);
    Check(error == Error::SUCCESS && std::string(packet.c_data(), packet.c_data() + packet.size()) == kPayload,
          what + " is accepted");
}

void Refused(CryptoDCInstance &client, const std::string &bytes, const unsigned char *op32, const std::string &what)
{
    BufferAllocated packet = Packet(bytes);
    try
    {
        const Error::Type error = client.decrypt(packet, 1, op32);
        Check(error == Error::DECRYPT_ERROR, what + " is a decrypt error");
        Check(packet.empty(), what + " leaves nothing for the tunnel");
    }
    catch (const std::exception &e)
    {
        Check(false, what + " is a decrypt error, not an exception: " + e.what());
    }
}

void NotEncryptedWithoutOp32(CryptoDCInstance &client)
{
    BufferAllocated packet = Packet(kPayload);
    bool thrown = false;
    try
    {
        client.encrypt(packet, nullptr);
    }
    catch (const std::exception &)
    {
        thrown = true;
    }
    Check(thrown, "encrypting without a 32 bit op throws");
}

} // namespace

int main()
{
    const InitProcess::Init init;
    CryptoAlgs::allow_default_dc_algs<SSLLib::CryptoAPI>(nullptr, true, false);
    const CryptoDCInstance::Ptr client = NewDataChannel(1, 2);
    const CryptoDCInstance::Ptr server = NewDataChannel(2, 1);

    Accepted(*server, *client, "a packet of the server");
    Refused(*client, Forged(1), kOp32, "a forged packet of the current epoch");
    Refused(*client, Forged(0x7fff), kOp32, "a packet of an unknown epoch");
    Refused(*client, Forged(0), kOp32, "a packet of epoch 0");
    Refused(*client, Forged(1).substr(0, 4), kOp32, "a packet without a full packet ID");
    Refused(*client, Forged(1).substr(0, 8 + 15), kOp32, "a packet without a full tag");
    // Last: without the patch, each of these two ends the process.
    Refused(*client, Forged(1), nullptr, "a DATA_V1 packet");
    NotEncryptedWithoutOp32(*client);
    Accepted(*server, *client, "a packet of the server after the refused ones");

    if (failures)
    {
        std::cerr << failures << " epoch data channel check(s) failed\n";
        return EXIT_FAILURE;
    }
    std::cout << "packets that fail the epoch decrypt are dropped (CVE-2026-126707, CVE-2026-126709 fixed)\n";
    return EXIT_SUCCESS;
}

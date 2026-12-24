// SPDX-License-Identifier: MPL-2.0
#ifndef FUZEVPN_MACOS_OPENVPN_ACTIVATION_CONTRACT_HPP
#define FUZEVPN_MACOS_OPENVPN_ACTIVATION_CONTRACT_HPP

// Network contract of an OpenVPN activation: the tunnel addresses, routes and
// resolvers the authenticated activation (never PUSH_REPLY) requires. Port of
// the Windows Core additions openvpn/win/activation_network_contract.hpp and
// openvpn/win/network_postcondition.hpp with POSIX inet_pton/inet_ntop. On
// macOS the contract is evaluated against the tun-builder plan before any
// network setting is applied (tun_builder_establish). The data channel
// ciphers of the activation, which Windows leaves to Core, are held here too.

#if FUZE_WITH_OPENVPN

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <algorithm>
#include <charconv>
#include <string>
#include <system_error>
#include <vector>

namespace fuzevpn::ovpn {

// Failure bits, as on Windows. Bit 1 (adapter down) and bit 16 (NRPT) have no
// macOS equivalent and are never produced.
inline constexpr unsigned kContractAddresses = 2u;
inline constexpr unsigned kContractRoutes = 4u;
inline constexpr unsigned kContractDns = 8u;

struct NetworkPostcondition {
    std::vector<std::string> addresses;
    std::vector<std::string> routes;
    std::vector<std::string> dns;
};

inline unsigned NetworkPostconditionFailures(const NetworkPostcondition &expected,
                                             const NetworkPostcondition &actual) {
    const auto contains_all = [](const auto &wanted, const auto &installed) {
        return std::all_of(wanted.begin(), wanted.end(), [&](const auto &value) {
            return std::find(installed.begin(), installed.end(), value) != installed.end();
        });
    };
    return (contains_all(expected.addresses, actual.addresses) ? 0u : kContractAddresses) |
           (contains_all(expected.routes, actual.routes) ? 0u : kContractRoutes) |
           (contains_all(expected.dns, actual.dns) ? 0u : kContractDns);
}

struct ActivationNetworkContract {
    bool enabled = false;
    NetworkPostcondition expected;
    std::vector<unsigned> address_prefixes;
};

// "address/prefix" to the canonical inet_ntop text of the address and its
// prefix. The address keeps its host bits (interface addresses).
inline bool CanonicalActivationAddress(const std::string &value, bool ipv6,
                                       std::string *address, unsigned *prefix) {
    const auto slash = value.find('/');
    if (!address || !prefix || value.find('\0') != std::string::npos ||
        slash == std::string::npos || !slash || slash + 1 == value.size()) return false;
    const auto prefix_text = value.substr(slash + 1);
    unsigned parsed_prefix = 0;
    const auto parsed = std::from_chars(prefix_text.data(), prefix_text.data() + prefix_text.size(),
                                        parsed_prefix);
    if (parsed.ec != std::errc{} || parsed.ptr != prefix_text.data() + prefix_text.size() ||
        parsed_prefix > (ipv6 ? 128u : 32u)) return false;
    const auto text = value.substr(0, slash);
    in_addr address4{};
    in6_addr address6{};
    void *bytes = ipv6 ? static_cast<void *>(&address6) : static_cast<void *>(&address4);
    const int family = ipv6 ? AF_INET6 : AF_INET;
    char canonical[INET6_ADDRSTRLEN]{};
    if (inet_pton(family, text.c_str(), bytes) != 1 ||
        !inet_ntop(family, bytes, canonical, sizeof(canonical))) return false;
    *address = canonical;
    *prefix = parsed_prefix;
    return true;
}

inline bool BuildActivationNetworkContract(const std::vector<std::string> &addresses,
                                           const std::vector<std::string> &dns,
                                           bool ipv6, ActivationNetworkContract *output) {
    if (!output || addresses.size() != (ipv6 ? 2u : 1u) || dns.empty()) return false;
    ActivationNetworkContract candidate;
    for (size_t index = 0; index < addresses.size(); ++index) {
        std::string address;
        unsigned prefix = 0;
        if (!CanonicalActivationAddress(addresses[index], index == 1, &address, &prefix)) return false;
        candidate.expected.addresses.push_back(std::move(address));
        candidate.address_prefixes.push_back(prefix);
    }
    candidate.expected.routes = {"0.0.0.0/1", "128.0.0.0/1"};
    if (ipv6) {
        candidate.expected.routes.emplace_back("::/1");
        candidate.expected.routes.emplace_back("8000::/1");
    }
    for (const auto &value : dns) {
        std::string address;
        unsigned prefix = 0;
        if (!CanonicalActivationAddress(value + "/32", false, &address, &prefix)) return false;
        candidate.expected.dns.push_back(std::move(address));
    }
    candidate.enabled = true;
    *output = std::move(candidate);
    return true;
}

// Split tunnelling: the tunnel must carry these routes instead of, or in
// addition to, the full-tunnel halves. Values come from the validated local
// policy, never from PUSH_REPLY.
inline bool SetActivationContractRoutes(const std::vector<std::string> &routes,
                                        bool keep_full_tunnel,
                                        ActivationNetworkContract *contract) {
    if (!contract || !contract->enabled) return false;
    std::vector<std::string> next;
    if (keep_full_tunnel) next = contract->expected.routes;
    for (const auto &route : routes) {
        std::string address;
        unsigned prefix = 0;
        if (!CanonicalActivationAddress(route, route.find(':') != std::string::npos, &address, &prefix))
            return false;
        next.push_back(address + "/" + std::to_string(prefix));
    }
    contract->expected.routes = std::move(next);
    return true;
}

inline unsigned ActivationNetworkContractFailures(const ActivationNetworkContract &contract,
                                                  const NetworkPostcondition &pushed,
                                                  const std::vector<unsigned> &prefixes) {
    if (!contract.enabled) return kContractAddresses | kContractRoutes | kContractDns;
    auto canonical = pushed;
    for (auto &address : canonical.addresses) {
        unsigned prefix = 0;
        const bool ipv6 = address.find(':') != std::string::npos;
        if (!CanonicalActivationAddress(address + (ipv6 ? "/128" : "/32"), ipv6, &address, &prefix))
            return kContractAddresses;
    }
    for (auto &address : canonical.dns) {
        unsigned prefix = 0;
        const bool ipv6 = address.find(':') != std::string::npos;
        if (!CanonicalActivationAddress(address + (ipv6 ? "/128" : "/32"), ipv6, &address, &prefix))
            return kContractDns;
    }
    unsigned failures = NetworkPostconditionFailures(contract.expected, canonical);
    // The API allocates hosts (/32 IPv4, /128 IPv6). OpenVPN's ifconfig netmask
    // and ifconfig-ipv6 prefix describe the interface subnets, not different
    // host allocations: keep exact host and family checks and validate the
    // pushed interface prefixes independently of the allocation CIDRs.
    bool valid_prefixes = prefixes.size() == canonical.addresses.size() &&
                          prefixes.size() == contract.address_prefixes.size();
    if (valid_prefixes) {
        for (size_t index = 0; index < prefixes.size(); ++index) {
            const auto bits = canonical.addresses[index].find(':') == std::string::npos ? 32u : 128u;
            valid_prefixes &= prefixes[index] > 0 && prefixes[index] <= bits;
        }
    }
    if (contract.expected.addresses != canonical.addresses || !valid_prefixes)
        failures |= kContractAddresses;
    return failures;
}

// The data channel ciphers of the activation that a tunnel may use: its AEAD
// ciphers, under the names OpenVPN 3 Core gives them (case is ignored), each
// once. Core announces no other kind to the server.
inline std::vector<std::string> ActivationDataCiphers(const std::vector<std::string> &names) {
    const auto lower = [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c; };
    std::vector<std::string> ciphers;
    for (const auto &name : names) {
        for (const std::string known : {"AES-128-GCM", "AES-192-GCM", "AES-256-GCM", "CHACHA20-POLY1305"}) {
            const bool same = std::equal(name.begin(), name.end(), known.begin(), known.end(),
                                         [&](char a, char b) { return lower(a) == lower(b); });
            if (same && std::find(ciphers.begin(), ciphers.end(), known) == ciphers.end()) ciphers.push_back(known);
        }
    }
    return ciphers;
}

// Profile lines that hold PUSH_REPLY to these ciphers. Core ignores
// data-ciphers and would use a CBC cipher it never announced: any other
// pushed cipher ends the attempt. The first filter that matches decides.
inline std::string DataCipherFilters(const std::vector<std::string> &ciphers) {
    std::string lines;
    for (const auto &cipher : ciphers) lines += "pull-filter accept \"cipher " + cipher + "\"\n";
    return lines + "pull-filter reject \"cipher\"\n";
}

}  // namespace fuzevpn::ovpn

#endif  // FUZE_WITH_OPENVPN
#endif  // FUZEVPN_MACOS_OPENVPN_ACTIVATION_CONTRACT_HPP

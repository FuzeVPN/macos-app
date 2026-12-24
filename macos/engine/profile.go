// SPDX-License-Identifier: MPL-2.0

package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"net/netip"
	"regexp"
	"strconv"
)

// Profiles cross the C boundary as strict JSON. Only these bounded shapes
// are accepted. The extension validated them already; the engine validates
// again with the rules of the Windows helper (main_windows.go) before any
// configuration reaches the device.

const (
	amneziaWGMTU         = 1280
	amneziaWGPort        = 51821
	amneziaWGPadding     = 16
	maxAmneziaWGResolver = 8
	maxWireGuardAddress  = 8
	maxWireGuardResolver = 16
	maxWireGuardRoutes   = 256
)

type tunnelKind uint8

const (
	kindWireGuard tunnelKind = iota + 1
	kindAmneziaWG
)

// wireKey is a 32-byte key in standard base64 (44 characters, one "=").
// It is decoded from the input buffer directly, so that no Go string ever
// holds the key text; the caller clears the input afterwards.
type wireKey [32]byte

func (k *wireKey) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	value, err := dec.ReadValue()
	if err != nil {
		return err
	}
	if len(value) != 46 || value[0] != '"' || value[45] != '"' {
		return errInvalidConfig
	}
	text := value[1:45]
	for index, c := range text {
		alphabet := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/'
		if !alphabet && (index != 43 || c != '=') {
			return errInvalidConfig
		}
	}
	var decoded [33]byte
	defer clear(decoded[:])
	// Strict decoding rejects non-zero padding bits: the text is then the
	// one canonical encoding of the key.
	n, err := base64.StdEncoding.Strict().Decode(decoded[:], text)
	if err != nil || n != len(k) {
		return errInvalidConfig
	}
	copy(k[:], decoded[:n])
	return nil
}

func (k *wireKey) isZero() bool {
	var zero wireKey
	return *k == zero
}

// tunnelConfig is a validated profile, ready to become UAPI.
type tunnelConfig struct {
	kind       tunnelKind
	privateKey wireKey
	headerKey  wireKey // AmneziaWG only
	peerKey    wireKey
	headers    [4]string // AmneziaWG H1..H4, canonical decimal
	addresses  []netip.Prefix
	resolvers  []netip.Addr
	endpoint   netip.AddrPort
	allowedIPs []netip.Prefix
	keepalive  uint16
	split      *int32 // handle of the gate of the split-tunnel domains, nil without any
}

// wipe clears the secret keys once the engine holds its own copy.
func (c *tunnelConfig) wipe() {
	clear(c.privateKey[:])
	clear(c.headerKey[:])
}

func (c *tunnelConfig) peerHex() string {
	return hex.EncodeToString(c.peerKey[:])
}

// The tunnel's IPv4 host address (every AmneziaWG profile has one).
func (c *tunnelConfig) ipv4Addresses() []netip.Addr {
	var addresses []netip.Addr
	for _, prefix := range c.addresses {
		if prefix.Addr().Is4() {
			addresses = append(addresses, prefix.Addr())
		}
	}
	return addresses
}

func (c *tunnelConfig) ipv4Resolvers() []netip.Addr {
	var resolvers []netip.Addr
	for _, resolver := range c.resolvers {
		if resolver.Is4() {
			resolvers = append(resolvers, resolver)
		}
	}
	return resolvers
}

// uapi builds the UAPI set operation into a buffer sized up front, so that
// no reallocation leaves a copy of the keys behind. The caller clears it.
func (c *tunnelConfig) uapi() []byte {
	b := make([]byte, 0, 1024+64*len(c.allowedIPs))
	appendKey := func(name string, key *wireKey) {
		b = append(b, name...)
		b = append(b, '=')
		b = hex.AppendEncode(b, key[:])
		b = append(b, '\n')
	}
	appendLine := func(name, value string) {
		b = append(b, name...)
		b = append(b, '=')
		b = append(b, value...)
		b = append(b, '\n')
	}
	appendKey("private_key", &c.privateKey)
	if c.kind == kindAmneziaWG {
		padding := strconv.Itoa(amneziaWGPadding)
		for _, name := range []string{"s1", "s2", "s3", "s4"} {
			appendLine(name, padding)
		}
		for index, name := range []string{"h1", "h2", "h3", "h4"} {
			appendLine(name, c.headers[index])
		}
		appendKey("header_protection_key", &c.headerKey)
		appendLine("random_trailers", "1")
		appendLine("disable_cookies", "0")
	}
	appendLine("replace_peers", "true")
	appendKey("public_key", &c.peerKey)
	if c.endpoint.IsValid() { // always set in a decoded profile
		appendLine("endpoint", c.endpoint.String())
	}
	appendLine("persistent_keepalive_interval", strconv.FormatUint(uint64(c.keepalive), 10))
	appendLine("replace_allowed_ips", "true")
	for _, prefix := range c.allowedIPs {
		appendLine("allowed_ip", prefix.String())
	}
	return b
}

type amneziaWGParameters struct {
	S1                  int     `json:"S1"`
	S2                  int     `json:"S2"`
	S3                  int     `json:"S3"`
	S4                  int     `json:"S4"`
	H1                  string  `json:"H1"`
	H2                  string  `json:"H2"`
	H3                  string  `json:"H3"`
	H4                  string  `json:"H4"`
	HeaderProtectionKey wireKey `json:"HeaderProtectionKey"`
	RandomTrailers      bool    `json:"RandomTrailers"`
	DisableCookies      *bool   `json:"DisableCookies"`
}

// AmneziaWGConfiguration.channelArguments minus deviceId, plus the key.
type amneziaWGProfile struct {
	PrivateKey                 wireKey              `json:"privateKey"`
	Addresses                  []string             `json:"addresses"`
	DNS                        []string             `json:"dns"`
	ServerPublicKey            wireKey              `json:"serverPublicKey"`
	Endpoint                   string               `json:"endpoint"`
	AllowedIPs                 []string             `json:"allowedIps"`
	MTU                        int                  `json:"mtu"`
	PersistentKeepaliveSeconds *int                 `json:"persistentKeepaliveSeconds"`
	Parameters                 *amneziaWGParameters `json:"parameters"`
}

type wireGuardProfile struct {
	PrivateKey                 wireKey  `json:"privateKey"`
	Addresses                  []string `json:"addresses"`
	DNS                        []string `json:"dns"`
	ServerPublicKey            wireKey  `json:"serverPublicKey"`
	Endpoint                   string   `json:"endpoint"`
	AllowedIPs                 []string `json:"allowedIps"`
	PersistentKeepaliveSeconds *int     `json:"persistentKeepaliveSeconds"`
	Split                      *int32   `json:"split"`
}

var amneziaWGHeader = regexp.MustCompile(`^(0|[1-9][0-9]{0,9})$`)

func decodeAmneziaWG(data []byte) (*tunnelConfig, error) {
	var p amneziaWGProfile
	defer func() {
		clear(p.PrivateKey[:])
		if p.Parameters != nil {
			clear(p.Parameters.HeaderProtectionKey[:])
		}
	}()
	if json.Unmarshal(data, &p, json.RejectUnknownMembers(true)) != nil || p.Parameters == nil {
		return nil, errInvalidConfig
	}
	params := p.Parameters
	if p.PrivateKey.isZero() || p.ServerPublicKey.isZero() || params.HeaderProtectionKey.isZero() ||
		p.MTU != amneziaWGMTU || !validKeepalive(p.PersistentKeepaliveSeconds) ||
		params.S1 != amneziaWGPadding || params.S2 != amneziaWGPadding ||
		params.S3 != amneziaWGPadding || params.S4 != amneziaWGPadding ||
		!params.RandomTrailers || params.DisableCookies == nil || *params.DisableCookies {
		return nil, errInvalidConfig
	}
	headers := [4]string{params.H1, params.H2, params.H3, params.H4}
	if !distinctHeaders(headers) {
		return nil, errInvalidConfig
	}
	addresses, dualStack, ok := amneziaWGAddresses(p.Addresses)
	if !ok {
		return nil, errInvalidConfig
	}
	routes, ok := fullTunnel(p.AllowedIPs, dualStack)
	if !ok || len(p.DNS) == 0 || len(p.DNS) > maxAmneziaWGResolver {
		return nil, errInvalidConfig
	}
	resolvers := make([]netip.Addr, 0, len(p.DNS))
	for _, text := range p.DNS {
		resolver, err := netip.ParseAddr(text)
		if err != nil || !usableIPv4(resolver) {
			return nil, errInvalidConfig
		}
		resolvers = append(resolvers, resolver)
	}
	// The API gives an IPv4 endpoint in both shapes, on the AmneziaWG port.
	// It is IPv6 when the extension reaches it through a NAT64.
	endpoint, err := netip.ParseAddrPort(p.Endpoint)
	if err != nil || !endpoint.Addr().IsGlobalUnicast() || endpoint.Addr().Is4In6() ||
		endpoint.Addr().Zone() != "" || endpoint.Port() != amneziaWGPort {
		return nil, errInvalidConfig
	}
	config := &tunnelConfig{
		kind: kindAmneziaWG, privateKey: p.PrivateKey, headerKey: params.HeaderProtectionKey,
		peerKey: p.ServerPublicKey, headers: headers, addresses: addresses, resolvers: resolvers,
		endpoint: endpoint, allowedIPs: routes, keepalive: uint16(*p.PersistentKeepaliveSeconds),
	}
	return config, nil
}

func decodeWireGuard(data []byte) (*tunnelConfig, error) {
	var p wireGuardProfile
	defer clear(p.PrivateKey[:])
	if json.Unmarshal(data, &p, json.RejectUnknownMembers(true)) != nil ||
		p.PrivateKey.isZero() || p.ServerPublicKey.isZero() || !validKeepalive(p.PersistentKeepaliveSeconds) ||
		len(p.Addresses) == 0 || len(p.Addresses) > maxWireGuardAddress ||
		len(p.DNS) == 0 || len(p.DNS) > maxWireGuardResolver ||
		len(p.AllowedIPs) == 0 || len(p.AllowedIPs) > maxWireGuardRoutes {
		return nil, errInvalidConfig
	}
	addresses := make([]netip.Prefix, 0, len(p.Addresses))
	for _, text := range p.Addresses {
		prefix, err := netip.ParsePrefix(text)
		if err != nil || !hostPrefix(prefix) || !prefix.Addr().IsGlobalUnicast() ||
			containsPrefix(addresses, prefix) {
			return nil, errInvalidConfig
		}
		addresses = append(addresses, prefix)
	}
	resolvers := make([]netip.Addr, 0, len(p.DNS))
	for _, text := range p.DNS {
		resolver, err := netip.ParseAddr(text)
		if err != nil || resolver.Zone() != "" || resolver.Is4In6() || !resolver.IsGlobalUnicast() {
			return nil, errInvalidConfig
		}
		resolvers = append(resolvers, resolver)
	}
	routes := make([]netip.Prefix, 0, len(p.AllowedIPs))
	for _, text := range p.AllowedIPs {
		prefix, err := netip.ParsePrefix(text)
		if err != nil || prefix.Addr().Is4In6() || prefix != prefix.Masked() || prefix.String() != text ||
			containsPrefix(routes, prefix) {
			return nil, errInvalidConfig
		}
		routes = append(routes, prefix)
	}
	// Hostnames are resolved by the extension. A loopback endpoint is only
	// the Stealth relay's, which the caller checks against the live relay.
	endpoint, err := netip.ParseAddrPort(p.Endpoint)
	if err != nil || endpoint.Port() == 0 || endpoint.Addr().Zone() != "" || endpoint.Addr().Is4In6() ||
		!(endpoint.Addr().IsGlobalUnicast() || endpoint.Addr() == stealthRelayAddress) {
		return nil, errInvalidConfig
	}
	config := &tunnelConfig{
		kind: kindWireGuard, privateKey: p.PrivateKey, peerKey: p.ServerPublicKey,
		addresses: addresses, resolvers: resolvers, endpoint: endpoint, allowedIPs: routes,
		keepalive: uint16(*p.PersistentKeepaliveSeconds), split: p.Split,
	}
	return config, nil
}

func validKeepalive(seconds *int) bool {
	return seconds != nil && *seconds >= 0 && *seconds <= 65535
}

// A /32 IPv4 or a /128 IPv6 host, without a zone or an IPv4-mapped form.
func hostPrefix(prefix netip.Prefix) bool {
	addr := prefix.Addr()
	return addr.Is4() && prefix.Bits() == 32 || addr.Is6() && !addr.Is4In6() && prefix.Bits() == 128
}

func containsPrefix(prefixes []netip.Prefix, prefix netip.Prefix) bool {
	for _, existing := range prefixes {
		if existing == prefix {
			return true
		}
	}
	return false
}

// An AmneziaWG profile carries one IPv4 host and, when it is dual stack,
// one private IPv6 host (tunnelFamilies of the Windows helper).
func amneziaWGAddresses(texts []string) (addresses []netip.Prefix, dualStack, ok bool) {
	var hosts [2]int
	for _, text := range texts {
		prefix, err := netip.ParsePrefix(text)
		if err != nil {
			return nil, false, false
		}
		addr := prefix.Addr()
		switch {
		case prefix.Bits() == 32 && usableIPv4(addr):
			hosts[0]++
		case prefix.Bits() == 128 && addr.Is6() && !addr.Is4In6() && addr.IsPrivate():
			hosts[1]++
		default:
			return nil, false, false
		}
		addresses = append(addresses, prefix)
	}
	return addresses, hosts[1] == 1, hosts[0] == 1 && hosts[1] <= 1
}

// The default route of each family the profile carries, and nothing else.
func fullTunnel(texts []string, dualStack bool) ([]netip.Prefix, bool) {
	wanted := map[string]bool{"0.0.0.0/0": true}
	if dualStack {
		wanted["::/0"] = true
	}
	if len(texts) != len(wanted) {
		return nil, false
	}
	routes := make([]netip.Prefix, 0, len(texts))
	for _, text := range texts {
		if !wanted[text] {
			return nil, false
		}
		delete(wanted, text)
		routes = append(routes, netip.MustParsePrefix(text))
	}
	return routes, true
}

// Four single decimal message types, pairwise distinct.
func distinctHeaders(headers [4]string) bool {
	seen := make(map[uint32]bool, len(headers))
	for _, header := range headers {
		if !amneziaWGHeader.MatchString(header) {
			return false
		}
		number, err := strconv.ParseUint(header, 10, 32)
		if err != nil || seen[uint32(number)] {
			return false
		}
		seen[uint32(number)] = true
	}
	return true
}

func usableIPv4(addr netip.Addr) bool {
	return addr.Is4() && addr.IsGlobalUnicast()
}

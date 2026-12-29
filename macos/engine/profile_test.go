// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
)

// These public test vectors are only used for local parser and device tests
// (the Windows helper's profileFixture, as the JSON the extension sends).
const (
	fixturePrivateKey = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo="
	fixturePeerKey    = "3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08="
	fixtureHeaderKey  = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo="
)

const awgFixture = `{
  "privateKey":"` + fixturePrivateKey + `",
  "addresses":["10.240.0.2/32"],
  "dns":["10.240.0.1"],
  "serverPublicKey":"` + fixturePeerKey + `",
  "endpoint":"192.0.2.10:51821",
  "allowedIps":["0.0.0.0/0"],
  "mtu":1280,
  "persistentKeepaliveSeconds":25,
  "parameters":{"S1":16,"S2":16,"S3":16,"S4":16,"H1":"1","H2":"2","H3":"3","H4":"4",
    "HeaderProtectionKey":"` + fixtureHeaderKey + `",
    "RandomTrailers":true,"DisableCookies":false}
}`

const (
	fixtureAddresses   = `"addresses":["10.240.0.2/32"]`
	fixtureRoutes      = `"allowedIps":["0.0.0.0/0"]`
	dualStackAddresses = `"addresses":["10.240.0.2/32","fd0d:295d:995b:1234::2/128"]`
	dualStackRoutes    = `"allowedIps":["0.0.0.0/0","::/0"]`
)

// The same profile with the private IPv6 host and default route the API
// adds to a dual-stack profile.
func dualStackFixture() string {
	return strings.NewReplacer(fixtureAddresses, dualStackAddresses, fixtureRoutes, dualStackRoutes).
		Replace(awgFixture)
}

const wgFixture = `{"privateKey":"` + fixturePrivateKey + `",
  "addresses":["10.66.0.2/32","fd66::2/128"],"dns":["10.66.0.1","fd66::1"],
  "serverPublicKey":"` + fixturePeerKey + `","endpoint":"198.51.100.7:51820",
  "allowedIps":["0.0.0.0/0","::/0"],"persistentKeepaliveSeconds":25}`

func keyHex(t *testing.T, key string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(raw)
}

func TestAmneziaWGProfileBuildsExactUAPI(t *testing.T) {
	for _, tc := range []struct {
		name, profile, routes string
	}{
		{"ipv4", awgFixture, "allowed_ip=0.0.0.0/0\n"},
		{"dual stack", dualStackFixture(), "allowed_ip=0.0.0.0/0\nallowed_ip=::/0\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, err := decodeAmneziaWG([]byte(tc.profile))
			if err != nil {
				t.Fatal("fixture rejected")
			}
			expected := "private_key=" + keyHex(t, fixturePrivateKey) + "\n" +
				"s1=16\ns2=16\ns3=16\ns4=16\nh1=1\nh2=2\nh3=3\nh4=4\n" +
				"header_protection_key=" + keyHex(t, fixtureHeaderKey) + "\n" +
				"random_trailers=1\ndisable_cookies=0\nreplace_peers=true\n" +
				"public_key=" + keyHex(t, fixturePeerKey) + "\n" +
				"endpoint=192.0.2.10:51821\npersistent_keepalive_interval=25\nreplace_allowed_ips=true\n" + tc.routes
			if got := string(config.uapi()); got != expected {
				t.Fatalf("unexpected UAPI:\n%s\nwant:\n%s", got, expected)
			}
			if len(config.ipv4Addresses()) != 1 || len(config.ipv4Resolvers()) != 1 {
				t.Fatal("the tunnel check needs the IPv4 host and resolver")
			}
			config.wipe()
			if !config.privateKey.isZero() || !config.headerKey.isZero() {
				t.Fatal("secrets survived wipe")
			}
		})
	}
}

func TestAmneziaWGProfileAppliesToPinnedEngine(t *testing.T) {
	config, err := decodeAmneziaWG([]byte(awgFixture))
	if err != nil {
		t.Fatal("could not read fixture profile")
	}
	adapter := tuntest.NewChannelTUN().TUN()
	<-adapter.Events() // Suppress the test adapter's automatic transition to Up.
	engine, err := newConfiguredDevice(adapter, conn.NewDefaultBind(), config.uapi(), newDeviceLogger())
	defer engine.Close()
	if err != nil {
		t.Fatal("pinned engine rejected the fixture profile")
	}
	stats := peerStats{key: config.peerHex()}
	if engine.IpcGetOperation(&stats) != nil || !stats.complete() || stats.handshake+stats.received+stats.sent != 0 {
		t.Fatal("expected the configured peer to have zero initial counters")
	}
	state, err := engine.IpcGet()
	if err != nil || !strings.Contains(state, "s4=16\n") || !strings.Contains(state, "h4=4\n") ||
		!strings.Contains(state, "random_trailers=1\n") || !strings.Contains(state, "disable_cookies=0\n") {
		t.Fatal("the engine did not keep the AmneziaWG parameters")
	}
}

func TestAmneziaWGProfileRejectsUnsupportedRoutesAndOptions(t *testing.T) {
	for _, change := range [][2]string{
		// The Windows helper's rejections.
		{`["10.240.0.2/32"]`, `["fd00::2/128"]`},
		{`"allowedIps":["0.0.0.0/0"]`, `"allowedIps":["10.240.0.0/24"]`},
		{`"192.0.2.10:51821"`, `"test.example:51821"`},
		{`"DisableCookies":false`, `"DisableCookies":true`},
		{`"H2":"2"`, `"H2":"1"`},
		{`"DisableCookies":false`, `"DisableCookies":false,"PostUp":"something"`},
		// The porting spec's list.
		{`"S1":16`, `"S1":16,"Jc":0`},
		{`"S1":16`, `"S1":16,"Jmin":0`},
		{`"S1":16`, `"S1":16,"I1":"<b 0x01>"`},
		{`"mtu":1280`, `"mtu":1420`},
		{`"192.0.2.10:51821"`, `"192.0.2.10:51820"`},
		{`"192.0.2.10:51821"`, `"[fe80::10]:51821"`},
		{`"mtu":1280`, `"mtu":1280,"presharedKey":"` + fixtureHeaderKey + `"`},
		{`"H3":"3"`, `"H3":"2"`},
		{`"S2":16`, `"S2":15`},
		{`"dns":["10.240.0.1"]`, `"dns":["fd0d:295d:995b:1234::1"]`},
		{`"allowedIps":["0.0.0.0/0"]`, `"allowedIps":["0.0.0.0/1"]`},
		{`["10.240.0.2/32"]`, `["10.240.0.2/32","10.240.0.3/32"]`},
		{`["10.240.0.2/32"]`, `["10.240.0.2/32","2001:db8::2/128"]`},
		// Members, types and values.
		{`"RandomTrailers":true`, `"RandomTrailers":false`},
		{`,"DisableCookies":false`, ``},
		{`"persistentKeepaliveSeconds":25,`, ``},
		{`"persistentKeepaliveSeconds":25`, `"persistentKeepaliveSeconds":65536`},
		{`"persistentKeepaliveSeconds":25`, `"persistentKeepaliveSeconds":-1`},
		{`"persistentKeepaliveSeconds":25`, `"persistentKeepaliveSeconds":"25"`},
		{`"mtu":1280`, `"mtu":1280,"listenPort":51821`},
		{`"privateKey"`, `"PrivateKey"`},
		{`"privateKey"`, `"deviceId":"x","privateKey"`},
		{`"mtu":1280`, `"mtu":1280,"mtu":1280`},
		{`"H1":"1"`, `"H1":"01"`},
		{`"H1":"1"`, `"H1":"4294967296"`},
		{`"H1":"1"`, `"H1":"5-6"`},
		{`"H1":"1"`, `"H1":1`},
		{`"S4":16`, `"S4":16.5`},
		{`"dns":["10.240.0.1"]`, `"dns":[]`},
		{`"dns":["10.240.0.1"]`, `"dns":["127.0.0.1"]`},
		{`"dns":["10.240.0.1"]`, `"dns":["0.0.0.0"]`},
		{`"dns":["10.240.0.1"]`, `"dns":["10.240.0.1","10.240.0.1","10.240.0.1","10.240.0.1","10.240.0.1",` +
			`"10.240.0.1","10.240.0.1","10.240.0.1","10.240.0.1"]`},
		{`"192.0.2.10:51821"`, `"127.0.0.1:51821"`},
		{`"192.0.2.10:51821"`, `"::ffff:192.0.2.10:51821"`},
		{`"10.240.0.2/32"`, `"::ffff:10.240.0.2/128"`},
		{fixturePrivateKey, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
		{fixtureHeaderKey, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
		{fixturePeerKey, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
		// Non-canonical encodings of a key.
		{fixturePrivateKey, strings.Replace(fixturePrivateKey, "Co=", "Cp=", 1)},
		{fixturePrivateKey, strings.TrimSuffix(fixturePrivateKey, "=")},
		{fixturePrivateKey, fixturePrivateKey + "="},
		{fixturePrivateKey, "\\u0064" + fixturePrivateKey[1:]}, // a JSON escape
		{fixtureHeaderKey, strings.ReplaceAll(fixtureHeaderKey, "/", "_")},
		{`"` + fixturePrivateKey + `"`, `null`},
		{`"parameters":{`, `"parameters":null,"x":{`},
		{"}\n}", "}\n}{}"},
	} {
		value := strings.Replace(awgFixture, change[0], change[1], 1)
		if value == awgFixture {
			t.Fatalf("mutation %q did not apply", change[0])
		}
		if _, err := decodeAmneziaWG([]byte(value)); err == nil {
			t.Errorf("unexpectedly accepted change %q -> %q", change[0], change[1])
		}
	}
}

func TestDualStackProfileKeepsFamiliesAligned(t *testing.T) {
	config, err := decodeAmneziaWG([]byte(dualStackFixture()))
	if err != nil {
		t.Fatal("could not read the dual-stack fixture profile")
	}
	if len(config.addresses) != 2 || len(config.allowedIPs) != 2 {
		t.Fatal("the dual-stack fixture did not keep both families")
	}
	for _, change := range [][2]string{
		// One family's address or route without the other.
		{dualStackRoutes, fixtureRoutes},
		{dualStackAddresses, fixtureAddresses},
		{dualStackRoutes, `"allowedIps":["0.0.0.0/0","fc00::/7"]`},
		{dualStackRoutes, `"allowedIps":["0.0.0.0/0","::/0","10.0.0.0/8"]`},
		// Only one private IPv6 host beside the IPv4 host.
		{dualStackAddresses, `"addresses":["10.240.0.2/32","2001:db8::2/128"]`},
		{dualStackAddresses, `"addresses":["10.240.0.2/32","fe80::2/128"]`},
		{dualStackAddresses, `"addresses":["10.240.0.2/32","fd0d:295d:995b:1234::2/64"]`},
		{dualStackAddresses, `"addresses":["10.240.0.2/32","fd0d:295d:995b:1234::2/128","fd0d:295d:995b:1234::3/128"]`},
		{dualStackAddresses, `"addresses":["10.240.0.2/32","fd0d:295d:995b:1234::2/128","10.240.0.3/32"]`},
		{dualStackAddresses, `"addresses":["10.240.0.2/24","fd0d:295d:995b:1234::2/128"]`},
		// The resolvers stay IPv4; the endpoint keeps its port and is unicast.
		{`"dns":["10.240.0.1"]`, `"dns":["fd0d:295d:995b:1234::1"]`},
		{`"192.0.2.10:51821"`, `"[2001:db8::10]:51820"`},
		{`"192.0.2.10:51821"`, `"[fe80::10]:51821"`},
		{`"192.0.2.10:51821"`, `"[::ffff:192.0.2.10]:51821"`},
		{`"192.0.2.10:51821"`, `"[64:ff9b::192.0.2.10%en0]:51821"`},
		{`"192.0.2.10:51821"`, `"[::1]:51821"`},
	} {
		value := strings.Replace(dualStackFixture(), change[0], change[1], 1)
		if _, err := decodeAmneziaWG([]byte(value)); err == nil {
			t.Errorf("unexpectedly accepted change to %q", change[1])
		}
	}
}

func TestAmneziaWGEndpointBehindANAT64(t *testing.T) {
	const endpoint = "[64:ff9b::c000:20a]:51821"
	for _, fixture := range []string{awgFixture, dualStackFixture()} {
		config, err := decodeAmneziaWG([]byte(strings.Replace(fixture, "192.0.2.10:51821", endpoint, 1)))
		if err != nil || !strings.Contains(string(config.uapi()), "\nendpoint="+endpoint+"\n") {
			t.Fatal("the IPv6 form of the endpoint was not accepted")
		}
	}
}

func TestWireGuardProfileBuildsExactUAPI(t *testing.T) {
	config, err := decodeWireGuard([]byte(wgFixture))
	if err != nil {
		t.Fatal("fixture rejected")
	}
	expected := "private_key=" + keyHex(t, fixturePrivateKey) + "\nreplace_peers=true\n" +
		"public_key=" + keyHex(t, fixturePeerKey) + "\nendpoint=198.51.100.7:51820\n" +
		"persistent_keepalive_interval=25\nreplace_allowed_ips=true\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\n"
	if got := string(config.uapi()); got != expected {
		t.Fatalf("unexpected UAPI:\n%s\nwant:\n%s", got, expected)
	}
	for endpoint, canonical := range map[string]string{
		"[2001:DB8::7]:51820": "[2001:db8::7]:51820",
		"127.0.0.1:41000":     "127.0.0.1:41000", // the relay; the engine checks it is live
		"198.51.100.7:1":      "198.51.100.7:1",
	} {
		config, err := decodeWireGuard([]byte(strings.Replace(wgFixture, "198.51.100.7:51820", endpoint, 1)))
		if err != nil || config.endpoint.String() != canonical ||
			!strings.Contains(string(config.uapi()), "\nendpoint="+canonical+"\n") {
			t.Errorf("endpoint %s not accepted as %s", endpoint, canonical)
		}
	}
	split := strings.Replace(wgFixture, `["0.0.0.0/0","::/0"]`, `["10.0.0.0/8","192.168.1.0/24","2001:db8::/32"]`, 1)
	if config, err := decodeWireGuard([]byte(split)); err != nil || len(config.allowedIPs) != 3 {
		t.Fatal("canonical split ranges rejected")
	}
	ipv4 := strings.NewReplacer(`["10.66.0.2/32","fd66::2/128"]`, `["10.66.0.2/32"]`,
		`["10.66.0.1","fd66::1"]`, `["10.66.0.1"]`, `["0.0.0.0/0","::/0"]`, `["0.0.0.0/0"]`).Replace(wgFixture)
	if _, err := decodeWireGuard([]byte(ipv4)); err != nil {
		t.Fatal("IPv4-only profile rejected")
	}
}

func TestWireGuardProfileRejectsMalformedFields(t *testing.T) {
	many := func(format string, count int) string {
		items := make([]string, count)
		for i := range items {
			items[i] = fmt.Sprintf(format, i)
		}
		return "[" + strings.Join(items, ",") + "]"
	}
	for _, change := range [][2]string{
		{`"198.51.100.7:51820"`, `"vpn.example.test:51820"`},
		{`"198.51.100.7:51820"`, `"198.51.100.7:0"`},
		{`"198.51.100.7:51820"`, `"198.51.100.7"`},
		{`"198.51.100.7:51820"`, `"127.0.0.2:51820"`},
		{`"198.51.100.7:51820"`, `"[::1]:51820"`},
		{`"198.51.100.7:51820"`, `"[fe80::1%en0]:51820"`},
		{`"198.51.100.7:51820"`, `"[::ffff:198.51.100.7]:51820"`},
		{`"198.51.100.7:51820"`, `"0.0.0.0:51820"`},
		{`"198.51.100.7:51820"`, `"224.0.0.1:51820"`},
		{`"10.66.0.2/32"`, `"10.66.0.2/24"`},
		{`"10.66.0.2/32"`, `"::ffff:10.66.0.2/128"`},
		{`"10.66.0.2/32"`, `"127.0.0.1/32"`},
		{`"fd66::2/128"`, `"fe80::2/128"`},
		{`"fd66::2/128"`, `"10.66.0.2/32"`},
		{`["10.66.0.2/32","fd66::2/128"]`, `[]`},
		{`["10.66.0.2/32","fd66::2/128"]`, many(`"10.66.0.%d/32"`, 9)},
		{`["10.66.0.1","fd66::1"]`, `[]`},
		{`["10.66.0.1","fd66::1"]`, many(`"10.66.1.%d"`, 17)},
		{`"10.66.0.1"`, `"127.0.0.1"`},
		{`"10.66.0.1"`, `"10.66.0.1:53"`},
		{`"fd66::1"`, `"fe80::1%en0"`},
		{`["0.0.0.0/0","::/0"]`, `[]`},
		{`["0.0.0.0/0","::/0"]`, `["0.0.0.0/0","0.0.0.0/0"]`},
		{`["0.0.0.0/0","::/0"]`, `["10.0.0.1/8"]`},
		{`["0.0.0.0/0","::/0"]`, `["::ffff:0.0.0.0/96"]`},
		{`["0.0.0.0/0","::/0"]`, `["2001:DB8::/32"]`},
		{`["0.0.0.0/0","::/0"]`, many(`"10.%d.0.0/16"`, 257)},
		{`"persistentKeepaliveSeconds":25`, `"persistentKeepaliveSeconds":70000`},
		{`,"persistentKeepaliveSeconds":25`, ``},
		{`"persistentKeepaliveSeconds":25`, `"persistentKeepaliveSeconds":25,"mtu":1420`},
		{`"persistentKeepaliveSeconds":25`, `"persistentKeepaliveSeconds":25,"parameters":{}`},
		{`"persistentKeepaliveSeconds":25`, `"persistentKeepaliveSeconds":25,"presharedKey":"` + fixtureHeaderKey + `"`},
		{fixturePrivateKey, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
		{fixturePeerKey, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
		{`{"privateKey"`, `{"privateKey":"` + fixturePrivateKey + `","privateKey"`},
	} {
		value := strings.Replace(wgFixture, change[0], change[1], 1)
		if value == wgFixture {
			t.Fatalf("mutation %q did not apply", change[0])
		}
		if _, err := decodeWireGuard([]byte(value)); err == nil {
			t.Errorf("unexpectedly accepted change %q -> %q", change[0], change[1])
		}
	}
	if _, err := decodeWireGuard([]byte(awgFixture)); err == nil {
		t.Fatal("an AmneziaWG profile is not a WireGuard profile")
	}
	if _, err := decodeAmneziaWG([]byte(wgFixture)); err == nil {
		t.Fatal("a WireGuard profile is not an AmneziaWG profile")
	}
}

func TestPeerStatsIgnoreOtherPeers(t *testing.T) {
	stats := peerStats{key: "expected"}
	_, _ = stats.Write([]byte("public_key=expected\nlast_handshake_time_sec=41\nlast_handshake_time_nsec=123\nrx_bytes=42\ntx_bytes=43\n" +
		"public_key=other\nlast_handshake_time_sec=51\nlast_handshake_time_nsec=456\nrx_bytes=52\ntx_bytes=53\n"))
	if !stats.complete() || stats.handshake != 41 || stats.handshakeNsec != 123 || stats.received != 42 || stats.sent != 43 {
		t.Fatalf("incorrect statistics for expected peer: %+v", stats)
	}
	missing := peerStats{key: "expected"}
	_, _ = missing.Write([]byte("public_key=other\nlast_handshake_time_sec=1\nlast_handshake_time_nsec=0\nrx_bytes=2\ntx_bytes=3\n"))
	if missing.complete() {
		t.Fatal("statistics of another peer were accepted")
	}
}

func TestPeerStatsRequireValidNanoseconds(t *testing.T) {
	for _, ns := range []string{"", "last_handshake_time_nsec=1000000000\n", "last_handshake_time_nsec=-1\n"} {
		stats := peerStats{key: "expected"}
		_, _ = stats.Write([]byte("public_key=expected\nlast_handshake_time_sec=41\n" + ns + "rx_bytes=42\ntx_bytes=43\n"))
		if stats.complete() {
			t.Fatalf("accepted invalid nanoseconds %q", ns)
		}
	}
}

func TestEndpointBindSendsToTheProfileEndpointOnly(t *testing.T) {
	bind := &endpointBind{Bind: conn.NewStdNetBind(), endpoint: "127.0.0.1:9"}
	allowed, err := bind.ParseEndpoint("127.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	other, err := bind.ParseEndpoint("127.0.0.1:10")
	if err != nil {
		t.Fatal(err)
	}
	if bind.Send([][]byte{{1}}, allowed) != net.ErrClosed {
		t.Fatal("a closed bind sent a packet")
	}
	if _, _, err := bind.Open(0); err != nil {
		t.Fatal(err)
	}
	defer bind.Close()
	if bind.Send([][]byte{{1}}, other) != errEndpointNotAuthorized {
		t.Fatal("sent to an endpoint outside the profile")
	}
	if err := bind.Send([][]byte{{1}}, allowed); err != nil {
		t.Fatalf("could not send to the profile endpoint: %v", err)
	}
}

// The relay behind the endpoint serves the socket the device sends from, and
// no port that the device does not hold.
func TestEndpointBindTellsTheRelayItsPort(t *testing.T) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	guard := &stealthGuard{}
	bind := &endpointBind{Bind: conn.NewStdNetBind(), endpoint: listener.LocalAddr().String(), relay: guard}
	endpoint, err := bind.ParseEndpoint(bind.endpoint)
	if err != nil {
		t.Fatal(err)
	}
	var port uint16
	for range 2 { // BindUpdate opens the same port again
		if _, port, err = bind.Open(port); err != nil {
			t.Fatal(err)
		}
		if err := bind.Send([][]byte{{1}}, endpoint); err != nil {
			t.Fatal(err)
		}
		listener.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, source, err := listener.ReadFromUDP(make([]byte, 16))
		if err != nil {
			t.Fatal(err)
		}
		address, _ := netip.AddrFromSlice(source.IP)
		if address.Unmap() != stealthRelayAddress || len(guard.clients) != 1 || !guard.clients[uint16(source.Port)] {
			t.Fatalf("the device sent from %v, the relay serves %v", source, guard.clients)
		}
		if err := bind.Close(); err != nil {
			t.Fatal(err)
		}
		if len(guard.clients) != 0 || bind.Close() != nil {
			t.Fatalf("the relay still serves %v once the device is closed", guard.clients)
		}
	}
}

// An IpcSet failure must release the startup gate, or Close would wait for
// the blocked reader forever.
func TestConfigurationFailureReleasesTheReader(t *testing.T) {
	adapter := tuntest.NewChannelTUN().TUN()
	<-adapter.Events()
	done := make(chan error, 1)
	go func() {
		engine, err := newConfiguredDevice(adapter, conn.NewDefaultBind(), []byte("bogus_key=1\n"), newDeviceLogger())
		engine.Close()
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("the engine accepted an invalid UAPI line")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("closing the device after a failed IpcSet did not return")
	}
}

func TestProfileHandshakeAndTrafficOverUDP(t *testing.T) {
	client, err := decodeAmneziaWG([]byte(dualStackFixture()))
	if err != nil {
		t.Fatal("could not read fixture profile")
	}
	clientKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientIP := netip.MustParseAddr("10.240.0.2")
	serverIP := netip.MustParseAddr("10.240.0.1")
	clientIPv6 := netip.MustParseAddr("fd0d:295d:995b:1234::2")
	serverIPv6 := netip.MustParseAddr("2001:db8::1")
	clientTUN, serverTUN := tuntest.NewChannelTUN(), tuntest.NewChannelTUN()
	for _, adapter := range []*tuntest.ChannelTUN{clientTUN, serverTUN} {
		<-adapter.TUN().Events()
	}
	// The responder discovers the initiating peer's UDP tuple in the
	// handshake. Both engines use the header protection and trailers of the
	// fixture.
	server := *client
	copy(server.privateKey[:], serverKey.Bytes())
	copy(server.peerKey[:], clientKey.PublicKey().Bytes())
	server.endpoint = netip.AddrPort{}
	server.allowedIPs = []netip.Prefix{netip.PrefixFrom(clientIP, 32), netip.PrefixFrom(clientIPv6, 128)}
	serverDevice, err := newConfiguredDevice(serverTUN.TUN(), conn.NewDefaultBind(), server.uapi(), newDeviceLogger())
	defer serverDevice.Close()
	if err != nil || serverDevice.Up() != nil {
		t.Fatal("could not start the test responder")
	}
	serverState, err := serverDevice.IpcGet()
	if err != nil {
		t.Fatal("could not read the responder's ephemeral UDP port")
	}
	var serverPort uint16
	for line := range strings.SplitSeq(serverState, "\n") {
		if port, ok := strings.CutPrefix(line, "listen_port="); ok {
			value, _ := strconv.ParseUint(port, 10, 16)
			serverPort = uint16(value)
			break
		}
	}
	if serverPort == 0 {
		t.Fatal("the responder did not open a UDP port")
	}

	copy(client.privateKey[:], clientKey.Bytes())
	copy(client.peerKey[:], serverKey.PublicKey().Bytes())
	client.endpoint = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), serverPort)
	started := uint64(time.Now().Unix())
	bind := &endpointBind{Bind: conn.NewStdNetBind(), endpoint: client.endpoint.String()}
	clientDevice, err := newConfiguredDevice(clientTUN.TUN(), bind, client.uapi(), newDeviceLogger())
	defer clientDevice.Close()
	if err != nil || clientDevice.Up() != nil {
		t.Fatal("could not start the test initiator")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	exchangeTestPacket(t, ctx, clientTUN, serverTUN, tuntest.Ping(serverIP, clientIP))
	exchangeTestPacket(t, ctx, serverTUN, clientTUN, tuntest.Ping(clientIP, serverIP))
	// The dual-stack profile routes IPv6 through the same authenticated peer.
	exchangeTestPacket(t, ctx, clientTUN, serverTUN, ipv6TestPacket(serverIPv6, clientIPv6))
	exchangeTestPacket(t, ctx, serverTUN, clientTUN, ipv6TestPacket(clientIPv6, serverIPv6))
	stats := peerStats{key: client.peerHex()}
	if clientDevice.IpcGetOperation(&stats) != nil || !stats.complete() ||
		stats.handshake < started || stats.received == 0 || stats.sent == 0 {
		t.Fatal("engine did not report a recent authenticated handshake and traffic in both directions")
	}
}

// A bare IPv6 header with no payload (next header 59), which is all the
// engine reads to choose and to verify the peer of a packet.
func ipv6TestPacket(dst, src netip.Addr) []byte {
	packet := make([]byte, 40)
	packet[0] = 0x60
	packet[6] = 59
	packet[7] = 64
	copy(packet[8:24], src.AsSlice())
	copy(packet[24:40], dst.AsSlice())
	return packet
}

func exchangeTestPacket(t *testing.T, ctx context.Context, from, to *tuntest.ChannelTUN, packet []byte) {
	t.Helper()
	select {
	case from.Outbound <- packet:
	case <-ctx.Done():
		t.Fatal("timed out writing to the in-memory TUN")
	}
	select {
	case received := <-to.Inbound:
		if !bytes.Equal(received, packet) {
			t.Fatal("the tunnel changed the packet")
		}
	case <-ctx.Done():
		t.Fatal("timed out receiving through the authenticated tunnel")
	}
}

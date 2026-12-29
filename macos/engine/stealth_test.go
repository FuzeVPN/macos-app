// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"context"
	"net"
	"strconv"
	"strings"
	"testing"

	"github.com/xtls/xray-core/app/proxyman"
	xlog "github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/dokodemo"
	"github.com/xtls/xray-core/proxy/vless"
	vlessout "github.com/xtls/xray-core/proxy/vless/outbound"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/splithttp"
)

// Public test vectors only. All TCP dials of the engine tests are intercepted.
const stealthBase = `{
  "address":"192.0.2.10","port":443,
  "serverName":"www.example.test","fingerprint":"chrome",
  "uuid":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
  "publicKey":"hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo","shortId":"aabb",
  "endpoint":"198.51.100.35:51820","maxParallelConnections":2,`

const stealthFixture = stealthBase + `"type":"vless-reality-raw"}`
const stealthXHTTPFixture = stealthBase + `"type":"vless-reality-xhttp","path":"/entry","mode":"auto"}`

func TestStealthXrayContract(t *testing.T) {
	if core.Version() != "26.11.9" {
		t.Fatal("unexpected embedded Xray version")
	}
	for _, fixture := range []string{stealthFixture, stealthXHTTPFixture} {
		cfg, err := decodeStealth([]byte(fixture))
		if err != nil {
			t.Fatal(err)
		}
		x := cfg.xray(41666)
		if len(x.Inbound) != 1 || len(x.Outbound) != 1 || x.Outbound[0].Tag != stealthOutboundTag {
			t.Fatal("extra Xray handler")
		}
		receiver, _ := x.Inbound[0].ReceiverSettings.GetInstance()
		in := receiver.(*proxyman.ReceiverConfig)
		if in.Listen.AsAddress() != xnet.LocalHostIP || len(in.PortList.Range) != 1 ||
			in.PortList.Range[0].From != 41666 || in.PortList.Range[0].To != 41666 {
			t.Fatal("listener must use one loopback port")
		}
		rewrite, _ := x.Inbound[0].ProxySettings.GetInstance()
		dest := rewrite.(*dokodemo.Config)
		if len(dest.AllowedNetworks) != 1 || dest.AllowedNetworks[0] != xnet.Network_UDP ||
			dest.RewriteAddress.AsAddress().String() != "198.51.100.35" || dest.RewritePort != 51820 {
			t.Fatal("changed the activation destination")
		}
		route, _ := x.Outbound[0].ProxySettings.GetInstance()
		entry := route.(*vlessout.Config).Vnext
		account, _ := entry.User.Account.GetInstance()
		if entry.Address.AsAddress().String() != "192.0.2.10" || entry.Port != 443 ||
			account.(*vless.Account).Id != cfg.UUID || account.(*vless.Account).Encryption != "none" {
			t.Fatal("wrong VLESS outbound")
		}
		sender, _ := x.Outbound[0].SenderSettings.GetInstance()
		stream := sender.(*proxyman.SenderConfig).StreamSettings
		secured, _ := stream.SecuritySettings[0].GetInstance()
		tls := secured.(*reality.Config)
		if tls.Fingerprint != "chrome" || tls.ServerName != "www.example.test" || tls.SpiderX != "" ||
			!bytes.Equal(tls.PublicKey, cfg.publicKey) || !bytes.Equal(tls.ShortId, []byte{170, 187, 0, 0, 0, 0, 0, 0}) {
			t.Fatal("wrong REALITY options")
		}
		if fixture == stealthFixture {
			if stream.ProtocolName != "tcp" || len(stream.TransportSettings) != 0 {
				t.Fatal("wrong raw transport")
			}
		} else {
			transport, _ := stream.TransportSettings[0].Settings.GetInstance()
			http := transport.(*splithttp.Config)
			if stream.ProtocolName != "splithttp" || http.Mode != "auto" || http.Path != "/entry" ||
				http.Xmux.MaxConnections.From != 2 || http.Xmux.MaxConnections.To != 2 {
				t.Fatal("wrong XHTTP options")
			}
		}
	}
}

func TestStealthOriginalEndpoint(t *testing.T) {
	for target, host := range map[string]string{
		"[2001:db8::35]:51820": "2001:db8::35", "node.example.test:51820": "node.example.test",
		"Node.Example.TEST.:51820": "node.example.test",
	} {
		cfg, err := decodeStealth([]byte(strings.Replace(stealthFixture, "198.51.100.35:51820", target, 1)))
		if err != nil || cfg.targetHost != host || cfg.targetPort != 51820 {
			t.Fatalf("invalid activation endpoint %s", target)
		}
	}
}

func TestStealthRejectsMalformedConfiguration(t *testing.T) {
	logs := recordLogs(t)
	for _, change := range [][2]string{
		{"192.0.2.10", "localhost"}, {"192.0.2.10", "127.0.0.1"}, {"192.0.2.10", "::ffff:192.0.2.10"},
		{"192.0.2.10", "fe80::a%2"}, {"443", "65536"}, {"443", "0"},
		{"www.example.test", "fuzevpn.com"}, {"www.example.test", "api.fuzevpn.com"},
		{"www.example.test", "bad-.test"},
		{"www.example.test", "192.0.2.1"}, {"chrome", "firefox"},
		{"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "00000000-0000-0000-0000-000000000000"},
		{"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"},
		{"aabb", "aa0"}, {"aabb", "zz11"}, {"aabb", "112233445566778899"}, {"aabb", "AABB"},
		{"hSDwCYkw", "hSDw%Ykw"}, {"hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo", "hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo="},
		{"198.51.100.35:51820", "127.0.0.1:42"},
		{"198.51.100.35:51820", "[node.example.test]:51820"}, {"198.51.100.35:51820", "node.example.test"},
		{"198.51.100.35:51820", "198.51.100.35:0"},
		{`"maxParallelConnections":2`, `"maxParallelConnections":4`},
		{`"maxParallelConnections":2`, `"maxParallelConnections":0`},
		{"vless-reality-raw", "vless-reality-xhttp"}, {"vless-reality-raw", "vless-tcp"},
		{`"type":`, `"type":"vless-reality-raw","type":`}, {`"type":`, `"log":{},"type":`},
		{`"type":`, `"outbounds":[],"type":`}, {`"type":`, `"Type":"x","type":`},
		{"}", "}{}"}, {"}", `,"mode":"auto"}`}, {"}", `,"path":"/entry"}`},
	} {
		value := strings.Replace(stealthFixture, change[0], change[1], 1)
		if value == stealthFixture {
			t.Fatalf("mutation %q did not apply", change[0])
		}
		if _, err := decodeStealth([]byte(value)); err == nil {
			t.Fatalf("invalid field accepted: %s -> %s", change[0], change[1])
		}
		if _, code := openStealth([]byte(value), 0); code != codeInvalidConfig {
			t.Fatalf("invalid field accepted: %s -> %s", change[0], change[1])
		}
	}
	for _, invalid := range []string{"?test", "/x?token=3", "/x#bad", "/", "/" + strings.Repeat("a", 65)} {
		if _, err := decodeStealth([]byte(strings.Replace(stealthXHTTPFixture, "/entry", invalid, 1))); err == nil {
			t.Fatal("invalid path accepted")
		}
	}
	if _, err := decodeStealth([]byte(strings.Replace(stealthXHTTPFixture, `"auto"`, `"packet-up"`, 1))); err == nil {
		t.Fatal("invalid mode accepted")
	}
	if codes := logs.all(); len(codes) != 0 {
		t.Fatalf("an invalid Stealth profile was logged: %v", codes)
	}
}

// Without the patched, stamped Xray the relay must refuse to start, and say
// why once, before anything is dialled or listened on.
func TestStealthRequiresTheVerifiedXray(t *testing.T) {
	if stealthStamped() {
		t.Skip("stamped build")
	}
	logs := recordLogs(t)
	handle, port := stealthStart([]byte(stealthFixture), 0)
	if handle != codeInvalidConfig || port != 0 || !logs.has(logXrayVersionMismatch) {
		t.Fatal("an unverified Xray started a relay")
	}
	if globalStealthDialer.target.Load() != nil {
		t.Fatal("the dialer was pointed at an entry")
	}
	if !strings.Contains(engineInfo(), `"xray":null`) {
		t.Fatal("engine info reported an unverified Xray")
	}
}

func TestXrayLogsBecomeRateLimitedCodes(t *testing.T) {
	logs := recordLogs(t)
	xrayLogLimit.last.Store(0)
	handler := quietXray{}
	if xlog.GetSeverity() != xlog.Severity_Warning {
		t.Fatal("Xray still builds records below Warning")
	}
	handler.Handle(&xlog.GeneralMessage{Severity: xlog.Severity_Info, Content: "192.0.2.10:443"})
	handler.Handle(&xlog.GeneralMessage{Severity: xlog.Severity_Debug, Content: "192.0.2.10:443"})
	handler.Handle(&xlog.AccessMessage{From: "127.0.0.1:1", To: "192.0.2.10:443"})
	if codes := logs.all(); len(codes) != 0 {
		t.Fatalf("logged %v", codes)
	}
	xrayStarting.Store(true)
	handler.Handle(&xlog.GeneralMessage{Severity: xlog.Severity_Warning, Content: "Xray 26.11.9 started"})
	xrayStarting.Store(false)
	if codes := logs.all(); len(codes) != 0 {
		t.Fatalf("the announcement of a start was logged: %v", codes)
	}
	handler.Handle(&xlog.GeneralMessage{Severity: xlog.Severity_Error, Content: "dial 192.0.2.10:443 failed"})
	handler.Handle(&xlog.GeneralMessage{Severity: xlog.Severity_Warning, Content: "192.0.2.10:443"})
	if codes := logs.all(); len(codes) != 1 || codes[0] != logXrayError {
		t.Fatalf("expected one xray_error within a second, got %v", codes)
	}
}

// The public path of a stamped build, without traffic: no datagram reaches
// the relay, so nothing is dialled.
func TestStampedRelayLifecycle(t *testing.T) {
	if !xrayPatchApplied {
		t.Skip("unpatched build: tools/build-engine.sh --test runs this")
	}
	if !stealthStamped() {
		t.Fatal("patched Xray requires a matching Stealth stamp")
	}
	useTestDevices(t, func(context.Context) bool { return false })
	if !strings.Contains(engineInfo(), `"xray":"26.11.9"`) {
		t.Fatal("engine info does not report the verified Xray")
	}
	// The loopback interface has no route to an IPv6 entry.
	ipv6 := strings.Replace(stealthFixture, "192.0.2.10", "2001:db8::10", 1)
	if handle, _ := stealthStart([]byte(ipv6), loopbackIndex(t)); handle != codeNetwork ||
		globalStealthDialer.target.Load() != nil {
		t.Fatalf("a relay started without a route to its entry: %d", handle)
	}
	logs := recordLogs(t)
	xrayLogLimit.last.Store(0)
	handle, port := stealthStart([]byte(stealthXHTTPFixture), 0)
	if handle < 0 || port == 0 || lookupStealth(handle) == nil || stealthPathChanged(handle, loopbackIndex(t)) != codeOK {
		t.Fatalf("the relay did not start: %d", handle)
	}
	if again, _ := stealthStart([]byte(stealthFixture), 0); again != codeBusy {
		t.Fatal("a second relay started")
	}
	endpoint := "127.0.0.1:" + strconv.Itoa(int(port))
	tunnel := tunnelStart(kindWireGuard, 7, []byte(strings.Replace(wgFixture, "198.51.100.7:51820", endpoint, 1)), 0)
	if tunnel < 0 {
		t.Fatalf("the relay endpoint was refused: %d", tunnel)
	}
	stopAll()
	if codes := logs.all(); len(codes) != 0 {
		t.Fatalf("a normal start and stop logged %v", codes)
	}
	if stealthPathChanged(handle, 0) != codeUnknownHandle || globalStealthDialer.target.Load() != nil {
		t.Fatal("stop_all left the relay")
	}
	released, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	if err != nil {
		t.Fatal("the relay port is still bound")
	}
	released.Close()
}

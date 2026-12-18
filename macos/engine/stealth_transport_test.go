// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/proxyman"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/vless"
	vlessin "github.com/xtls/xray-core/proxy/vless/inbound"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"
)

// Xray's dialer is process-wide: each case runs in its own test process,
// so that the dialer and any asynchronous retry share one lifetime. No dial
// in these tests can reach the real network.
func TestStealthLoopbackTransport(t *testing.T) {
	const childMode = "FUZEVPN_TEST_STEALTH_TRANSPORT"
	fixtures := map[string]string{
		"raw": stealthFixture, "xhttp": stealthXHTTPFixture,
		"relay-raw": stealthFixture, "relay-xhttp": stealthXHTTPFixture,
		"lifecycle-raw": stealthFixture, "lifecycle-xhttp": stealthXHTTPFixture,
	}
	if mode := os.Getenv(childMode); mode != "" {
		fixture, ok := fixtures[mode]
		if !ok {
			t.Fatal("unknown mode")
		}
		switch {
		case strings.HasPrefix(mode, "relay-"):
			checkRelay(t, fixture)
		case strings.HasPrefix(mode, "lifecycle-"):
			checkStealthLifecycle(t, fixture)
		default:
			checkLoopbackTransport(t, fixture)
		}
		return
	}
	for mode := range fixtures {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestStealthLoopbackTransport$")
			cmd.Env = append(os.Environ(), childMode+"="+mode)
			if stealthStamped() {
				// Neither inherited logging nor a malformed XUDP setting may
				// affect the relay, including package initialization.
				cmd.Env = append(cmd.Env, "XRAY_XUDP_SHOW=true", "XRAY_XUDP_BASEKEY=invalid")
			}
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("transport test failed: %v\n%s", err, output)
			}
			if strings.TrimSpace(string(output)) != "PASS" {
				t.Fatalf("unexpected output from Xray:\n%s", output)
			}
		})
	}
}

type transportProbe struct {
	peer       chan net.Conn
	unexpected atomic.Bool
}

func (p *transportProbe) Dial(network, address string) (net.Conn, error) {
	if network != "tcp" || address != "192.0.2.10:443" {
		p.unexpected.Store(true)
		return nil, errors.New("unexpected destination")
	}
	client, server := net.Pipe()
	select {
	case p.peer <- server:
		return client, nil
	default:
		client.Close()
		server.Close()
		return nil, errors.New("probe busy")
	}
}

func stopTestRelay(t *testing.T, instance *core.Instance, guard *stealthGuard, port uint16) {
	t.Helper()
	guard.retire()
	if err := instance.Close(); err != nil {
		t.Error("could not stop Xray")
	}
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	if err != nil {
		t.Error("listener still bound after shutdown")
	} else {
		listener.Close()
	}
}

func checkLoopbackTransport(t *testing.T, fixture string) {
	cfg, err := decodeStealth([]byte(fixture))
	if err != nil {
		t.Fatal("test profile rejected")
	}
	probe := &transportProbe{peer: make(chan net.Conn, 1)}
	internet.UseAlternativeSystemDialer(internet.WithAdapter(probe))
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	instance, guard, port, err := startXray(ctx, cfg)
	if err != nil || port == 0 {
		t.Fatal("loopback listener unavailable")
	}
	defer func() {
		cancel()
		stopTestRelay(t, instance, guard, port)
	}()
	udp, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	datagram := make([]byte, 148)
	datagram[0] = 1
	if _, err := udp.Write(datagram); err != nil {
		t.Fatal(err)
	}
	select {
	case peer := <-probe.peer:
		defer peer.Close()
		deadline, _ := ctx.Deadline()
		if err := peer.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		// Inspect the real ClientHello without issuing a certificate or
		// accepting a session. The client must use the entry's SNI.
		seen := false
		server := tls.Server(peer, &tls.Config{
			GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				seen = hello.ServerName == "www.example.test" &&
					slices.Contains(hello.SupportedVersions, tls.VersionTLS13) &&
					slices.Contains(hello.SupportedCurves, tls.X25519MLKEM768)
				return nil, errors.New("end of offline probe")
			},
		})
		if server.HandshakeContext(ctx) == nil || !seen {
			t.Fatal("expected a TLS 1.3 ClientHello with the configured SNI and hybrid key exchange")
		}
	case <-ctx.Done():
		t.Fatal("UDP did not trigger a TCP connection to the entry")
	}
	if probe.unexpected.Load() {
		t.Fatal("unexpected connection outside the selected entry")
	}
}

// Only the two fixture destinations are accepted. Each maps to a local
// socket, so a wrong VLESS target fails the round trip without sending data
// outside the machine.
type testRelay struct{ entry, endpoint string }

func (r testRelay) Dial(network, address string) (net.Conn, error) {
	switch {
	case network == "tcp" && address == "192.0.2.10:443":
		return net.Dial("tcp4", r.entry)
	case network == "udp" && address == "198.51.100.35:51820":
		return net.Dial("udp4", r.endpoint)
	}
	return nil, errors.New("unexpected test destination")
}

// A full VLESS/REALITY round trip of a WireGuard-sized datagram and reply.
func checkRelay(t *testing.T, fixture string) {
	t.Helper()
	cfg, err := decodeStealth([]byte(fixture))
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg.publicKey = key.PublicKey().Bytes()
	site := httptest.NewUnstartedServer(http.NotFoundHandler())
	site.EnableHTTP2 = true
	site.Config.ErrorLog = log.New(io.Discard, "", 0)
	site.StartTLS()
	defer site.Close()
	node, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	relay := testRelay{probe.Addr().String(), node.LocalAddr().String()}
	internet.UseAlternativeSystemDialer(internet.WithAdapter(relay))
	security := serial.ToTypedMessage(&reality.Config{
		Type: "tcp", Dest: site.Listener.Addr().String(), ServerNames: []string{cfg.ServerName},
		PrivateKey: key.Bytes(), ShortIds: [][]byte{cfg.shortID[:]},
	})
	stream := &internet.StreamConfig{
		ProtocolName: "tcp", SecurityType: security.Type, SecuritySettings: []*serial.TypedMessage{security},
	}
	if cfg.Type == "vless-reality-xhttp" {
		stream.ProtocolName = "splithttp"
		stream.TransportSettings = []*internet.TransportConfig{{
			ProtocolName: stream.ProtocolName, Settings: serial.ToTypedMessage(cfg.xhttp()),
		}}
	}
	server, err := core.New(&core.Config{
		App: cfg.xray(32000).App,
		Inbound: []*core.InboundHandlerConfig{{
			ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
				PortList: &xnet.PortList{Range: []*xnet.PortRange{xnet.SinglePortRange(xnet.Port(port))}},
				Listen:   xnet.NewIPOrDomain(xnet.LocalHostIP), StreamSettings: stream,
			}),
			ProxySettings: serial.ToTypedMessage(&vlessin.Config{
				Users:      []*protocol.User{{Account: serial.ToTypedMessage(&vless.Account{Id: cfg.UUID})}},
				Decryption: "none",
			}),
		}},
		Outbound: []*core.OutboundHandlerConfig{{
			ProxySettings: serial.ToTypedMessage(&freedom.Config{FinalRules: []*freedom.FinalRuleConfig{{
				Action: freedom.RuleAction_Allow, Networks: []xnet.Network{xnet.Network_UDP},
			}}}),
		}},
	})
	probe.Close()
	if err != nil {
		t.Fatal(err)
	}
	if err = server.Start(); err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, guard, localPort, err := startXray(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer stopTestRelay(t, client, guard, localPort)
	peer, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(localPort)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	deadline := time.Now().Add(10 * time.Second)
	node.SetDeadline(deadline)
	peer.SetDeadline(deadline)
	datagram := make([]byte, 148)
	datagram[0] = 1
	if _, err := peer.Write(datagram); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	n, addr, err := node.ReadFromUDP(buf)
	if err != nil || !bytes.Equal(buf[:n], datagram) {
		t.Fatalf("activation did not receive UDP datagram: %v", err)
	}
	reply := make([]byte, 92)
	reply[0] = 2
	if _, err := node.WriteToUDP(reply, addr); err != nil {
		t.Fatal(err)
	}
	n, err = peer.Read(buf)
	if err != nil || !bytes.Equal(buf[:n], reply) {
		t.Fatalf("peer did not receive UDP response: %v", err)
	}
}

// The engine's own dialer and stop sequence: the relay dials only its
// entry (here a loopback listener), and stopping it closes the entry
// connections, releases the XHTTP pool and the port, and refuses new dials.
func checkStealthLifecycle(t *testing.T, fixture string) {
	cfg, err := decodeStealth([]byte(fixture))
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	entry := listener.Addr().(*net.TCPAddr).AddrPort()
	cfg.Address, cfg.Port = entry.Addr(), entry.Port()
	target := newTarget(entry, cfg.MaxParallelConnections, 0)
	instance, code := runStealth(cfg, target)
	if code != codeOK || instance.port == 0 || !instance.alive() || globalStealthDialer.target.Load() != target {
		t.Fatal("relay did not start")
	}
	udp, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(instance.port)})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	if _, err := udp.Write(make([]byte, 148)); err != nil {
		t.Fatal(err)
	}
	accepted := make(chan net.Conn, 1)
	go func() {
		if c, err := listener.Accept(); err == nil {
			accepted <- c
		}
	}()
	var server net.Conn
	select {
	case server = <-accepted:
		defer server.Close()
	case <-time.After(10 * time.Second):
		t.Fatal("UDP did not trigger a TCP connection to the entry")
	}
	// The entry may accept before the dialer has recorded the connection.
	eventually(t, "the entry connection to be tracked", func() bool { return target.openConnections() > 0 })
	if xrayPatchApplied && cfg.Type == "vless-reality-xhttp" && instance.guard.scope.Len() == 0 {
		t.Fatal("the XHTTP session did not use the relay's own pool")
	}
	instance.stop()
	instance.stop()
	if instance.alive() || globalStealthDialer.target.Load() != nil ||
		target.openConnections() != 0 || len(target.slots) != 0 {
		t.Fatal("stop left the relay reachable")
	}
	if instance.guard.scope != nil && instance.guard.scope.Len() != 0 {
		t.Fatal("stop kept XHTTP clients")
	}
	server.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		if _, err := server.Read(make([]byte, 4096)); err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal("stop did not close the entry connection")
			}
			break
		}
	}
	dest := xnet.TCPDestination(xnet.IPAddress(entry.Addr().AsSlice()), xnet.Port(entry.Port()))
	if _, err := globalStealthDialer.Dial(t.Context(), nil, dest, nil); !errors.Is(err, errDialRefused) {
		t.Fatal("a stopped relay still dials")
	}
	released, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(stealthRelayAddress, instance.port)))
	if err != nil {
		t.Fatal("the relay port is still bound")
	}
	released.Close()
}

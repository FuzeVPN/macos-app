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
	"maps"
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
		"repath-raw": stealthFixture, "repath-xhttp": stealthXHTTPFixture,
		"stale-raw": stealthFixture, "stale-xhttp": stealthXHTTPFixture,
		"silent-raw": stealthFixture, "silent-xhttp": stealthXHTTPFixture,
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
		case strings.HasPrefix(mode, "repath-"):
			checkRelayRepath(t, fixture)
		case strings.HasPrefix(mode, "stale-"):
			for _, limit := range []int{1, 3} {
				checkStaleDial(t, fixture, limit)
			}
		case strings.HasPrefix(mode, "silent-"):
			checkSilentEntry(t, fixture)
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
			// A binary built with -cover adds one line after the result.
			result, _, _ := strings.Cut(string(output), "coverage: ")
			if strings.TrimSpace(result) != "PASS" {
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
	udp := dialRelay(t, guard, port)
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

// startTestEntry runs an in-process REALITY/VLESS entry for cfg, with a
// fresh REALITY key, on a free loopback port. Its freedom outbound sends
// the relayed UDP through Xray's process-wide system dialer: route installs
// the test dialer, once the entry's address is known and before the entry
// starts.
func startTestEntry(t *testing.T, cfg *stealthConfig, route func(entry netip.AddrPort)) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg.publicKey = key.PublicKey().Bytes()
	site := httptest.NewUnstartedServer(http.NotFoundHandler())
	site.EnableHTTP2 = true
	site.Config.ErrorLog = log.New(io.Discard, "", 0)
	site.StartTLS()
	t.Cleanup(site.Close)
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	entry := probe.Addr().(*net.TCPAddr).AddrPort()
	route(entry)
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
				PortList: &xnet.PortList{Range: []*xnet.PortRange{xnet.SinglePortRange(xnet.Port(entry.Port()))}},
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
	t.Cleanup(func() { server.Close() })
}

// relayRoundTrip sends a WireGuard-sized datagram through the relay to the
// node, which answers it. A datagram that lands in a session being torn
// down is lost, so the datagram is sent again until a reply comes back;
// copies of earlier datagrams that reach the node late are skipped.
func relayRoundTrip(t *testing.T, peer, node *net.UDPConn, mark byte) {
	t.Helper()
	datagram := make([]byte, 148)
	datagram[0] = mark
	reply := make([]byte, 92)
	reply[0] = mark | 0x80
	buf := make([]byte, 2048)
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); {
		if _, err := peer.Write(datagram); err != nil {
			t.Fatal(err)
		}
		var addr *net.UDPAddr
		for addr == nil {
			node.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
			n, from, err := node.ReadFromUDP(buf)
			if err != nil {
				break
			}
			if bytes.Equal(buf[:n], datagram) {
				addr = from
			}
		}
		if addr == nil {
			continue
		}
		if _, err := node.WriteToUDP(reply, addr); err != nil {
			t.Fatal(err)
		}
		peer.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		if n, err := peer.Read(buf); err == nil && bytes.Equal(buf[:n], reply) {
			return
		}
	}
	t.Fatalf("no round trip through the relay (datagram %d)", mark)
}

// A full VLESS/REALITY round trip of a WireGuard-sized datagram and reply.
func checkRelay(t *testing.T, fixture string) {
	t.Helper()
	cfg, err := decodeStealth([]byte(fixture))
	if err != nil {
		t.Fatal(err)
	}
	node, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	startTestEntry(t, cfg, func(entry netip.AddrPort) {
		internet.UseAlternativeSystemDialer(internet.WithAdapter(testRelay{entry.String(), node.LocalAddr().String()}))
	})
	client, guard, localPort, err := startXray(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer stopTestRelay(t, client, guard, localPort)
	peer := dialRelay(t, guard, localPort)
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

// entryRoute sends the relay's TCP through the engine's own dialer, and the
// UDP that the in-process entry relays straight to the node: both ends of
// the test share Xray's system dialer.
type entryRoute struct{ node string }

func (r entryRoute) Dial(ctx context.Context, source xnet.Address, dest xnet.Destination,
	sockopt *internet.SocketConfig) (net.Conn, error) {
	if dest.Network == xnet.Network_UDP {
		if dest.NetAddr() != "198.51.100.35:51820" {
			return nil, errors.New("unexpected test destination")
		}
		return net.Dial("udp4", r.node)
	}
	return globalStealthDialer.Dial(ctx, source, dest, sockopt)
}

func (entryRoute) DestIpAddress() net.IP { return nil }

func trackedConnections(target *stealthTarget) []uint64 {
	target.mu.Lock()
	defer target.mu.Unlock()
	return slices.Collect(maps.Keys(target.conns))
}

// entryRelay is a running relay with the engine's own dialer, the socket of
// the WireGuard device in front of it and the node behind its entry.
type entryRelay struct {
	*stealthInstance
	peer, node *net.UDPConn
}

// startEntryRelay starts a relay and its in-process entry. front, when not
// nil, gets the address of the entry and returns the one to dial instead.
func startEntryRelay(t *testing.T, fixture string, limit int, front func(entry netip.AddrPort) netip.AddrPort,
	adjust func(target *stealthTarget)) entryRelay {
	t.Helper()
	cfg, err := decodeStealth([]byte(fixture))
	if err != nil {
		t.Fatal(err)
	}
	node, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { node.Close() })
	var entry netip.AddrPort
	startTestEntry(t, cfg, func(address netip.AddrPort) {
		entry = address
		// Installed first, so that runStealth keeps the route below.
		useStealthDialer()
		internet.UseAlternativeSystemDialer(entryRoute{node.LocalAddr().String()})
	})
	if front != nil {
		entry = front(entry)
	}
	cfg.Address, cfg.Port, cfg.MaxParallelConnections = entry.Addr(), entry.Port(), limit
	target := newTarget(entry, limit, 0)
	adjust(target)
	instance, code := runStealth(cfg, target)
	if code != codeOK {
		t.Fatal("relay did not start")
	}
	t.Cleanup(instance.stop)
	return entryRelay{instance, dialRelay(t, instance.guard, instance.port), node}
}

// The dial in progress when the network changes gets no answer on the previous
// interface: the relay leaves it and reaches its entry over the new one.
func checkStaleDial(t *testing.T, fixture string, limit int) {
	var silent atomic.Bool
	stale := make(chan struct{}, 8)
	relay := startEntryRelay(t, fixture, limit, nil, func(target *stealthTarget) {
		target.connect = func(dialer *net.Dialer, ctx context.Context, network, address string) (net.Conn, error) {
			if !silent.Load() {
				return dialer.DialContext(ctx, network, address)
			}
			stale <- struct{}{}
			ctx, cancel := context.WithTimeout(ctx, dialer.Timeout)
			defer cancel()
			<-ctx.Done()
			return nil, ctx.Err()
		}
	})
	defer relay.stop()
	// The first session of a REALITY server can wait 5 s for it to know its
	// site: it is not measured.
	relayRoundTrip(t, relay.peer, relay.node, 1)
	silent.Store(true)
	relay.repath(0)
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for deadline, dialling := time.After(5*time.Second), false; !dialling; {
		if _, err := relay.peer.Write(make([]byte, 148)); err != nil {
			t.Fatal(err)
		}
		select {
		case <-stale:
			dialling = true
		case <-tick.C:
		case <-deadline:
			t.Fatal("the relay did not dial its entry")
		}
	}
	silent.Store(false)
	relay.repath(loopbackIndex(t))
	changed := time.Now()
	relayRoundTrip(t, relay.peer, relay.node, 2)
	if took := time.Since(changed); took > 2500*time.Millisecond {
		t.Fatalf("with %d connections, the relay came back %v after the path change", limit, took)
	}
}

// An entry that accepts a connection and never answers on it: the relay opens
// another one, which outlives the limit once the entry has answered.
func checkSilentEntry(t *testing.T, fixture string) {
	var accepted atomic.Int32
	relay := startEntryRelay(t, fixture, 2, func(entry netip.AddrPort) netip.AddrPort {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { listener.Close() })
		go func() {
			for {
				client, err := listener.Accept()
				if err != nil {
					return
				}
				if accepted.Add(1) == 1 {
					go io.Copy(io.Discard, client)
					continue
				}
				server, err := net.Dial("tcp4", entry.String())
				if err != nil {
					client.Close()
					continue
				}
				go func() { io.Copy(server, client); server.Close() }()
				go func() { io.Copy(client, server); client.Close() }()
			}
		}()
		return listener.Addr().(*net.TCPAddr).AddrPort()
	}, func(target *stealthTarget) { target.answer = 700 * time.Millisecond })
	relayRoundTrip(t, relay.peer, relay.node, 1)
	time.Sleep(2 * relay.target.answer)
	open := trackedConnections(relay.target)
	relayRoundTrip(t, relay.peer, relay.node, 2)
	after := trackedConnections(relay.target)
	if accepted.Load() < 2 || !slices.ContainsFunc(open, func(id uint64) bool { return slices.Contains(after, id) }) {
		t.Fatalf("%d connections accepted, the open ones went from %v to %v", accepted.Load(), open, after)
	}
}

// A path change on an established REALITY/VLESS session: the relay closes
// the entry connection, dials a new one pinned to the new interface through
// the engine's dialer, and datagrams make the round trip again.
func checkRelayRepath(t *testing.T, fixture string) {
	pins := &pinRecorder{apply: pinSocket}
	relay := startEntryRelay(t, fixture, 2, nil, func(target *stealthTarget) { target.pin = pins.pin })
	instance, target, peer, node := relay.stealthInstance, relay.target, relay.peer, relay.node
	relayRoundTrip(t, peer, node, 1)
	before := trackedConnections(target)
	if len(before) == 0 || len(pins.all()) != 0 {
		t.Fatal("the session did not use the relay's unpinned entry connections")
	}
	// Another process of the Mac neither ends the session nor opens one.
	stranger, err := net.DialUDP("udp4", nil, peer.RemoteAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer stranger.Close()
	for range 20 {
		if _, err := stranger.Write(make([]byte, 148)); err != nil {
			t.Fatal(err)
		}
	}
	relayRoundTrip(t, peer, node, 3)
	if after := trackedConnections(target); !slices.Equal(slices.Sorted(slices.Values(after)), slices.Sorted(slices.Values(before))) {
		t.Fatalf("the entry connections went from %v to %v", before, after)
	}
	index := loopbackIndex(t)
	instance.repath(index)
	for _, id := range trackedConnections(target) {
		if slices.Contains(before, id) {
			t.Fatal("a connection of the previous path survived")
		}
	}
	relayRoundTrip(t, peer, node, 2)
	newest := slices.Max(before)
	if !slices.ContainsFunc(trackedConnections(target), func(id uint64) bool { return id > newest }) {
		t.Fatal("the round trip did not use a new entry connection")
	}
	if got := pins.all(); len(got) == 0 || slices.ContainsFunc(got, func(i uint32) bool { return i != index }) {
		t.Fatalf("the new entry connections were pinned to %v, want %d", got, index)
	}
	if !instance.alive() || globalStealthDialer.target.Load() != target {
		t.Fatal("a path change stopped the relay")
	}
	if xrayPatchApplied && fixture == stealthXHTTPFixture && instance.guard.scope.Len() == 0 {
		t.Fatal("the XHTTP session did not use the relay's own pool")
	}
}

// acceptEntry sends WireGuard-sized datagrams to the relay until the entry
// accepts a connection.
func acceptEntry(t *testing.T, listener net.Listener, udp *net.UDPConn) net.Conn {
	t.Helper()
	accepted := make(chan net.Conn, 1)
	go func() {
		if c, err := listener.Accept(); err == nil {
			accepted <- c
		}
	}()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	deadline := time.After(10 * time.Second)
	for {
		if _, err := udp.Write(make([]byte, 148)); err != nil {
			t.Fatal(err)
		}
		select {
		case c := <-accepted:
			return c
		case <-tick.C:
		case <-deadline:
			t.Fatal("UDP did not trigger a TCP connection to the entry")
		}
	}
}

// The engine's own dialer, path change and stop sequence: the relay dials
// only its entry (here a loopback listener), a path change closes the entry
// connection and pins the next one to the new interface, and stopping the
// relay closes the entry connections, releases the XHTTP pool and the port,
// and refuses new dials.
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
	pins := &pinRecorder{apply: pinSocket}
	target := newTarget(entry, cfg.MaxParallelConnections, 0)
	target.pin = pins.pin
	logs := recordLogs(t)
	instance, code := runStealth(cfg, target)
	if codes := logs.all(); len(codes) != 0 {
		t.Fatalf("a normal start logged %v", codes)
	}
	if code != codeOK || instance.port == 0 || !instance.alive() || globalStealthDialer.target.Load() != target {
		t.Fatal("relay did not start")
	}
	udp := dialRelay(t, instance.guard, instance.port)
	server := acceptEntry(t, listener, udp)
	defer server.Close()
	// The entry may accept before the dialer has recorded the connection.
	eventually(t, "the entry connection to be tracked", func() bool { return target.openConnections() > 0 })
	// This entry never answers the ClientHello: the path change closes a
	// connection in its handshake (an established session is covered by
	// checkRelayRepath). The relay keeps running and dials again, pinned.
	index := loopbackIndex(t)
	instance.repath(index)
	if !instance.alive() || globalStealthDialer.target.Load() != target {
		t.Fatal("a path change stopped the relay")
	}
	server.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		if _, err := server.Read(make([]byte, 4096)); err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal("the path change did not close the entry connection")
			}
			break
		}
	}
	server = acceptEntry(t, listener, udp)
	defer server.Close()
	eventually(t, "the new entry connection to be tracked", func() bool { return target.openConnections() > 0 })
	if got := pins.all(); len(got) == 0 || slices.ContainsFunc(got, func(i uint32) bool { return i != index }) {
		t.Fatalf("the entry connections were pinned to %v, want %d", got, index)
	}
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

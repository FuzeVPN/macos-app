// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn/bindtest"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
)

// The sockets of a running tunnel: what they send and when they are opened
// again, against a real peer in memory.

// recordingBind counts the openings of the device's sockets and keeps the
// type of each WireGuard message they send.
type recordingBind struct {
	conn.Bind
	refuse  atomic.Bool  // every send fails
	failing atomic.Int32 // the openings that fail next
	hold    chan struct{}
	loop    func(datagram []byte) // the way of the datagrams instead of the peer's

	mu    sync.Mutex
	opens int
	types []byte
}

const (
	messageInitiation = 1
	messageData       = 4 // a keepalive too
)

func (b *recordingBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	b.opens++
	b.mu.Unlock()
	if b.hold != nil {
		<-b.hold
	}
	if b.failing.Add(-1) >= 0 {
		return nil, 0, syscall.EMFILE
	}
	receive, actual, err := b.Bind.Open(port)
	if port != 0 {
		// Real sockets open again on the port they had; those of bindtest
		// take one of two at random.
		actual = port
	}
	return receive, actual, err
}

func (b *recordingBind) Send(buffers [][]byte, endpoint conn.Endpoint) error {
	if b.refuse.Load() {
		return syscall.EHOSTUNREACH
	}
	b.mu.Lock()
	for _, buffer := range buffers {
		b.types = append(b.types, buffer[0])
	}
	b.mu.Unlock()
	if b.loop != nil {
		for _, buffer := range buffers {
			b.loop(buffer)
		}
		return nil
	}
	return b.Bind.Send(buffers, endpoint)
}

func (b *recordingBind) reset() {
	b.mu.Lock()
	b.opens, b.types = 0, nil
	b.mu.Unlock()
}

func (b *recordingBind) seen() (opens int, types []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.opens, slices.Clone(b.types)
}

// pairedTunnel is a tunnel started as the extension starts it, with a
// session.
type pairedTunnel struct {
	handle int32
	tunnel *tunnel
	bind   *recordingBind
	system *tuntest.ChannelTUN // the client's utun
	server *tuntest.ChannelTUN
}

var pathPacket = tcpPacket(netip.MustParseAddrPort("10.66.0.2:50000"), netip.MustParseAddrPort("192.0.2.80:443"), 1, 2, nil)

func startPairedTunnel(t *testing.T) *pairedTunnel {
	t.Helper()
	return startPairedTunnelOn(t, 0)
}

func startPairedTunnelOn(t *testing.T, boundIf uint32) *pairedTunnel {
	t.Helper()
	opened := useTestDevices(t, func(context.Context) bool { return false })
	fakeRelay(t, 1) // the in-memory endpoint is a loopback address
	binds := bindtest.NewChannelBinds()
	bind := &recordingBind{Bind: binds[0]}
	newTunnelBind = func() conn.Bind { return bind }
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientKey, _ := base64.StdEncoding.DecodeString(fixturePrivateKey)
	clientPrivate, err := ecdh.X25519().NewPrivateKey(clientKey)
	if err != nil {
		t.Fatal(err)
	}
	server := tuntest.NewChannelTUN()
	peer, err := newConfiguredDevice(server.TUN(), binds[1], []byte(strings.Join([]string{
		"private_key=" + hex.EncodeToString(private.Bytes()), "replace_peers=true",
		"public_key=" + hex.EncodeToString(clientPrivate.PublicKey().Bytes()), "endpoint=127.0.0.1:2",
		"replace_allowed_ips=true", "allowed_ip=10.66.0.2/32", ""}, "\n")), device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(peer.Close)
	if err != nil || peer.Up() != nil {
		t.Fatal("the peer did not start")
	}
	handle := tunnelStart(kindWireGuard, 3, []byte(strings.NewReplacer("198.51.100.7:51820", "127.0.0.1:1",
		fixturePeerKey, base64.StdEncoding.EncodeToString(private.PublicKey().Bytes())).Replace(wgFixture)), boundIf)
	if handle < 0 {
		t.Fatalf("start gave %d", handle)
	}
	pair := &pairedTunnel{handle: handle, tunnel: lookupTunnel(handle), bind: bind, system: (<-opened).channel, server: server}
	pair.carry(t)
	bind.reset()
	return pair
}

// carry passes one packet of the system to the peer.
func (p *pairedTunnel) carry(t *testing.T) {
	t.Helper()
	p.system.Outbound <- pathPacket
	if got := nextPacket(t, p.server.Inbound); !bytes.Equal(got, pathPacket) {
		t.Fatalf("the peer got % x", got)
	}
}

// expect waits for these openings and messages, and for nothing more. The
// device sends keepalives from another goroutine than handshakes: the types
// are given in ascending order.
func (p *pairedTunnel) expect(t *testing.T, what string, opens int, types ...byte) {
	t.Helper()
	matches := func() bool {
		gotOpens, gotTypes := p.bind.seen()
		slices.Sort(gotTypes)
		return gotOpens == opens && bytes.Equal(gotTypes, types)
	}
	for deadline := time.Now().Add(5 * time.Second); !matches() && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if !matches() {
		gotOpens, gotTypes := p.bind.seen()
		t.Fatalf("%s: %d openings and messages %v", what, gotOpens, gotTypes)
	}
}

func TestPathChangeOpensTheSocketsAgain(t *testing.T) {
	pair := startPairedTunnel(t)
	tunnelPathChanged(pair.handle, 0, false)
	pair.expect(t, "one opening and one keepalive", 1, messageData)
	pair.carry(t)

	// Changes that come while the sockets are being opened collapse.
	pair.bind.reset()
	hold := make(chan struct{})
	pair.bind.hold = hold
	tunnelPathChanged(pair.handle, 0, false)
	eventually(t, "the opening", func() bool { opens, _ := pair.bind.seen(); return opens == 1 })
	for range 20 {
		tunnelPathChanged(pair.handle, 0, false)
	}
	close(hold)
	pair.expect(t, "a burst of changes", 2, messageData, messageData)
}

func TestSolicitReachesTheTunnel(t *testing.T) {
	pair := startPairedTunnel(t)
	if tunnelSolicit(pair.handle) != codeOK {
		t.Fatal("solicit refused")
	}
	if _, to, payload, ok := parseUDPPacket(nextPacket(t, pair.server.Inbound)); !ok || to.Port() != dnsPort ||
		!bytes.Equal(payload, solicitationQuery) {
		t.Fatalf("the peer got a packet to %v", to)
	}
}

// The clock of the device stops while the Mac sleeps: the age of the session
// is that of the wall clock.
func TestWakeRenewsTheSession(t *testing.T) {
	for _, tc := range []struct {
		name   string
		passed time.Duration
		woke   bool
		types  []byte
	}{
		{"path change", time.Minute, false, []byte{messageData}},
		{"path change with a session to renew", 2 * time.Minute, false, []byte{messageInitiation, messageData, messageData}},
		{"path change with a dropped session", 3 * time.Minute, false, []byte{messageInitiation, messageData}},
		{"wake after a short sleep", time.Minute, true, []byte{messageInitiation, messageData, messageData}},
		{"wake after a long sleep", time.Hour, true, []byte{messageInitiation, messageData}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pair := startPairedTunnel(t)
			// At least one second between two initiations, instead of five.
			if err := pair.tunnel.dev.IpcSet("rekey_timeout=1\n"); err != nil {
				t.Fatal(err)
			}
			time.Sleep(1100 * time.Millisecond)
			pair.bind.reset()
			wallClock = func() time.Time { return time.Now().Add(tc.passed) }
			defer func() { wallClock = time.Now }()
			tunnelPathChanged(pair.handle, 0, tc.woke)
			pair.expect(t, tc.name, 1, tc.types...)
			pair.carry(t)
		})
	}
}

// A send the system refuses is not in the sent counter: it is counted apart,
// and the tunnel carries on once sends pass again.
func TestRefusedSendsAreCounted(t *testing.T) {
	pair := startPairedTunnel(t)
	before, _ := tunnelStatusGet(pair.handle)
	pair.bind.refuse.Store(true)
	for range 5 {
		pair.system.Outbound <- pathPacket
	}
	eventually(t, "the refused sends", func() bool {
		status, code := tunnelStatusGet(pair.handle)
		return code == codeOK && status.refused > before.refused && status.sent == before.sent
	})
	pair.bind.refuse.Store(false)
	pair.carry(t)
}

// The sockets of a tunnel are opened again however long that fails.
func TestPathChangeKeepsTrying(t *testing.T) {
	first, longest := pathRetryFirst, pathRetryLongest
	pathRetryFirst, pathRetryLongest = time.Millisecond, 4*time.Millisecond
	t.Cleanup(func() { pathRetryFirst, pathRetryLongest = first, longest })
	pair := startPairedTunnel(t)
	logs := recordLogs(t)
	pair.bind.failing.Store(25)
	tunnelPathChanged(pair.handle, 0, false)
	pair.expect(t, "the opening that succeeds", 26, messageData)
	pair.carry(t)
	if !logs.has(logWGBind) {
		t.Fatal("the failures were not logged")
	}

	// A new change does not wait for the delay, nor does the stop.
	pathRetryFirst, pathRetryLongest = time.Hour, time.Hour
	pair.bind.reset()
	pair.bind.failing.Store(1)
	tunnelPathChanged(pair.handle, 0, false)
	eventually(t, "the failure", func() bool { opens, _ := pair.bind.seen(); return opens == 1 })
	tunnelPathChanged(pair.handle, 0, false)
	pair.expect(t, "the next change", 2, messageData)
}

// macOS without a route to the server: the datagrams of the device come back
// through its own utun. Each would be encrypted and sent again, without end.
func TestTunnelDropsItsOwnDatagrams(t *testing.T) {
	pair := startPairedTunnel(t)
	logs := recordLogs(t)
	from := netip.AddrPortFrom(netip.MustParseAddr("10.66.0.2"), uint16(pair.tunnel.bind.port.Load()))
	pair.bind.loop = func(datagram []byte) {
		pair.system.Outbound <- udpPacket(t, from, pair.tunnel.bind.address, datagram)
	}
	pair.system.Outbound <- pathPacket
	pair.expect(t, "a packet that loops", 0, messageData)
	if !logs.has(logWGLoop) {
		t.Fatal("the loop was not logged")
	}

	// The same traffic of another program passes.
	pair.bind.loop = nil
	other := udpPacket(t, netip.AddrPortFrom(from.Addr(), from.Port()+1), pair.tunnel.bind.address, []byte("other"))
	pair.system.Outbound <- other
	if !bytes.Equal(nextPacket(t, pair.server.Inbound), other) {
		t.Fatal("a packet of the system to the server was changed")
	}
}

func TestOwnDatagrams(t *testing.T) {
	for _, tc := range []struct{ source, endpoint, elsewhere string }{
		{"192.0.2.2", "198.51.100.7:51820", "198.51.100.8:51820"},
		{"2001:db8::2", "[2001:db8::7]:51820", "[2001:db8::8]:51820"},
	} {
		bind := &endpointBind{address: netip.MustParseAddrPort(tc.endpoint)}
		bind.port.Store(50001)
		source := netip.MustParseAddr(tc.source)
		packet := func(port uint16, to netip.AddrPort) []byte {
			return udpPacket(t, netip.AddrPortFrom(source, port), to, make([]byte, 64))
		}
		own := packet(50001, bind.address)
		// The fragments the system makes of a datagram longer than the MTU.
		first, last := bytes.Clone(own), bytes.Clone(own)
		if source.Is4() {
			first[6], last[6], last[7] = 0x20, 0, 5
		} else {
			fragment := func(offset uint16) []byte {
				cut := slices.Concat(own[:ipv6HeaderLength], []byte{protocolUDP, 0, 0, 0, 1, 2, 3, 4}, own[ipv6HeaderLength:])
				cut[6] = protocolFragment
				binary.BigEndian.PutUint16(cut[4:], uint16(len(cut)-ipv6HeaderLength))
				binary.BigEndian.PutUint16(cut[ipv6HeaderLength+2:], offset)
				return cut
			}
			first, last = fragment(1), fragment(5<<3)
		}
		tcp := bytes.Clone(own)
		if source.Is4() {
			tcp[9] = protocolTCP
		} else {
			tcp[6] = protocolTCP
		}
		for name, check := range map[string]struct {
			packet []byte
			own    bool
		}{
			"datagram":       {own, true},
			"first fragment": {first, true},
			"last fragment":  {last, false},
			"other port":     {packet(50002, bind.address), false},
			"other server":   {packet(50001, netip.MustParseAddrPort(tc.elsewhere)), false},
			"other service":  {packet(50001, netip.AddrPortFrom(bind.address.Addr(), 53)), false},
			"TCP":            {tcp, false},
			"cut":            {own[:len(own)-1], false},
			"empty":          {nil, false},
		} {
			if bind.owns(check.packet) != check.own {
				t.Errorf("%s from %s: taken for the device's own: %t", name, tc.source, !check.own)
			}
		}
	}
}

// socketsBind has the sockets of StdNetBind, by number.
type socketsBind struct{ conn.Bind }

func (socketsBind) PeekLookAtSocketFd4() (int, error) { return 4, nil }
func (socketsBind) PeekLookAtSocketFd6() (int, error) { return 6, nil }

// The sockets are pinned only once the tunnel received its own datagrams,
// and never behind the Stealth relay, whose endpoint is on the loopback
// interface.
func TestSocketsArePinnedAfterALoop(t *testing.T) {
	previous := pinDeviceSocket
	t.Cleanup(func() { pinDeviceSocket = previous })
	type pinned struct {
		fd    uintptr
		ipv6  bool
		index uint32
	}
	var pins []pinned
	var refusal error
	pinDeviceSocket = func(fd uintptr, ipv6 bool, index uint32) error {
		pins = append(pins, pinned{fd, ipv6, index})
		return refusal
	}
	logs := recordLogs(t)
	for _, tc := range []struct {
		endpoint string
		relay    *stealthGuard
		index    uint32
		looped   bool
		want     []pinned
	}{
		{"198.51.100.7:51820", nil, 9, false, nil},
		{"198.51.100.7:51820", nil, 0, true, nil},
		{"198.51.100.7:51820", nil, 9, true, []pinned{{4, false, 9}}},
		{"[2001:db8::7]:51820", nil, 9, true, []pinned{{6, true, 9}}},
		{"127.0.0.1:51820", &stealthGuard{}, 9, true, nil},
	} {
		pins = nil
		bind := &endpointBind{Bind: socketsBind{newDiscardBind()}, address: netip.MustParseAddrPort(tc.endpoint), relay: tc.relay}
		bind.boundIf.Store(tc.index)
		bind.looped.Store(tc.looped)
		if _, _, err := bind.Open(0); err != nil || !slices.Equal(pins, tc.want) {
			t.Fatalf("%s on interface %d: pinned %v (%v)", tc.endpoint, tc.index, pins, err)
		}
	}
	if logs.has(logWGBind) {
		t.Fatal("a failure was logged")
	}
	// An interface that is gone: the sockets still open.
	refusal = syscall.ENXIO
	bind := &endpointBind{Bind: socketsBind{newDiscardBind()}, address: netip.MustParseAddrPort("198.51.100.7:51820")}
	bind.boundIf.Store(9)
	bind.looped.Store(true)
	if _, _, err := bind.Open(0); err != nil || !logs.has(logWGBind) {
		t.Fatalf("a refused interface gave %v", err)
	}
}

// A loop seen while an interface is known, since the start or a path change,
// opens the sockets again, pinned until the next path change.
func TestLoopOnAKnownInterfaceReopensTheSockets(t *testing.T) {
	pair := startPairedTunnelOn(t, 9)
	for _, known := range []string{"the start", "a path change"} {
		from := netip.AddrPortFrom(netip.MustParseAddr("10.66.0.2"), uint16(pair.tunnel.bind.port.Load()))
		for range 3 {
			pair.system.Outbound <- udpPacket(t, from, pair.tunnel.bind.address, make([]byte, 64))
		}
		pair.expect(t, "a loop after "+known, 1, messageData)
		if !pair.tunnel.bind.looped.Load() || pair.tunnel.bind.boundIf.Load() != 9 {
			t.Fatalf("a loop after %s: the sockets were not opened for a pin", known)
		}
		pair.bind.reset()
		tunnelPathChanged(pair.handle, 9, false)
		pair.expect(t, "the path change after "+known, 1, messageData)
		if pair.tunnel.bind.looped.Load() {
			t.Fatal("the sockets stayed pinned")
		}
		pair.bind.reset()
	}
}

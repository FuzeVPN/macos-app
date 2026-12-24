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
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn/bindtest"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
)

// nextPacket waits for a packet of one side of a tunnel.
func nextPacket(t *testing.T, side <-chan []byte) []byte {
	t.Helper()
	select {
	case packet := <-side:
		return packet
	case <-time.After(5 * time.Second):
		t.Fatal("no packet came")
		return nil
	}
}

func withHeadroom(packets ...[]byte) [][]byte {
	buffers := make([][]byte, len(packets))
	for index, packet := range packets {
		buffers[index] = append(make([]byte, tapReadOffset), packet...)
	}
	return buffers
}

func answerOf(t testing.TB, host string, address netip.Addr) []byte {
	t.Helper()
	return udpPacket(t, splitResolver, splitClient, pack(t, reply(typeA, host, recordA(host, address.String()))))
}

// The device's write path, an exclude gate: other packets pass in order, the
// answer of a covered name comes once its address is routed, and the
// engine's own questions still get their replies.
func TestTunnelWritePassesThroughTheGate(t *testing.T) {
	inner := newTestTUN()
	defer inner.Close()
	tapped := newTapTUN(inner)
	gate, err := newSplitGate(splitJSON(t, "exclude", nil))
	if err != nil {
		t.Fatal(err)
	}
	defer gate.close()
	gate.next(time.Millisecond)
	tapped.gate = gate
	other, covered := answerOf(t, "example.org", splitServer), answerOf(t, "www.example.com", splitServer)
	last := answerOf(t, "example.net", splitServer)
	buffers := withHeadroom(other, covered, last)
	written := make(chan int, 1)
	go func() {
		count, _ := tapped.Write(buffers, tapReadOffset)
		written <- count
	}()
	if !bytes.Equal(nextPacket(t, inner.channel.Inbound), other) || !bytes.Equal(nextPacket(t, inner.channel.Inbound), last) {
		t.Fatal("the other answers did not pass in order")
	}
	if count := <-written; count != 3 {
		t.Fatalf("%d packets written", count)
	}
	for _, buffer := range buffers {
		clear(buffer) // the device uses its buffers again
	}
	if text, code := gate.next(time.Second); code != codeOK || text != splitServer.String() {
		t.Fatalf("batch %q (%d)", text, code)
	}
	go gate.done(splitRouted)
	if !bytes.Equal(nextPacket(t, inner.channel.Inbound), covered) {
		t.Fatal("unexpected packet after the route")
	}

	received := make(chan []byte, 1)
	query := pack(t, reply(typeA, "api.example.com"))
	query[2] &^= 0x80
	go func() {
		got, _ := tapped.tap.exchange(t.Context(), tapLocal, tapResolver, query)
		received <- got
	}()
	question := nextQuestion(t, tapped.tap)
	if _, err := tapped.Write(withHeadroom(answerFrom(t, question, nil)), tapReadOffset); err != nil {
		t.Fatal(err)
	}
	if got := <-received; len(got) != len(query) {
		t.Fatal("the engine lost the reply to its own question")
	}
}

// An include gate on both paths: a shortened answer, a refused packet and
// the translation leave the other packets of the same list alone.
func TestTunnelTranslatesThroughTheGate(t *testing.T) {
	inner := newTestTUN()
	defer inner.Close()
	tapped := newTapTUN(inner)
	gate := openMap(t)
	tapped.gate = gate
	hidden := udpPacket(t, splitResolver, splitClient, pack(t, reply(typeAAAA, "www.example.com", recordAAAA("www.example.com", "2001:db8::1"))))
	broken := udpPacket(t, splitResolver, splitClient, append(pack(t, reply(typeA, "www.example.com"))[:12], 0xff))
	other := answerOf(t, "example.org", splitServer)
	go tapped.Write(withHeadroom(other, hidden, broken, answerOf(t, "www.example.com", splitServer), other), tapReadOffset)
	if !bytes.Equal(nextPacket(t, inner.channel.Inbound), other) {
		t.Fatal("another answer was changed")
	}
	if got := nextPacket(t, inner.channel.Inbound); len(got) >= len(hidden) || len(readAnswer(t, got).Answers) != 0 {
		t.Fatal("the IPv6 address was delivered")
	}
	substitute := addressesOf(readAnswer(t, nextPacket(t, inner.channel.Inbound)))[0]
	if !splitPool.Contains(substitute) || !bytes.Equal(nextPacket(t, inner.channel.Inbound), other) {
		t.Fatal("unexpected answers")
	}
	buffers, sizes := [][]byte{make([]byte, 2048)}, make([]int, 1)
	for _, tc := range []struct {
		to   netip.Addr
		size int
	}{{substitute, 40}, {splitServer, 40}, {strayOf(gate, substitute), 0}} {
		go func() {
			inner.channel.Outbound <- tcpPacket(splitClient, netip.AddrPortFrom(tc.to, 443), 1, 2, nil)
		}()
		count, err := tapped.Read(buffers, sizes, tapReadOffset)
		if err != nil || count != 1 || sizes[0] != tc.size {
			t.Fatalf("%d packets of %d bytes, %v", count, sizes[0], err)
		}
		if tc.size == 0 {
			continue
		}
		if _, to := endpoints(t, buffers[0][tapReadOffset:][:sizes[0]]); to != splitServer {
			t.Fatalf("the packet went to %v", to)
		}
	}
}

func TestSplitGateHandles(t *testing.T) {
	t.Cleanup(stopAll)
	if code := splitOpen([]byte("{}")); code != codeInvalidConfig {
		t.Fatalf("an invalid configuration gave %d", code)
	}
	handle := splitOpen(splitJSON(t, "exclude", nil))
	if handle < 0 {
		t.Fatalf("open gave %d", handle)
	}
	if splitRoute(handle, "203.0.113.2") != codeOK || splitRoute(handle, "host") != codeInvalidConfig ||
		splitRoute(handle, "fe80::1%en0") != codeInvalidConfig {
		t.Fatal("unexpected results for a route")
	}
	splitNext(handle, time.Millisecond)
	covered := answerOf(t, "www.example.com", splitServer)
	if splitInbound(handle, bytes.Clone(covered)) != 0 || int(splitOutbound(handle, bytes.Clone(covered))) != len(covered) {
		t.Fatal("unexpected verdicts")
	}
	if packet, code := splitTake(handle); code != codeOK || packet != nil {
		t.Fatal("a packet came too early")
	}
	if text, code := splitNext(handle, time.Second); code != codeOK || text != splitServer.String() {
		t.Fatalf("batch %q (%d)", text, code)
	}
	if splitDone(handle, splitRouted) != codeOK {
		t.Fatal("the result was refused")
	}
	// The answer to take ends the wait for a batch.
	started := time.Now()
	if text, code := splitNext(handle, time.Minute); code != codeOK || text != "" || time.Since(started) > time.Second {
		t.Fatal("next did not tell about the answer")
	}
	if packet, code := splitTake(handle); code != codeOK || !bytes.Equal(packet, covered) {
		t.Fatal("the answer did not come back")
	}

	// A second gate takes the place of the first one.
	waiting := make(chan int32, 1)
	wait := func(handle int32) { _, code := splitNext(handle, time.Minute); waiting <- code }
	go wait(handle)
	time.Sleep(20 * time.Millisecond)
	second := splitOpen(splitJSON(t, "exclude", nil))
	if second <= handle || <-waiting != codeUnknownHandle {
		t.Fatal("the first gate was not closed")
	}
	splitClose(handle)
	if splitDone(second, splitRouted) != codeOK {
		t.Fatal("an old handle closed the gate")
	}
	go wait(second)
	time.Sleep(20 * time.Millisecond)
	splitClose(second)
	if <-waiting != codeUnknownHandle {
		t.Fatal("next survived the close")
	}
	if _, code := splitTake(second); code != codeUnknownHandle || splitInbound(second, covered) != codeUnknownHandle ||
		splitOutbound(second, covered) != codeUnknownHandle || splitDone(second, splitRouted) != codeUnknownHandle ||
		splitRoute(second, "203.0.113.2") != codeUnknownHandle {
		t.Fatal("a closed handle still answers")
	}

	third := splitOpen(splitJSON(t, "include", nil))
	if _, code := splitNext(third, time.Minute); code != codeInvalidConfig {
		t.Fatalf("an include gate has batches (%d)", code)
	}
	if n := splitInbound(third, covered); int(n) != len(covered) || !splitPool.Contains(addressesOf(readAnswer(t, covered))[0]) {
		t.Fatal("the answer was not rewritten in place")
	}
	stopAll()
	if splitInbound(third, covered) != codeUnknownHandle {
		t.Fatal("stopAll left the gate open")
	}
}

// The tunnel is built again after a wake or a drop: what an application still
// uses goes on leading to the same host, until the session or the settings
// change.
func TestSplitGateKeepsItsSubstitutes(t *testing.T) {
	t.Cleanup(stopAll)
	open := func(config []byte) *splitMap {
		t.Helper()
		if engine.split != nil {
			splitClose(engine.splitHandle)
		}
		if handle := splitOpen(config); handle < 0 || lookupSplit(handle) == nil {
			t.Fatalf("open gave %d", handle)
		}
		include, _ := engine.split.(*splitMap)
		return include
	}
	same := splitJSON(t, "include", nil)
	gate := open(same)
	gate.route(splitServer)
	server := netip.AddrPortFrom(splitServer, 443)
	direct := netip.MustParseAddrPort("10.66.0.2:50001")
	send(t, gate, tcpPacket(direct, server, 1, 2, nil))
	substitute := substituteOf(t, gate, "www.example.com", "203.0.113.1")
	remote := netip.AddrPortFrom(substitute, 443)
	reached := func(gate *splitMap) bool {
		sent := send(t, gate, tcpPacket(splitClient, remote, 5, 0x18, []byte("data")))
		if len(sent) == 0 {
			return false
		}
		if _, to := endpoints(t, sent); to != splitServer {
			t.Fatalf("a substitute leads to %v", to)
		}
		return true
	}
	for range 2 {
		gate = open(same)
		if !reached(gate) {
			t.Fatal("a connection still open lost its server")
		}
		if from, _ := endpoints(t, receive(t, gate, tcpPacket(server, splitClient, 9, 0x18, []byte("data")))); from != substitute {
			t.Fatalf("its server became %v", from)
		}
		if from, _ := endpoints(t, receive(t, gate, tcpPacket(server, direct, 9, 0x18, []byte("data")))); from != splitServer {
			t.Fatal("a direct connection is translated")
		}
		if len(gate.routed) != 0 {
			t.Fatal("the routes of the previous tunnel were kept")
		}
	}
	for index, between := range []func(){
		func() { open(splitJSON(t, "include", func(c *splitConfig) { c.Domains = []string{"example.net"} })) },
		func() { open(splitJSON(t, "exclude", nil)) },
		stopAll,
	} {
		between()
		if gate = open(same); reached(gate) {
			t.Fatalf("change %d kept the substitutes", index)
		}
		remote = netip.AddrPortFrom(substituteOf(t, gate, "www.example.com", "203.0.113.1"), 443)
	}
}

// Tunnels started as the extension starts them, against a real peer in
// memory. Two candidates share one gate, as when a first endpoint fails:
// the application reaches the subdomain through the tunnel only, by the
// same substitute. A tunnel that names no gate changes nothing.
func TestStartedTunnelTranslatesSubdomains(t *testing.T) {
	opened := useTestDevices(t, func(context.Context) bool { return false })
	fakeRelay(t, 1) // the in-memory endpoint is a loopback address
	var known netip.Addr
	var split int32
	for _, tc := range []struct{ gated, reopened bool }{{true, true}, {true, false}, {false, false}} {
		binds := bindtest.NewChannelBinds()
		newTunnelBind = func() conn.Bind { return binds[0] }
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
			"replace_allowed_ips=true", "allowed_ip=10.66.0.2/32", ""}, "\n")), device.NewLogger(device.LogLevelError, ""))
		if err != nil || peer.Up() != nil {
			t.Fatal("the peer did not start")
		}
		if tc.reopened {
			if split = splitOpen(splitJSON(t, "include", nil)); split < 0 {
				t.Fatalf("open gave %d", split)
			}
		}
		profile := strings.NewReplacer("198.51.100.7:51820", "127.0.0.1:1",
			fixturePeerKey, base64.StdEncoding.EncodeToString(private.PublicKey().Bytes())).Replace(wgFixture)
		if tc.gated {
			gated := func(handle int32) []byte {
				return fmt.Appendf(nil, `{"split":%d,%s`, handle, strings.TrimSpace(profile)[1:])
			}
			if code := tunnelStart(kindWireGuard, 3, gated(split+1), 0); code != codeInvalidConfig {
				t.Fatalf("a tunnel started without its gate: %d", code)
			}
			profile = string(gated(split))
		}
		handle := tunnelStart(kindWireGuard, 3, []byte(profile), 0)
		if handle < 0 {
			t.Fatalf("start gave %d", handle)
		}
		system := (<-opened).channel

		query := pack(t, reply(typeA, "www.example.com"))
		query[2] &^= 0x80
		question := udpPacket(t, splitClient, splitResolver, query)
		system.Outbound <- question
		if !bytes.Equal(nextPacket(t, server.Inbound), question) {
			t.Fatal("the question was changed")
		}
		server.Outbound <- answerOf(t, "www.example.com", splitServer)
		address := addressesOf(readAnswer(t, nextPacket(t, system.Inbound)))[0]
		if splitPool.Contains(address) != tc.gated || tc.gated && known.IsValid() && address != known {
			t.Fatalf("the system got %v", address)
		}
		known = address

		remote := netip.AddrPortFrom(address, 443)
		system.Outbound <- tcpPacket(splitClient, remote, 7, 2, nil)
		sent := nextPacket(t, server.Inbound)
		checkSums(t, sent)
		if _, to := endpoints(t, sent); to != splitServer {
			t.Fatalf("the packet reached %v", to)
		}
		server.Outbound <- tcpPacket(netip.AddrPortFrom(splitServer, 443), splitClient, 9, 0x12, nil)
		if got := nextPacket(t, system.Inbound); !bytes.Equal(got, tcpPacket(remote, splitClient, 9, 0x12, nil)) {
			t.Fatal("unexpected answer to the application")
		}
		tunnelStop(handle)
		peer.Close()
	}
}

// brokenGate panics on every packet that ends with 0.
type brokenGate struct{ splitGate }

func (brokenGate) read(packet []byte) int {
	last := int(packet[len(packet)-1])
	return len(packet) / last * last
}

func (g brokenGate) inbound(packet []byte, _ func([]byte)) int { return g.read(packet) }
func (g brokenGate) outbound(packet []byte) int                { return g.read(packet) }

// A panic of the gate costs the packet: the tunnel goes on, and so does the
// extension for a tunnel whose packets the engine does not carry.
func TestSplitGatePanicDropsThePacket(t *testing.T) {
	logs := recordLogs(t)
	gatePanicLog.last.Store(0)
	good, bad := make([]byte, ipv4HeaderLength), make([]byte, ipv4HeaderLength)
	good[0], good[ipv4HeaderLength-1], bad[0] = 0x45, 1, 0x45

	t.Cleanup(stopAll)
	engine.Lock()
	handle := registerLocked()
	engine.split, engine.splitHandle = brokenGate{&splitMap{}}, handle
	engine.Unlock()
	if splitInbound(handle, bad) != 0 || splitOutbound(handle, bad) != 0 ||
		splitInbound(handle, good) != ipv4HeaderLength || splitOutbound(handle, good) != ipv4HeaderLength {
		t.Fatal("a panic of the gate did not stop the packet, or stopped the next one")
	}

	device := newTestTUN()
	defer device.Close()
	tapped := newTapTUN(device)
	tapped.gate = brokenGate{}
	written := make(chan error, 1)
	go func() {
		_, err := tapped.Write([][]byte{append(make([]byte, 16), bad...), append(make([]byte, 16), good...)}, 16)
		written <- err
	}()
	if packet := <-device.channel.Inbound; !bytes.Equal(packet, good) {
		t.Fatalf("the system received %v", packet)
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		packet []byte
		want   int // 0: the device skips it
	}{{bad, 0}, {good, len(good)}} {
		go func() { device.channel.Outbound <- step.packet }()
		sizes := make([]int, 1)
		count, err := tapped.Read([][]byte{make([]byte, 64)}, sizes, 16)
		if count != 1 || err != nil || sizes[0] != step.want {
			t.Fatalf("the device read %d packets of %d bytes, %v", count, sizes[0], err)
		}
	}
	if codes := logs.all(); len(codes) != 1 || codes[0] != logSplitPanic {
		t.Fatalf("logged %v", codes)
	}
}

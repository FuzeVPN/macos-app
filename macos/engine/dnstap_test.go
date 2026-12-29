// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn/bindtest"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
	"golang.org/x/net/dns/dnsmessage"
)

var (
	tapLocal      = netip.MustParseAddr("10.66.0.2")
	tapResolver   = netip.MustParseAddr("10.64.0.1")
	tapLocal6     = netip.MustParseAddr("fd66::2")
	tapResolver6  = netip.MustParseAddr("fd00::1")
	tapReadOffset = 16
)

func dnsQuery(id uint16) []byte {
	query := make([]byte, 17)
	binary.BigEndian.PutUint16(query, id)
	query[2] = 0x01
	return query
}

// answerFrom replies to a question packet from the resolver side.
func answerFrom(t *testing.T, question []byte, edit func(source, destination *netip.AddrPort, payload []byte)) []byte {
	t.Helper()
	source, destination, payload, ok := parseUDPPacket(question)
	if !ok {
		t.Fatal("not a UDP question")
	}
	answer := bytes.Clone(payload)
	answer[2] |= 0x80
	from, to := destination, source
	if edit != nil {
		edit(&from, &to, answer)
	}
	packet, ok := buildUDPPacket(from, to, answer)
	if !ok {
		t.Fatal("cannot build the answer")
	}
	return packet
}

// nextQuestion waits for a queued question, as the device's read path
// would take it.
func nextQuestion(t *testing.T, tap *dnsTap) []byte {
	t.Helper()
	buffers, sizes := [][]byte{make([]byte, 1500)}, []int{0}
	var question []byte
	eventually(t, "a queued question", func() bool {
		if tap.next(buffers, sizes, tapReadOffset) == 1 {
			question = bytes.Clone(buffers[0][tapReadOffset : tapReadOffset+sizes[0]])
		}
		return question != nil
	})
	return question
}

func TestTapExchangeTakesOnlyTheReply(t *testing.T) {
	tap := newDNSTap(nil)
	done := make(chan []byte, 1)
	go func() {
		reply, _ := tap.exchange(t.Context(), tapLocal, tapResolver, dnsQuery(0x1234))
		done <- reply
	}()
	question := nextQuestion(t, tap)
	source, destination, payload, ok := parseUDPPacket(question)
	if !ok || source.Addr() != tapLocal || source.Port() < tapFirstPort || source.Port() >= tapFirstPort+tapPortCount ||
		destination != netip.AddrPortFrom(tapResolver, dnsPort) || !bytes.Equal(payload, dnsQuery(0x1234)) {
		t.Fatalf("unexpected question %v -> %v", source, destination)
	}
	for name, edit := range map[string]func(source, destination *netip.AddrPort, payload []byte){
		"other ID":       func(_, _ *netip.AddrPort, p []byte) { p[1]++ },
		"other port":     func(_, d *netip.AddrPort, _ []byte) { *d = netip.AddrPortFrom(d.Addr(), d.Port()+1) },
		"other address":  func(_, d *netip.AddrPort, _ []byte) { *d = netip.MustParseAddrPort("10.66.0.3:40000") },
		"other resolver": func(s, _ *netip.AddrPort, _ []byte) { *s = netip.MustParseAddrPort("10.64.0.9:53") },
		"not port 53":    func(s, _ *netip.AddrPort, _ []byte) { *s = netip.AddrPortFrom(s.Addr(), 54) },
	} {
		if tap.offer(answerFrom(t, question, edit)) {
			t.Fatalf("%s taken", name)
		}
	}
	if tap.offer(question[:len(question)-6]) {
		t.Fatal("a truncated packet was taken")
	}
	reply := answerFrom(t, question, nil)
	if !tap.offer(reply) {
		t.Fatal("the reply was not taken")
	}
	select {
	case got := <-done:
		if len(got) != 17 || got[2]&0x80 == 0 {
			t.Fatalf("unexpected reply % x", got)
		}
	case <-time.After(time.Second):
		t.Fatal("the reply was not delivered")
	}
	if tap.offer(reply) || tap.pending.Load() != 0 {
		t.Fatal("a second copy of the reply was taken")
	}
}

func TestTapBoundsAndClose(t *testing.T) {
	tap := newDNSTap(nil)
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := tap.exchange(ctx, tapLocal, tapResolver, dnsQuery(1)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if tap.pending.Load() != 0 || tap.queued.Load() != 0 {
		t.Fatal("an expired question is still pending")
	}
	tap = newDNSTap(nil)
	for name, query := range map[string][]byte{
		"short": make([]byte, 11), "long": make([]byte, tapMaxQuery+1),
	} {
		if _, err := tap.exchange(t.Context(), tapLocal, tapResolver, query); !errors.Is(err, errTapInvalid) {
			t.Fatalf("%s question accepted", name)
		}
	}
	if _, err := tap.exchange(t.Context(), tapLocal, tapResolver6, dnsQuery(1)); !errors.Is(err, errTapInvalid) {
		t.Fatal("mixed families accepted")
	}
	canceled, stop := context.WithCancel(t.Context())
	stop()
	if _, err := tap.exchange(canceled, tapLocal, tapResolver, dnsQuery(1)); !errors.Is(err, context.Canceled) ||
		tap.queued.Load() != 0 {
		t.Fatal("a cancelled question was queued")
	}
	var wg sync.WaitGroup
	errs := make(chan error, tapMaxPending)
	for i := range tapMaxPending {
		wg.Go(func() {
			_, err := tap.exchange(context.Background(), tapLocal, tapResolver, dnsQuery(uint16(i)))
			errs <- err
		})
	}
	eventually(t, "a full tap", func() bool { return tap.pending.Load() == tapMaxPending })
	if _, err := tap.exchange(t.Context(), tapLocal, tapResolver, dnsQuery(9999)); !errors.Is(err, errTapBusy) {
		t.Fatal("a full tap accepted a question")
	}
	tap.close()
	wg.Wait()
	close(errs)
	for err := range errs {
		if !errors.Is(err, errTapClosed) {
			t.Fatal("close did not release a question")
		}
	}
	if _, err := tap.exchange(t.Context(), tapLocal, tapResolver, dnsQuery(1)); !errors.Is(err, errTapClosed) {
		t.Fatal("a closed tap accepted a question")
	}
	if tap.queued.Load() != 0 || tap.pending.Load() != 0 {
		t.Fatal("close left questions behind")
	}
}

func TestTapExpiresAnUnreadQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tap := newDNSTap(nil)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		for i := range tapMaxQueued {
			go func() {
				if _, err := tap.exchange(ctx, tapLocal, tapResolver, dnsQuery(uint16(i))); !errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("unread question: %v", err)
				}
			}()
		}
		synctest.Wait()
		if tap.queued.Load() != tapMaxQueued {
			t.Fatal("the reader did not have a full queue")
		}
		<-ctx.Done()
		synctest.Wait()
		if tap.pending.Load() != 0 || tap.queued.Load() != 0 {
			t.Fatal("expired questions still take up capacity")
		}
		done := make(chan error, 1)
		go func() {
			_, err := tap.exchange(t.Context(), tapLocal, tapResolver, dnsQuery(999))
			done <- err
		}()
		packet := nextQuestion(t, tap)
		_, _, payload, ok := parseUDPPacket(packet)
		if !ok || !bytes.Equal(payload, dnsQuery(999)) || tap.queued.Load() != 0 {
			t.Fatal("an expired packet survived the pause")
		}
		if !tap.offer(answerFrom(t, packet, nil)) || <-done != nil {
			t.Fatal("the new question failed")
		}
	})
}

// A question wakes an idle read; the interruption itself never reaches
// the device, and system packets still flow afterwards.
func TestTapTUNReadServesQuestionsFirst(t *testing.T) {
	inner := newTestTUN()
	t.Cleanup(func() { inner.Close() })
	tapped := newTapTUN(inner)
	type result struct {
		packet []byte
		err    error
	}
	read := func() <-chan result {
		done := make(chan result, 1)
		go func() {
			buffers, sizes := [][]byte{make([]byte, 1500)}, []int{0}
			count, err := tapped.Read(buffers, sizes, tapReadOffset)
			if count != 1 {
				done <- result{err: err}
				return
			}
			done <- result{packet: bytes.Clone(buffers[0][tapReadOffset : tapReadOffset+sizes[0]]), err: err}
		}()
		return done
	}
	wait := func(done <-chan result) result {
		t.Helper()
		select {
		case got := <-done:
			return got
		case <-time.After(2 * time.Second):
			t.Fatal("the read did not return")
		}
		return result{}
	}

	idle := read()
	select {
	case got := <-idle:
		t.Fatalf("an idle read returned %+v", got)
	case <-time.After(50 * time.Millisecond):
	}
	exchanged := make(chan error, 1)
	go func() {
		_, err := tapped.tap.exchange(t.Context(), tapLocal, tapResolver, dnsQuery(0x2222))
		exchanged <- err
	}()
	question := wait(idle)
	if question.err != nil || question.packet == nil {
		t.Fatalf("the question was not read: %v", question.err)
	}
	if _, _, payload, ok := parseUDPPacket(question.packet); !ok || !bytes.Equal(payload, dnsQuery(0x2222)) {
		t.Fatal("the read returned something else than the question")
	}

	system := []byte{0x45, 0, 0, 20}
	next := read()
	inner.channel.Outbound <- system
	if got := wait(next); got.err != nil || !bytes.Equal(got.packet, system) {
		t.Fatalf("a system packet was lost after the wake: %+v", got)
	}

	frame := append(make([]byte, tapReadOffset), answerFrom(t, question.packet, nil)...)
	if count, err := tapped.Write([][]byte{frame}, tapReadOffset); count != 1 || err != nil {
		t.Fatalf("write returned %d, %v", count, err)
	}
	select {
	case err := <-exchanged:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the reply did not reach the question")
	}
	select {
	case packet := <-inner.channel.Inbound:
		t.Fatalf("the reply reached the utun: % x", packet)
	case <-time.After(100 * time.Millisecond):
	}
}

// Replies are removed from a batch; the other packets keep their order.
func TestTapTUNWriteFiltersTheBatch(t *testing.T) {
	inner := newTestTUN()
	t.Cleanup(func() { inner.Close() })
	tapped := newTapTUN(inner)
	frame := func(packet []byte) []byte { return append(make([]byte, tapReadOffset), packet...) }
	// Outside the questions' source ports.
	first, _ := buildUDPPacket(netip.MustParseAddrPort("10.64.0.1:53"), netip.MustParseAddrPort("10.66.0.2:50000"), dnsQuery(7))
	second, _ := buildUDPPacket(netip.MustParseAddrPort("10.64.0.1:53"), netip.MustParseAddrPort("10.66.0.2:50001"), dnsQuery(8))

	exchanged := make(chan []byte, 1)
	go func() {
		reply, _ := tapped.tap.exchange(t.Context(), tapLocal, tapResolver, dnsQuery(0x3333))
		exchanged <- reply
	}()
	question := nextQuestion(t, tapped.tap)
	written := make(chan int, 1)
	go func() {
		count, _ := tapped.Write([][]byte{frame(first), frame(answerFrom(t, question, nil)), frame(second)}, tapReadOffset)
		written <- count
	}()
	for _, want := range [][]byte{first, second} {
		select {
		case got := <-inner.channel.Inbound:
			if !bytes.Equal(got, want) {
				t.Fatalf("unexpected packet % x", got)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("an unrelated packet did not reach the utun")
		}
	}
	select {
	case count := <-written:
		if count != 3 {
			t.Fatalf("write reported %d packets", count)
		}
		if got := tapped.receivedIP.Load(); got != 3 {
			t.Fatalf("counted %d of 3 received packets", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the write did not return")
	}
	select {
	case reply := <-exchanged:
		if len(reply) != 17 {
			t.Fatal("the reply was not delivered")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the reply was not delivered")
	}
	select {
	case packet := <-inner.channel.Inbound:
		t.Fatalf("the reply reached the utun: % x", packet)
	case <-time.After(100 * time.Millisecond):
	}
}

// silentTUN neither interrupts its reads nor has a file.
type silentTUN struct{ tun.Device }

func (silentTUN) File() *os.File { return nil }

func TestTapWakeFailureIsLoggedOnce(t *testing.T) {
	logs := recordLogs(t)
	tapped := newTapTUN(silentTUN{tuntest.NewChannelTUN().TUN()})
	for range 2 {
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
		_, err := tapped.tap.exchange(ctx, tapLocal, tapResolver, dnsQuery(1))
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
	}
	count := 0
	for _, code := range logs.all() {
		if code == logTapWakeFailed {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("tap_wake_failed logged %d times", count)
	}
}

// devicePair connects a client device behind tapTUN to a server device in
// memory, with real WireGuard or AmneziaWG cryptography. The server answers
// every DNS question it receives.
type devicePair struct {
	client       *device.Device
	clientTUN    *testTUN
	tapped       *tapTUN
	serverTUN    *tuntest.ChannelTUN
	serverPublic string
	questions    chan []byte
}

// AmneziaWG v3.1 settings shared by both sides.
var amneziaPairSettings = []string{
	"s1=16", "s2=16", "s3=16", "s4=16", "h1=1234567", "h2=2345678", "h3=3456789", "h4=4567890",
	"header_protection_key=0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
	"random_trailers=1", "disable_cookies=0",
}

var pairKinds = []struct {
	name  string
	extra []string
}{{"WireGuard", nil}, {"AmneziaWG", amneziaPairSettings}}

func newDevicePair(t *testing.T, extra []string, answer func(question []byte) []byte) *devicePair {
	t.Helper()
	key := func() (string, string) {
		private, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(private.Bytes()), hex.EncodeToString(private.PublicKey().Bytes())
	}
	uapi := func(privateKey string, lines ...string) []byte {
		all := append(append([]string{"private_key=" + privateKey}, extra...), lines...)
		return []byte(strings.Join(append(all, ""), "\n"))
	}
	clientPrivate, clientPublic := key()
	serverPrivate, serverPublic := key()
	binds := bindtest.NewChannelBinds()
	logger := device.NewLogger(device.LogLevelError, "")

	// Built as the engine builds its own device, so that the read offset
	// includes S4 on both sides.
	serverTUN := tuntest.NewChannelTUN()
	server, err := newConfiguredDevice(serverTUN.TUN(), binds[1], uapi(serverPrivate,
		"replace_peers=true", "public_key="+clientPublic, "endpoint=127.0.0.1:2",
		"replace_allowed_ips=true", "allowed_ip=10.66.0.2/32", "allowed_ip=fd66::2/128"), logger)
	t.Cleanup(server.Close)
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Up(); err != nil {
		t.Fatal(err)
	}

	pair := &devicePair{clientTUN: newTestTUN(), serverTUN: serverTUN, serverPublic: serverPublic,
		questions: make(chan []byte, 16)}
	pair.tapped = newTapTUN(pair.clientTUN)
	client, err := newConfiguredDevice(pair.tapped, binds[0], uapi(clientPrivate,
		"replace_peers=true", "public_key="+serverPublic, "endpoint=127.0.0.1:1",
		"persistent_keepalive_interval=0", "replace_allowed_ips=true", "allowed_ip=0.0.0.0/0", "allowed_ip=::/0"), logger)
	pair.client = client
	t.Cleanup(func() { pair.tapped.tap.close(); client.Close() })
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Up(); err != nil {
		t.Fatal(err)
	}
	go func() {
		for packet := range serverTUN.Inbound {
			_, destination, _, ok := parseUDPPacket(packet)
			if !ok || destination.Port() != dnsPort {
				continue
			}
			select {
			case pair.questions <- packet:
			default:
			}
			if reply := answer(packet); reply != nil {
				serverTUN.Outbound <- reply
			}
		}
	}()
	return pair
}

func (p *devicePair) stats(t *testing.T) peerStats {
	t.Helper()
	stats := peerStats{key: p.serverPublic}
	if p.client.IpcGetOperation(&stats) != nil {
		t.Fatal("no statistics")
	}
	return stats
}

// expectNothingOnTheUtun fails when a packet reaches the client's utun
// within a short wait.
func (p *devicePair) expectNothingOnTheUtun(t *testing.T, what string) {
	t.Helper()
	select {
	case packet := <-p.clientTUN.channel.Inbound:
		t.Fatalf("%s reached the utun: % x", what, packet)
	case <-time.After(200 * time.Millisecond):
	}
}

// resolverAnswer answers with an A record for the asked name.
func resolverAnswer(question []byte) []byte {
	source, destination, payload, _ := parseUDPPacket(question)
	var message dnsmessage.Message
	if message.Unpack(payload) != nil || len(message.Questions) != 1 {
		return nil
	}
	message.Response = true
	message.Answers = []dnsmessage.Resource{{
		Header: dnsmessage.ResourceHeader{Name: message.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 60},
		Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}},
	}}
	wire, err := message.Pack()
	if err != nil {
		return nil
	}
	reply, _ := buildUDPPacket(destination, source, wire)
	return reply
}

func TestTapEndToEndThroughRealDevices(t *testing.T) {
	for _, kind := range pairKinds {
		t.Run(kind.name, func(t *testing.T) {
			pair := newDevicePair(t, kind.extra, resolverAnswer)
			// The client utun stays idle: only the read interruption can
			// deliver the question to the device.
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			passed := false
			for !passed && ctx.Err() == nil {
				// The first question may wait for the handshake.
				passed = probeDNS(ctx, pair.tapped.tap, tapLocal, tapResolver)
			}
			if !passed {
				t.Fatal("the tunnel check did not pass through the devices")
			}
			pair.expectNothingOnTheUtun(t, "a reply")
			select {
			case question := <-pair.questions:
				if source, destination, _, _ := parseUDPPacket(question); source.Addr() != tapLocal ||
					destination != netip.AddrPortFrom(tapResolver, dnsPort) {
					t.Fatalf("question sent as %v -> %v", source, destination)
				}
			case <-time.After(time.Second):
				t.Fatal("the server saw no question")
			}

			// IPv6, through the same tap.
			query := dnsQuery(0x6666)
			query[5] = 1                            // one question:
			copy(query[12:], []byte{0, 0, 1, 0, 1}) // the root, A, IN
			reply, err := pair.tapped.tap.exchange(ctx, tapLocal6, tapResolver6, query)
			if err != nil || binary.BigEndian.Uint16(reply) != 0x6666 || reply[2]&0x80 == 0 {
				t.Fatalf("no IPv6 reply: %v", err)
			}

			// A packet that answers no pending question still reaches the
			// utun while another question waits.
			waiting, stop := context.WithCancel(ctx)
			defer stop()
			go func() { _, _ = pair.tapped.tap.exchange(waiting, tapLocal, tapResolver, dnsQuery(0x7777)) }()
			eventually(t, "a pending question", func() bool { return pair.tapped.tap.pending.Load() == 1 })
			other, _ := buildUDPPacket(netip.AddrPortFrom(tapResolver, dnsPort), netip.MustParseAddrPort("10.66.0.2:50000"),
				dnsQuery(0x7777))
			pair.serverTUN.Outbound <- other
			select {
			case packet := <-pair.clientTUN.channel.Inbound:
				if !bytes.Equal(packet, other) {
					t.Fatalf("unexpected packet % x", packet)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("an unrelated packet did not reach the utun")
			}
		})
	}
}

func TestSolicitStartsTheHandshakeAndReceivesTraffic(t *testing.T) {
	for _, kind := range pairKinds {
		t.Run(kind.name, func(t *testing.T) {
			pair := newDevicePair(t, kind.extra, func(question []byte) []byte { return answerFrom(t, question, nil) })
			addresses := []netip.Prefix{netip.MustParsePrefix("10.66.0.2/32")}
			resolvers := []netip.Addr{tapResolver, tapResolver6} // no IPv6 address: skipped
			eventually(t, "a handshake and received traffic", func() bool {
				solicit(pair.tapped.tap, addresses, resolvers)
				time.Sleep(50 * time.Millisecond)
				stats := pair.stats(t)
				return stats.complete() && stats.handshake != 0 && stats.received > 0
			})
			pair.expectNothingOnTheUtun(t, "a solicitation reply")
			for {
				select {
				case question := <-pair.questions:
					if source, _, _, _ := parseUDPPacket(question); source.Addr() != tapLocal {
						t.Fatalf("solicitation sent from %v", source)
					}
					continue
				case <-time.After(100 * time.Millisecond):
				}
				break
			}
		})
	}
}

// The length a server writes in an IPv6 header, plus 40 in 16 bits, leaves 0
// to 39 bytes of the packet: the utun would panic on the empty one.
func TestTunnelDropsPacketsCutShort(t *testing.T) {
	for _, kind := range pairKinds {
		t.Run(kind.name, func(t *testing.T) {
			pair := newDevicePair(t, kind.extra, resolverAnswer)
			header := make([]byte, ipv6HeaderLength)
			header[0], header[6], header[7] = 0x60, 59, 64
			copy(header[8:], tapResolver6.AsSlice())
			copy(header[24:], tapLocal6.AsSlice())
			for _, length := range []uint16{0xffd8, 0xffd9, 0xffff} {
				binary.BigEndian.PutUint16(header[4:], length)
				pair.serverTUN.Outbound <- bytes.Clone(header)
			}
			binary.BigEndian.PutUint16(header[4:], 0)
			pair.serverTUN.Outbound <- bytes.Clone(header)
			if got := nextPacket(t, pair.clientTUN.channel.Inbound); !bytes.Equal(got, header) {
				t.Fatalf("a packet of %d bytes reached the utun", len(got))
			}
			if got := pair.tapped.receivedIP.Load(); got != 1 {
				t.Fatalf("received %d packets with complete IP headers, want 1", got)
			}
		})
	}
}

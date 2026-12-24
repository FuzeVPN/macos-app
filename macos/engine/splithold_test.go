// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// holdRig is an exclude gate with what it delivered later.
type holdRig struct {
	*splitHold
	t         *testing.T
	mu        sync.Mutex
	delivered [][]byte
}

func openHold(t *testing.T) *holdRig {
	t.Helper()
	gate, err := newSplitGate(splitJSON(t, "exclude", nil))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gate.close)
	rig := &holdRig{splitHold: gate.(*splitHold), t: t}
	rig.batch()
	return rig
}

// offer passes the answer of one name in a buffer that is used again at
// once, as the device does, and reports whether it was kept.
func (r *holdRig) offer(host string, records ...dnsmessage.Resource) bool {
	r.t.Helper()
	return r.pass(udpPacket(r.t, splitResolver, splitClient, pack(r.t, reply(typeA, host, records...))))
}

// pass is offer for any packet.
func (r *holdRig) pass(packet []byte) bool {
	r.t.Helper()
	packet = bytes.Clone(packet)
	n := r.inbound(packet, func(later []byte) {
		r.mu.Lock()
		r.delivered = append(r.delivered, bytes.Clone(later))
		r.mu.Unlock()
	})
	clear(packet)
	if n != 0 && n != len(packet) {
		r.t.Fatal("an answer was changed")
	}
	return n == 0
}

// ask sends the question for the addresses of a name.
func (r *holdRig) ask(kind dnsmessage.Type, host string) {
	r.t.Helper()
	question := reply(kind, host)
	question.Response = false
	packet := udpPacket(r.t, splitClient, splitResolver, pack(r.t, question))
	if sent := bytes.Clone(packet); r.outbound(sent) != len(packet) || !bytes.Equal(sent, packet) {
		r.t.Fatal("a question was changed")
	}
}

func (r *holdRig) out() int {
	r.t.Helper()
	synctest.Wait()
	r.mu.Lock()
	defer r.mu.Unlock()
	count := len(r.delivered)
	for _, packet := range r.delivered {
		checkSums(r.t, packet)
	}
	r.delivered = nil
	return count
}

func (r *holdRig) batch(want ...string) {
	r.t.Helper()
	text, code := r.next(time.Second)
	got := strings.Fields(text)
	slices.Sort(got)
	slices.Sort(want)
	if code != codeOK || !slices.Equal(got, want) {
		r.t.Fatalf("batch %q (%d), want %q", got, code, want)
	}
}

func TestSplitHoldRoutesThenDelivers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rig := openHold(t)
		if rig.offer("example.org", recordA("example.org", "203.0.113.9")) {
			t.Fatal("another name was held")
		}
		// Its name server belongs to a listed domain.
		hosted := reply(typeA, "example.org", recordCNAME("example.org", "host.net"), recordA("host.net", "203.0.113.9"))
		hosted.Additionals = []dnsmessage.Resource{recordA("ns.example.com", "203.0.113.10")}
		if packet := udpPacket(t, splitResolver, splitClient, pack(t, hosted)); rig.inbound(packet, func([]byte) {}) != len(packet) ||
			rig.offer("host.net", recordA("host.net", "203.0.113.9")) {
			t.Fatal("a name served by a listed domain was held")
		}
		if !rig.offer("www.example.com", recordA("www.example.com", "203.0.113.1"), recordHTTPS("www.example.com", "edge.net")) ||
			!rig.offer("api.example.com", recordCNAME("api.example.com", "cdn.net"), recordAAAA("cdn.net", "2001:db8::1")) {
			t.Fatal("a subdomain was not held")
		}
		rig.batch("203.0.113.1", "203.0.113.3", "203.0.113.4", "2001:db8::3", "2001:db8::1")
		if rig.out() != 0 {
			t.Fatal("delivered before the routes")
		}
		// Shares an address with the batch, and brings another one.
		if !rig.offer("cdn.net", recordA("cdn.net", "203.0.113.1"), recordA("cdn.net", "203.0.113.7")) {
			t.Fatal("the target of an alias was not held")
		}
		rig.done(splitRouted)
		if rig.out() != 2 {
			t.Fatal("the answers were not delivered")
		}
		// Only what leads to an address makes an alias.
		beside := reply(typeA, "www.example.com", recordA("www.example.com", "203.0.113.1"))
		beside.Additionals = []dnsmessage.Resource{recordCNAME("host.example.com", "host.net")}
		rig.inbound(udpPacket(t, splitResolver, splitClient, pack(t, beside)), func([]byte) {})
		if rig.offer("host.net", recordA("host.net", "203.0.113.9")) {
			t.Fatal("the additional section made an alias")
		}
		rig.batch("203.0.113.7")
		rig.done(splitRouted)
		if rig.out() != 1 || rig.offer("www.example.com", recordA("www.example.com", "203.0.113.7")) {
			t.Fatal("a routed address was held")
		}
		rig.batch()
	})
}

// Whoever owns a name can make it lead to a listed domain: only the way from
// a listed domain to its addresses counts.
func TestSplitHoldFollowsAliasesForward(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rig := openHold(t)
		if rig.offer("x.attacker.net", recordHTTPS("x.attacker.net", "www.example.com")) {
			t.Fatal("the hints of another name were held")
		}
		// The addresses at the end of the chain belong to the listed domain.
		if !rig.offer("x.attacker.net", recordA("other.net", "198.51.100.65"), recordCNAME("x.attacker.net", "y.attacker.net"),
			recordCNAME("y.attacker.net", "www.example.com"), recordA("www.example.com", "203.0.113.1")) {
			t.Fatal("the addresses of a listed domain were not held")
		}
		rig.batch("203.0.113.1")
		rig.done(splitRouted)
		time.Sleep(48 * time.Hour)
		if rig.offer("y.attacker.net", recordA("y.attacker.net", "198.51.100.66")) || len(rig.names.aliases) != 0 {
			t.Fatal("a name that led to a listed domain is covered")
		}
		// The real aliases, in any order.
		if !rig.offer("www.example.com", recordA("edge.net", "203.0.113.5"), recordCNAME("mid.net", "edge.net"),
			recordCNAME("www.example.com", "mid.net")) || !rig.offer("mid.net", recordA("mid.net", "203.0.113.6")) ||
			!rig.offer("edge.net", recordA("edge.net", "203.0.113.7")) {
			t.Fatal("the target of an alias was not held")
		}
		rig.batch("203.0.113.5", "203.0.113.6", "203.0.113.7")
		rig.done(splitRouted)
		// One answer cannot exclude a whole network.
		many := make([]dnsmessage.Resource, 110)
		for index := range many {
			many[index] = recordA("many.example.com", fmt.Sprintf("198.18.0.%d", index))
		}
		rig.offer("many.example.com", many...)
		if text, _ := rig.next(time.Second); len(strings.Fields(text)) != 32 {
			t.Fatalf("one answer gave %d addresses", len(strings.Fields(text)))
		}
	})
}

// An answer too long for UDP comes over TCP: its last segment waits.
func TestSplitHoldOverTCP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rig := openHold(t)
		var records []dnsmessage.Resource
		var want []string
		for index := range 30 {
			want = append(want, fmt.Sprintf("203.0.113.%d", index+1))
			records = append(records, recordA("big.example.com", want[index]))
		}
		empty := reply(typeA, "big.example.com")
		empty.Truncated = true
		if rig.pass(udpPacket(t, splitResolver, splitClient, pack(t, empty))) {
			t.Fatal("an answer without an address was held")
		}
		stream := framed(pack(t, reply(typeA, "example.org", recordA("example.org", "203.0.113.200"))),
			pack(t, reply(typeA, "big.example.com", records...)))
		const start = 0xffffff01 // wraps
		segment := func(from, to int, flags byte) []byte {
			return tcpPacket(splitResolver, splitClient, start+uint32(from), flags, stream[from:to])
		}
		if rig.pass(tcpPacket(splitResolver, splitClient, start-1, 0x12, nil)) || rig.pass(segment(0, 1, 0x18)) ||
			rig.pass(segment(1, 400, 0x18)) || rig.pass(segment(1, 400, 0x18)) {
			t.Fatal("the start of the answer was held")
		}
		last := segment(400, len(stream), 0x18)
		if !rig.pass(last) || !rig.pass(last) {
			t.Fatal("the end of the answer was not held")
		}
		if rig.pass(tcpPacket(splitResolver, splitClient, start+uint32(len(stream)), 0x11, nil)) {
			t.Fatal("the end of the connection was held")
		}
		rig.batch(want...)
		rig.done(splitRouted)
		if rig.out() != 1 || rig.pass(last) {
			t.Fatal("the segment was not delivered once")
		}
		// What cannot be followed passes unread: no start, a gap, then its
		// continuation.
		other := netip.MustParseAddrPort("10.66.0.2:50124")
		answer := framed(pack(t, reply(typeA, "new.example.com", recordA("new.example.com", "203.0.113.201"))))
		for index, sequence := range []uint32{7, 0, 2, 1} {
			packet := tcpPacket(splitResolver, other, sequence, 0x18, answer)
			if index == 1 {
				packet = tcpPacket(splitResolver, other, sequence, 0x12, nil)
			}
			if rig.pass(packet) {
				t.Fatalf("segment %d was held", index)
			}
		}
		rig.batch()
	})
}

// The answers to both address questions of a lookup make one batch, even
// when one is late; one that never comes does not hold the other for long.
func TestSplitHoldWaitsForBothFamilies(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rig := openHold(t)
		for index, late := range []time.Duration{10, 150, 250} {
			host := fmt.Sprintf("h%d.example.com", index)
			first, second := fmt.Sprintf("203.0.113.%d", index+1), fmt.Sprintf("2001:db8::%d", index+1)
			rig.ask(typeA, host)
			rig.ask(typeAAAA, host)
			started := time.Now()
			rig.offer(host, recordA(host, first))
			go func() {
				time.Sleep(late * time.Millisecond)
				rig.pass(udpPacket(t, splitResolver, splitClient, pack(t, reply(typeAAAA, host, recordAAAA(host, second)))))
			}()
			rig.batch(first, second)
			if waited := time.Since(started); waited != max(late, 100)*time.Millisecond {
				t.Fatalf("the batch left after %v", waited)
			}
			rig.done(splitRouted)
			if rig.out() != 2 || rig.tokens != splitHoldBurst-1-index {
				t.Fatalf("%d batches left", rig.tokens)
			}
		}
		rig.ask(typeA, "last.example.com")
		rig.ask(typeAAAA, "last.example.com")
		started := time.Now()
		rig.offer("last.example.com", recordA("last.example.com", "203.0.113.9"))
		rig.batch("203.0.113.9")
		if waited := time.Since(started); waited != 300*time.Millisecond {
			t.Fatalf("the batch left after %v", waited)
		}
		// The table of the questions is bounded.
		for index := range splitMaxHeld * 2 {
			rig.ask(typeA, fmt.Sprintf("q%d.example.com", index))
		}
		if asked := len(rig.asked); asked > 256 {
			t.Fatalf("%d questions noted", asked)
		}
	})
}

func TestSplitHoldNeverLosesAnAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rig := openHold(t)
		record := recordA("www.example.com", "203.0.113.1")
		rig.offer("www.example.com", record)
		rig.batch("203.0.113.1")
		rig.done(splitFailed)
		if rig.out() != 1 || !rig.offer("www.example.com", record) {
			t.Fatal("after a failure, the answer is delivered and the next one asks again")
		}
		rig.batch("203.0.113.1")
		time.Sleep(splitHoldLimit)
		if rig.out() != 1 {
			t.Fatal("an answer waited too long")
		}
		rig.done(splitRouted)
		if rig.out() != 0 || rig.offer("www.example.com", record) {
			t.Fatal("a late route was lost")
		}
		// A batch left without a result.
		rig.offer("api.example.com", recordA("api.example.com", "203.0.113.2"))
		rig.batch("203.0.113.2")
		rig.next(0)
		if rig.out() != 1 {
			t.Fatal("an abandoned batch kept its answer")
		}
	})
}

// No route comes after the answers that asked for it: it would cut the
// connections they led to.
func TestSplitHoldRoutesNothingLate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rig := openHold(t)
		rig.offer("a.example.com", recordA("a.example.com", "203.0.113.1"))
		rig.batch("203.0.113.1")
		time.Sleep(200 * time.Millisecond)
		shared := recordA("b.example.com", "203.0.113.2")
		rig.offer("b.example.com", shared, recordA("b.example.com", "203.0.113.3"))
		time.Sleep(600 * time.Millisecond)
		rig.offer("c.example.com", shared)
		time.Sleep(500 * time.Millisecond) // slow settings
		if rig.out() != 2 {
			t.Fatal("an answer waited too long")
		}
		rig.done(splitRouted)
		rig.batch("203.0.113.2") // of the only answer still held
		rig.done(splitRouted)
		if rig.out() != 1 || rig.tokens != splitHoldBurst-2 {
			t.Fatalf("%d batches left", rig.tokens)
		}
		rig.offer("a.example.com", recordA("a.example.com", "203.0.113.4"))
		rig.batch("203.0.113.4")
		rig.offer("b.example.com", recordA("b.example.com", "203.0.113.3"))
		time.Sleep(splitHoldLimit + time.Millisecond)
		rig.done(splitRouted)
		rig.batch()
		if rig.out() != 2 || rig.tokens != splitHoldBurst-3 {
			t.Fatalf("a batch without an answer was spent, %d left", rig.tokens)
		}

		// Without a batch left, an answer still waits for the addresses on
		// their way.
		rig.offer("a.example.com", recordA("a.example.com", "203.0.113.5"))
		rig.batch("203.0.113.5")
		if !rig.offer("b.example.com", recordA("b.example.com", "203.0.113.6"), recordA("b.example.com", "203.0.113.5")) {
			t.Fatal("delivered before the route of one of its addresses")
		}
		rig.done(splitRouted)
		if rig.out() != 2 {
			t.Fatal("the answers were not delivered")
		}
		rig.batch()
	})
}

// Batches are spaced; an answer met meanwhile passes and queues nothing.
func TestSplitHoldSpacesTheBatches(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rig := openHold(t)
		next := 0
		offer := func() bool {
			next++
			host := fmt.Sprintf("h%d.example.com", next)
			return rig.offer(host, recordA(host, fmt.Sprintf("203.0.113.%d", next)))
		}
		apply := func(result int32) {
			t.Helper()
			if !offer() {
				t.Fatal("not held")
			}
			rig.batch(fmt.Sprintf("203.0.113.%d", next))
			rig.done(result)
			rig.out()
		}
		for range splitHoldBurst * 2 {
			apply(splitUnchanged) // changed no setting: does not count
		}
		for range splitHoldBurst {
			apply(splitRouted)
		}
		if offer() {
			t.Fatal("held without a batch")
		}
		rig.batch()
		time.Sleep(splitHoldEvery)
		apply(splitRouted)
		if offer() {
			t.Fatal("two batches at once")
		}
		time.Sleep(splitHoldEvery * splitHoldBurst * 2)
		for range splitHoldBurst {
			apply(splitRouted)
		}
		if offer() {
			t.Fatal("more batches than allowed")
		}
	})
}

// The provider routes a limited number of addresses: a new one takes the place
// of the one no answer has carried for the longest time, in the settings that
// route it.
func TestSplitHoldReplacesTheOldestRoutes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rig := openHold(t)
		address := func(index int) string { return fmt.Sprintf("198.18.%d.%d", index/256, index%256) }
		answer := func(index int) bool {
			return rig.offer("www.example.com", recordA("www.example.com", address(index)))
		}
		for index := range splitMaxRouted {
			rig.route(netip.MustParseAddr(address(index)))
			time.Sleep(time.Second)
		}
		if answer(0) || answer(2) {
			t.Fatal("a routed address was held")
		}
		// Without the settings that replace them, the routes stay.
		for _, result := range []int32{splitFailed, splitUnchanged} {
			fresh := splitMaxRouted + int(result)
			if !answer(fresh) {
				t.Fatal("a new address was not held")
			}
			rig.batch(address(fresh), "-"+address(1))
			if !answer(1) || answer(2) {
				t.Fatal("only an answer whose route may leave waits for the settings")
			}
			rig.done(result)
			if rig.out() != 2 || answer(1) {
				t.Fatal("a route that was not replaced is asked for again")
			}
			time.Sleep(time.Second)
			for index := range splitMaxRouted {
				if index != 1 {
					rig.known[netip.MustParseAddr(address(index))].seen = time.Now()
				}
			}
		}
		answer(3000)
		answer(3001)
		rig.batch(address(3000), address(3001), "-"+address(0), "-"+address(1))
		if !answer(0) || rig.out() != 0 {
			t.Fatal("an answer was delivered with a route about to leave")
		}
		for _, index := range []int{3000, 3001} {
			rig.route(netip.MustParseAddr(address(index)))
		}
		rig.done(splitRouted)
		if rig.out() != 3 || answer(3000) || answer(3001) || answer(2) {
			t.Fatal("a routed address was held")
		}
		if !answer(1) {
			t.Fatal("an address that lost its route is not asked for again")
		}
		rig.batch(address(1), "-"+address(3))
	})
}

// A long session with addresses that need no route forgets them.
func TestSplitHoldForgetsAddressesWithoutARoute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rig := openHold(t)
		rig.route(splitServer)
		for index := range splitMaxKnown + 2*splitMaxBatch {
			rig.offer("www.example.com", recordA("www.example.com", fmt.Sprintf("198.18.%d.%d", index/256, index%256)))
			if index%splitMaxBatch == splitMaxBatch-1 {
				rig.next(time.Second)
				rig.done(splitUnchanged)
				rig.out()
			}
		}
		if len(rig.known) > splitMaxKnown || !rig.known[splitServer].routed {
			t.Fatalf("%d addresses known", len(rig.known))
		}
	})
}

func TestSplitHoldLimits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rig := openHold(t)
		rig.route(splitServer)
		if rig.offer("www.example.com", recordA("www.example.com", "203.0.113.1")) {
			t.Fatal("an address the provider routes was held")
		}
		if rig.offer("local.example.com", recordA("local.example.com", "0.0.0.0"), recordA("local.example.com", "127.0.0.1")) {
			t.Fatal("an address without a route was held")
		}
		kept := 0
		for index := range splitMaxBatch + 20 {
			if rig.offer("many.example.com", recordA("many.example.com", fmt.Sprintf("198.18.%d.%d", index/256, index%256))) {
				kept++
			}
		}
		if kept != splitMaxBatch {
			t.Fatalf("%d answers kept", kept)
		}
		if text, _ := rig.next(time.Second); len(strings.Fields(text)) != splitMaxBatch {
			t.Fatal("unexpected batch")
		}
		rig.done(splitRouted)
		if rig.out() != kept {
			t.Fatal("answers were lost")
		}
		held := 0
		for range splitMaxHeld + 5 {
			if rig.offer("again.example.com", recordA("again.example.com", "203.0.113.50")) {
				held++
			}
		}
		if held != splitMaxHeld {
			t.Fatalf("%d answers held", held)
		}
		rig.close()
		if rig.out() != 0 || rig.offer("www.example.com", recordA("www.example.com", "203.0.113.51")) {
			t.Fatal("a closed gate still works")
		}
	})
}

// The longest batch fits in the buffer the header asks for.
func TestSplitHoldBatchCapacity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rig := openHold(t)
		long := func(index int) string {
			return fmt.Sprintf("2001:db8:1111:2222:3333:4444:5555:%x", 0x1000+index)
		}
		for index := range splitMaxRouted {
			rig.route(netip.MustParseAddr(long(index)))
		}
		for index := range splitMaxBatch {
			host := fmt.Sprintf("h%d.example.com", index)
			rig.pass(udpPacket(t, splitResolver, splitClient,
				pack(t, reply(typeAAAA, host, recordAAAA(host, long(splitMaxRouted+index))))))
		}
		text, _ := rig.next(time.Second)
		if len(strings.Fields(text)) != 2*splitMaxBatch || len(text) > splitBatchCapacity {
			t.Fatalf("a batch of %d bytes", len(text))
		}
		header, err := os.ReadFile("include/fuzeengine.h")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(header), fmt.Sprintf("(at least %d bytes)", splitBatchCapacity)) {
			t.Fatalf("the header does not ask for %d bytes", splitBatchCapacity)
		}
	})
}

// Before anybody sets the routes, and for what the gate does not read,
// everything passes; the names that hide the questions get no answer.
func TestSplitHoldPassesTheRest(t *testing.T) {
	gate, err := newSplitGate(splitJSON(t, "exclude", nil))
	if err != nil {
		t.Fatal(err)
	}
	covered := pack(t, reply(typeA, "www.example.com", recordA("www.example.com", "203.0.113.1")))
	packet := udpPacket(t, splitResolver, splitClient, covered)
	deliver := func([]byte) {}
	if gate.inbound(packet, deliver) != len(packet) {
		t.Fatal("held before anybody asked for a batch")
	}
	// Its aliases are remembered.
	alias := pack(t, reply(typeA, "www.example.com", recordCNAME("www.example.com", "cdn.net")))
	gate.inbound(udpPacket(t, splitResolver, splitClient, alias), deliver)
	go gate.next(time.Minute)
	defer gate.close()
	for range 100 {
		time.Sleep(time.Millisecond)
		gate.(*splitHold).mu.Lock()
		served := gate.(*splitHold).served
		gate.(*splitHold).mu.Unlock()
		if served {
			break
		}
	}
	for index, other := range [][]byte{
		udpPacket(t, splitResolver, splitClient, covered[:len(covered)-1]),
		tcpPacket(splitResolver, splitClient, 1, 0x18, framed(covered)),
		udpPacket(t, splitClient, splitResolver, covered),
	} {
		want := bytes.Clone(other)
		if n := gate.inbound(other, deliver); !bytes.Equal(other[:n], want) {
			t.Fatalf("packet %d was changed", index)
		}
		if n := gate.outbound(other); !bytes.Equal(other[:n], want) {
			t.Fatalf("packet %d was changed on its way to the tunnel", index)
		}
	}
	got := ask(t, gate, reply(dnsmessage.TypeSVCB, "_dns.resolver.arpa", recordHTTPS("_dns.resolver.arpa", "dns.vpn.net")))
	if got == nil || len(got.Answers) != 0 {
		t.Fatal("the encrypted resolver was announced")
	}
	if gate.inbound(packet, deliver) != 0 || gate.inbound(answerOf(t, "cdn.net", netip.MustParseAddr("203.0.113.2")), deliver) != 0 {
		t.Fatal("not held")
	}
}

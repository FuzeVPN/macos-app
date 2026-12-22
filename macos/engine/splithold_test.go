// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"fmt"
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
	packet := udpPacket(r.t, splitResolver, splitClient, pack(r.t, reply(typeA, host, records...)))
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
		if text, _ := rig.next(time.Second); len(strings.Fields(text)) != splitMaxBatch || len(text) > splitBatchCapacity {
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
		if !bytes.Equal(other[:gate.inbound(other, deliver)], bytes.Clone(other)) {
			t.Fatalf("packet %d was kept", index)
		}
		if gate.outbound(other) != len(other) {
			t.Fatal("a packet to the tunnel was kept")
		}
	}
	got := ask(t, gate, reply(dnsmessage.TypeSVCB, "_dns.resolver.arpa", recordHTTPS("_dns.resolver.arpa", "dns.vpn.net")))
	if got == nil || len(got.Answers) != 0 {
		t.Fatal("the encrypted resolver was announced")
	}
	if gate.inbound(packet, deliver) != 0 {
		t.Fatal("not held")
	}
}

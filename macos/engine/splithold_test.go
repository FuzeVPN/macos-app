// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"encoding/binary"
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

func splitAliasRecord(kind uint16, owner, target string, ttl uint32) dnsmessage.Resource {
	record := recordCNAME(owner, target)
	service := dnsmessage.SVCBResource{Priority: 1, Target: name(target)}
	switch kind {
	case dnsTypeHTTPS:
		record = resource(owner, &dnsmessage.HTTPSResource{SVCBResource: service})
	case dnsTypeSVCB:
		record = resource(owner, &service)
	}
	record.Header.TTL = ttl
	return record
}

// The DNS cache of macOS uses an alias for longer than its TTL, and asks for
// the target by itself meanwhile. A new address must still get its route.
func TestSplitHoldAliasLastsAsInTheSystemCache(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const owner, target = "www.example.com", "cdn.net"
		for _, tc := range []struct {
			ttl  uint32
			kept time.Duration
		}{{1, 15 * time.Second}, {10, 15 * time.Second}, {60, 77 * time.Second}, {300, 377 * time.Second}} {
			rig := openHold(t)
			rig.offer(owner, splitAliasRecord(dnsTypeCNAME, owner, target, tc.ttl), recordA(target, "203.0.113.1"))
			rig.batch("203.0.113.1")
			rig.done(splitRouted)
			time.Sleep(tc.kept - splitHoldSettle - time.Nanosecond)
			if !rig.offer(target, recordA(target, "203.0.113.2")) {
				t.Errorf("TTL %d: the target was forgotten before %v", tc.ttl, tc.kept)
			}
			time.Sleep(time.Nanosecond)
			if rig.offer(target, recordA(target, "203.0.113.3")) || rig.names.count != 0 {
				t.Errorf("TTL %d: the target was still covered after %v", tc.ttl, tc.kept)
			}
		}
	})
}

func TestSplitHoldAliasSleepAndClockCorrection(t *testing.T) {
	const owner, target, ip = "www.example.com", "old.net", "203.0.113.31"
	const kept = 39500 * time.Millisecond // for a TTL of 30 seconds
	for _, kind := range []uint16{dnsTypeCNAME, dnsTypeSVCB, dnsTypeHTTPS} {
		for _, tc := range []struct {
			name        string
			awake, wall time.Duration
			valid       bool
		}{
			{"short sleep", 0, kept - time.Nanosecond, true},
			{"sleep until expiry", 0, kept, false},
			{"long sleep", 0, time.Hour, false},
			{"correction before expiry", kept - time.Nanosecond, -time.Hour, true},
			{"correction at expiry", kept, -time.Hour, false},
		} {
			for _, transport := range []string{"UDP", "TCP"} {
				t.Run(fmt.Sprintf("%d/%s/%s", kind, tc.name, transport), func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						rig := openHold(t)
						now := splitAliasNow()
						rig.aliasNow = func() splitAliasTime { return now }
						rig.offer(owner, splitAliasRecord(kind, owner, target, 30))
						if !rig.names.covers(target) {
							t.Fatal("alias was not learned")
						}
						now.awake = now.awake.Add(tc.awake)
						now.wall = now.wall.Add(tc.wall)
						answer := recordA(target, ip)
						var held bool
						if transport == "UDP" {
							rig.ask(typeA, target)
							if (len(rig.asked) != 0) != tc.valid {
								t.Fatal("lookup paired with the wrong alias state")
							}
							held = rig.offer(target, answer)
						} else {
							// Expiry must also work without observing the question.
							rig.pass(tcpPacket(splitResolver, splitClient, 0, tcpSYN, nil))
							wire := framed(pack(t, reply(typeA, target, answer)))
							held = rig.pass(tcpPacket(splitResolver, splitClient, 1, 0x18, wire))
						}
						if held != tc.valid || rig.names.covers(target) != tc.valid {
							t.Fatalf("new address held=%t, want %t", held, tc.valid)
						}
						if tc.valid {
							rig.batch(ip)
							rig.done(splitRouted)
						} else {
							rig.batch()
						}
					})
				})
			}
		}
	}
}

func TestSplitHoldAliasClocksCanExpireDifferentLinksFirst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, sleep := range []bool{false, true} {
			rig := openHold(t)
			now := splitAliasNow()
			rig.aliasNow = func() splitAliasTime { return now }
			rig.offer("a.example.com", splitAliasRecord(dnsTypeCNAME, "a.example.com", "a.net", 30))
			now.wall = now.wall.Add(-time.Hour)
			rig.offer("b.example.com", splitAliasRecord(dnsTypeCNAME, "b.example.com", "b.net", 60))
			if sleep {
				now.wall = now.wall.Add(77 * time.Second)
			} else {
				now.awake = now.awake.Add(39500 * time.Millisecond)
				now.wall = now.wall.Add(39500 * time.Millisecond)
			}
			rig.ask(typeA, "a.net")
			if rig.names.covers("a.net") != sleep || rig.names.covers("b.net") == sleep || rig.names.count != 1 {
				t.Fatalf("wrong first expiry after sleep=%t", sleep)
			}
			now.awake = now.awake.Add(time.Minute)
			rig.ask(typeA, "b.net")
			if rig.names.count != 0 {
				t.Fatal("remaining deadline was lost while pruning")
			}
		}
	})
}

func TestSplitHoldAliasRotationAndExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, kind := range []uint16{dnsTypeCNAME, dnsTypeHTTPS, dnsTypeSVCB} {
			rig := openHold(t)
			const owner = "www.example.com"
			link := func(target string, ttl uint32) dnsmessage.Resource {
				return splitAliasRecord(kind, owner, target, ttl)
			}
			rig.offer(owner, link("old.net", 2))
			if !rig.offer("old.net", recordA("old.net", "203.0.113.1")) {
				t.Fatalf("kind %d: fresh alias was missed", kind)
			}
			rig.batch("203.0.113.1")
			rig.done(splitRouted)
			time.Sleep(15*time.Second - splitHoldSettle)
			rig.ask(typeA, "old.net")
			if len(rig.asked) != 0 || len(rig.names.links) != 0 {
				t.Fatalf("kind %d: expired target still paired with a lookup", kind)
			}
			rig.offer(owner, link("new.net", 30))
			if rig.offer("old.net", recordA("old.net", "203.0.113.2")) ||
				!rig.offer("new.net", recordA("new.net", "203.0.113.3")) {
				t.Fatalf("kind %d: old or new target was misclassified", kind)
			}
			rig.batch("203.0.113.3")
			rig.done(splitRouted)
			// A replacement before expiry retires the previous target too.
			rig.offer(owner, link("latest.net", 1))
			if rig.offer("new.net", recordA("new.net", "203.0.113.4")) {
				t.Fatalf("kind %d: a replaced target was retained", kind)
			}
			time.Sleep(15 * time.Second)
			if rig.offer("latest.net", recordA("latest.net", "203.0.113.5")) || rig.names.count != 0 {
				t.Fatalf("kind %d: expiry depended on seeing a query", kind)
			}
			// A non-cacheable relation is usable only within this answer.
			if !rig.offer(owner, link("once.net", 0), recordA("once.net", "203.0.113.6")) ||
				rig.offer("once.net", recordA("once.net", "203.0.113.7")) {
				t.Fatalf("kind %d: wrong handling of TTL zero", kind)
			}
			rig.batch("203.0.113.6")
			rig.done(splitRouted)
		}
	})
}

func TestSplitHoldAliasExpiryRespectsIndependentPaths(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rig := openHold(t)
		alias := func(owner, target string, ttl uint32) dnsmessage.Resource {
			record := recordCNAME(owner, target)
			record.Header.TTL = ttl
			return record
		}
		// Different parents, a chain in reverse order, and a cycle with
		// no independent path to a listed domain. The TTLs of 12, 28, 36, 80
		// and 160 seconds keep a link for 17, 37, 47, 102 and 202.
		rig.offer("a.example.com", alias("shared.net", "edge.net", 160),
			alias("a.example.com", "shared.net", 12))
		rig.offer("b.example.com", alias("b.example.com", "shared.net", 28))
		rig.offer("c.example.com", alias("c.example.com", "x.net", 12),
			alias("x.net", "y.net", 80), alias("y.net", "x.net", 80))
		time.Sleep(17 * time.Second)
		if rig.offer("y.net", recordA("y.net", "203.0.113.1")) ||
			!rig.offer("edge.net", recordA("edge.net", "203.0.113.2")) || rig.names.count != 2 {
			t.Fatal("an unreachable cycle survived or a valid shared path was lost")
		}
		rig.batch("203.0.113.2")
		rig.done(splitRouted)
		rig.offer("b.example.com", alias("b.example.com", "shared.net", 36))
		time.Sleep(25 * time.Second)
		// Inserting an intermediate name into the remaining chain does
		// not disconnect a still valid descendant, even in reverse order.
		rig.offer("b.example.com", alias("via.net", "shared.net", 80),
			alias("b.example.com", "via.net", 12))
		if !rig.offer("edge.net", recordA("edge.net", "203.0.113.3")) {
			t.Fatal("refreshing a parent lost the still valid child")
		}
		rig.batch("203.0.113.3")
		rig.done(splitRouted)
		time.Sleep(17 * time.Second)
		if rig.offer("edge.net", recordA("edge.net", "203.0.113.4")) ||
			len(rig.names.aliases) != 0 || len(rig.names.links) != 0 {
			t.Fatal("the last parent's expiry did not release its descendants")
		}
	})
}

func TestSplitHoldAliasCapacityFreedAtExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rig := openHold(t)
		// Many owners can lead to just one target. Bound the number of
		// relationships as well as that of distinct targets.
		for start := 0; start < splitMaxAliases; start += 128 {
			records := make([]dnsmessage.Resource, 128)
			for index := range records {
				records[index] = recordCNAME(fmt.Sprintf("%d.example.com", start+index), "shared.net")
				records[index].Header.TTL = 1
			}
			rig.offer("example.com", records...)
		}
		link := recordCNAME("extra.example.com", "extra.net")
		rig.offer("extra.example.com", link)
		if rig.names.count != splitMaxAliases || len(rig.names.aliases) != 1 ||
			rig.offer("extra.net", recordA("extra.net", "203.0.113.1")) {
			t.Fatal("the relationship table grew beyond its limit")
		}
		time.Sleep(15 * time.Second)
		rig.offer("extra.example.com", link)
		if rig.names.count != 1 || len(rig.names.links) != 1 ||
			!rig.offer("extra.net", recordA("extra.net", "203.0.113.2")) {
			t.Fatal("expired links did not make room")
		}
		rig.batch("203.0.113.2")
		rig.done(splitRouted)
	})
}

func TestSplitHoldRejectsUnusableAliasRecords(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rig := openHold(t)
		const host = "a.example.com"
		link := recordCNAME(host, "edge.net")
		badTTL, otherClass := link, link
		badTTL.Header.TTL = 1 << 31
		otherClass.Header.Class = dnsmessage.ClassCHAOS
		rig.offer(host, badTTL)
		rig.offer(host, otherClass)
		badReply := reply(typeA, host, link, recordA("edge.net", "203.0.113.1"))
		badReply.RCode = dnsmessage.RCodeServerFailure
		if rig.pass(udpPacket(t, splitResolver, splitClient, pack(t, badReply))) {
			t.Fatal("a resolver failure caused a route")
		}
		for _, record := range []dnsmessage.Resource{link, recordHTTPS(host, "edge.net")} {
			wire := pack(t, reply(typeA, host, record))
			message, ok := readDNSMessage(wire)
			if !ok {
				t.Fatal("valid record rejected")
			}
			start := message.records[0].start
			clear(wire[start+8 : start+10]) // the target's bytes are outside RDATA
			rig.pass(udpPacket(t, splitResolver, splitClient, wire))
		}
		if rig.names.count != 0 || rig.offer("edge.net", recordA("edge.net", "203.0.113.2")) {
			t.Fatal("an unusable record established an alias")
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
		head := tcpPacket(splitResolver, splitClient, start-1, 0x12, nil)
		if rig.pass(head) || rig.pass(segment(0, 1, 0x18)) ||
			rig.pass(segment(1, 400, 0x18)) || rig.pass(segment(1, 400, 0x18)) {
			t.Fatal("the start of the answer was held")
		}
		last := segment(400, len(stream), 0x18)
		if !rig.pass(last) || rig.pass(head) || !rig.pass(last) {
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
		// Without the start of the connection, a normal answer passes
		// unread. A gap on a tracked stream must not end the tracking.
		other := netip.MustParseAddrPort("10.66.0.2:50124")
		answer := framed(pack(t, reply(typeA, "new.example.com", recordA("new.example.com", "203.0.113.201"))))
		if rig.pass(tcpPacket(splitResolver, other, 7, 0x18, answer)) {
			t.Fatal("an untracked answer was held")
		}
		rig.batch()
		tail := tcpPacket(splitResolver, other, 2, 0x18, answer[1:])
		if rig.pass(tcpPacket(splitResolver, other, 0, 0x12, nil)) || !rig.pass(tail) ||
			rig.pass(tcpPacket(splitResolver, other, 1, 0x18, answer[:1])) || !rig.pass(tail) {
			t.Fatal("the gap was passed or the retransmission missed the gate")
		}
		rig.batch("203.0.113.201")
		rig.done(splitRouted)
		if rig.out() != 1 {
			t.Fatal("the in-order retransmission was not delivered exactly once")
		}
	})
}

func TestSplitHoldFiltersDiscoveryOnBothTransports(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rig := openHold(t)
		ordinary := pack(t, reply(typeA, "other.net", recordA("other.net", "198.51.100.1")))
		covered := pack(t, reply(typeA, "a.example.com", recordA("a.example.com", "203.0.113.1")))
		var messages, filtered [][]byte
		for _, answer := range []*dnsmessage.Message{
			reply(dnsmessage.TypeSVCB, "_DNS.resolver.arpa", recordHTTPS("_dns.resolver.arpa", "edge.example.com")),
			reply(typeA, "use-application-dns.net", recordA("a.example.com", "203.0.113.2")),
		} {
			wire := pack(t, answer)
			messages = append(messages, wire)
			udp := udpPacket(t, splitResolver, splitClient, wire)
			udp = udp[:rig.inbound(udp, nil)]
			checkSums(t, udp)
			got := readAnswer(t, udp)
			if got == nil || got.AuthenticData || len(got.Answers) != 0 || !slices.Equal(got.Questions, answer.Questions) {
				t.Fatalf("unexpected discovery response: %v", got)
			}
			_, _, body, _ := parseUDPPacket(udp)
			padded := make([]byte, len(wire))
			copy(padded, body)
			filtered = append(filtered, padded)

			// A single frame keeps exactly the UDP reply with zero padding.
			rig.inbound(tcpPacket(splitResolver, splitClient, 0, tcpSYN, nil), nil)
			packet := tcpPacket(splitResolver, splitClient, 1, 0x18, framed(wire))
			replay := bytes.Clone(packet)
			n := rig.inbound(packet, nil)
			if !bytes.Equal(packet[:n], tcpPacket(splitResolver, splitClient, 1, 0x18, framed(padded))) {
				t.Fatal("TCP discovery response differs from UDP")
			}
			if size := rig.inbound(replay, nil); !bytes.Equal(replay[:size], packet[:n]) {
				t.Fatal("lost discovery response was not retransmitted in its filtered form")
			}
			// A complete frame can arrive on a stream opened before the gate.
			other := netip.MustParseAddrPort("10.66.0.2:50124")
			packet = tcpPacket(splitResolver, other, 30, 0x18, framed(wire, covered))
			n = rig.inbound(packet, rig.release)
			if !bytes.Equal(packet[:n], tcpPacket(splitResolver, other, 30, 0x18, framed(padded, covered))) {
				t.Fatal("untracked TCP discovery was announced or another frame was held")
			}
		}

		// In a sequence of frames, keep other messages and hold the whole
		// rewritten segment until the ordinary covered answer gets a route.
		rig.pass(tcpPacket(splitResolver, splitClient, 0, tcpSYN, nil))
		payload := framed(messages[0], ordinary, messages[1], covered)
		mixed := tcpPacket(splitResolver, splitClient, 1, 0x18, payload)
		if !rig.pass(mixed) || !rig.pass(mixed) {
			t.Fatal("the covered frame or its retransmission was not held")
		}
		rig.batch("203.0.113.1")
		rig.done(splitRouted)
		want := tcpPacket(splitResolver, splitClient, 1, 0x18, framed(filtered[0], ordinary, filtered[1], covered))
		if len(rig.delivered) != 1 || !bytes.Equal(rig.delivered[0], want) {
			t.Fatal("wrong frames, padding or checksum in the delivered packet")
		}
		if size := rig.inbound(mixed, rig.release); !bytes.Equal(mixed[:size], want) {
			t.Fatal("the route was applied but a retransmission did not recover the filtered segment")
		}

		// The two framing bytes alone leave the entire message editable.
		// After any message bytes were delivered the stream must reset.
		for i, message := range messages {
			stream := framed(message)
			for cut := 1; cut < len(stream); cut++ {
				rig.pass(tcpPacket(splitResolver, splitClient, 0, tcpSYN, nil))
				rig.pass(tcpPacket(splitResolver, splitClient, 1, 0x18, stream[:cut]))
				sequence := 1 + uint32(cut)
				for range 2 { // the reset itself can be lost
					last := tcpPacket(splitResolver, splitClient, sequence, 0x18, stream[cut:])
					n := rig.inbound(last, nil)
					if cut <= 2 {
						if !bytes.Equal(last[:n], tcpPacket(splitResolver, splitClient, sequence, 0x18, framed(filtered[i])[cut:])) {
							t.Fatalf("length prefix split at %d prevented rewriting", cut)
						}
						break
					}
					if !bytes.Equal(last[:n], tcpPacket(splitResolver, splitClient, sequence, tcpRST, nil)) {
						t.Fatalf("partially delivered discovery response was not reset at %d", cut)
					}
				}
			}
		}
	})
}

// A suffix that crosses the tunnel first must never be available for the
// system to complete the original discovery answer on receiving the prefix.
func TestSplitHoldReorderedDiscoveryAndRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rig := openHold(t)
		const host = "use-application-dns.net"
		stream := framed(pack(t, reply(typeA, host, recordA(host, "203.0.113.1"))))
		empty := reply(typeA, host)
		empty.AuthenticData = false
		filtered := bytes.Clone(stream)
		clear(filtered[2:])
		copy(filtered[2:], pack(t, empty))
		const start = 0xfffffff0 // exercise sequence wraparound
		var clientAck uint32
		open := func() {
			clientAck++
			rig.pass(tcpWithAck(splitResolver, splitClient, start-1, clientAck, 0x12, nil))
		}
		send := func(from, to int) []byte {
			packet := tcpPacket(splitResolver, splitClient, start+uint32(from), 0x18, stream[from:to])
			return packet[:rig.inbound(packet, rig.release)]
		}
		for cut := 1; cut < len(stream); cut++ {
			open()
			if suffix := send(cut, len(stream)); len(suffix) != 0 {
				t.Fatalf("the suffix passed before its prefix at %d", cut)
			}
			if prefix := send(0, cut); !bytes.Equal(prefix, tcpPacket(splitResolver, splitClient, start, 0x18, stream[:cut])) {
				t.Fatalf("lost prefix at %d", cut)
			}
			sequence := start + uint32(cut)
			want := tcpPacket(splitResolver, splitClient, sequence, tcpRST, nil)
			if cut <= 2 {
				want = tcpPacket(splitResolver, splitClient, sequence, 0x18, filtered[cut:])
			}
			if suffix := send(cut, len(stream)); !bytes.Equal(suffix, want) {
				t.Fatalf("the in-order suffix was not handled safely at %d", cut)
			}
			if cut > 2 {
				// If even the prefix was lost locally, repeating the reset
				// at the later sequence would leave the receiver waiting.
				if got := send(0, cut); !bytes.Equal(got, tcpPacket(splitResolver, splitClient, start, tcpRST, nil)) {
					t.Fatalf("a lost prefix could not recover at %d", cut)
				}
			}
		}
		// After a reset, reconnect. Lose the local write and request the
		// answer again in smaller segments. Their checksums must match too.
		open()
		for attempt := range 6 {
			if got := send(0, len(stream)); !bytes.Equal(got, tcpPacket(splitResolver, splitClient, start, 0x18, filtered)) {
				t.Fatalf("fresh connection lost the filtered response on attempt %d", attempt+1)
			}
		}
		for from := 0; from < len(stream); from += 7 {
			to := min(from+7, len(stream))
			want := tcpPacket(splitResolver, splitClient, start+uint32(from), 0x18, filtered[from:to])
			if got := send(from, to); !bytes.Equal(got, want) {
				t.Fatalf("loss of a rewritten packet stalled the stream at %d", from)
			}
		}
		// Subsequent lookups must still ask for a route.
		next := start + uint32(len(stream))
		covered := framed(pack(t, reply(typeA, "www.example.com", recordA("www.example.com", "203.0.113.8"))))
		if !rig.pass(tcpPacket(splitResolver, splitClient, next, 0x18, covered)) {
			t.Fatal("the following answer was not held")
		}
		rig.batch("203.0.113.8")
		rig.done(splitRouted)
		if rig.out() != 1 {
			t.Fatal("the following answer was not delivered")
		}
		// Once the history rolls over, fail explicitly instead of dropping
		// an old retransmission forever or passing its original addresses.
		next += uint32(len(covered))
		filler := framed(make([]byte, splitReplayBytes))
		if rig.pass(tcpPacket(splitResolver, splitClient, next, 0x18, filler)) {
			t.Fatal("unrelated data was held")
		}
		if got := send(0, len(stream)); !bytes.Equal(got, tcpPacket(splitResolver, splitClient, start, tcpRST, nil)) {
			t.Fatal("the evicted response did not trigger a reset at the requested byte")
		}
	})
}

func TestSplitHoldEvictedDiscoveryMustReconnect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rig := openHold(t)
		const host = "use-application-dns.net"
		stream := framed(pack(t, reply(typeA, host, recordA(host, "203.0.113.1"))))
		const cut = 2 + dnsHeaderLength
		open := func(client netip.AddrPort) {
			rig.pass(tcpPacket(splitResolver, client, 0, 0x12, nil))
		}
		open(splitClient)
		if rig.pass(tcpPacket(splitResolver, splitClient, 1, 0x18, stream[:cut])) {
			t.Fatal("the prefix was held")
		}
		for port := range splitMaxStreams {
			open(netip.AddrPortFrom(splitClient.Addr(), uint16(52000+port)))
		}
		checkReset := func() {
			t.Helper()
			last := tcpPacket(splitResolver, splitClient, 1+cut, 0x18, stream[cut:])
			want := tcpPacket(splitResolver, splitClient, 1+cut, tcpRST, nil)
			if n := rig.inbound(last, nil); !bytes.Equal(last[:n], want) {
				t.Fatal("an evicted stream could complete the discovery response or stalled")
			}
		}
		for range 4 {
			checkReset()
		}
		// A connection already open when the gate started can still pass
		// an ordinary answer, even while the stream table is full.
		other := netip.AddrPortFrom(splitClient.Addr(), 50124)
		ordinary := framed(pack(t, reply(typeA, "other.net", recordA("other.net", "203.0.113.2"))))
		if rig.pass(tcpPacket(splitResolver, other, 1, 0x18, ordinary)) {
			t.Fatal("a never-tracked stream was mistaken for an eviction")
		}
		for port := range splitMaxEvicted {
			open(netip.AddrPortFrom(splitClient.Addr(), uint16(53000+port)))
		}
		if len(rig.streams) != splitMaxStreams || rig.evicted != nil {
			t.Fatal("eviction tracking exceeded its limit")
		}
		checkReset()
		open(splitClient)
		fresh := tcpPacket(splitResolver, splitClient, 1, 0x18, stream)
		if n := rig.inbound(fresh, nil); n != len(fresh) || bytes.HasSuffix(fresh, stream) {
			t.Fatal("a new SYN did not restore discovery filtering")
		}
		checkSums(t, fresh)
	})
}

// A receiver expecting byte 52 can ignore a reset at 47.
// The retransmission beginning at 52 must get a reset at its own sequence.
func TestSplitHoldOverlapResetTracksRequestedSequence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rig := openHold(t)
		const host = "use-application-dns.net"
		discovery := framed(pack(t, reply(typeA, host, recordA(host, "203.0.113.1"))))
		const next uint32 = 52
		start := next - uint32(len(discovery))
		rig.pass(tcpPacket(splitResolver, splitClient, start-1, 0x12, nil))
		first := tcpPacket(splitResolver, splitClient, start, 0x18, discovery)
		if n := rig.inbound(first, rig.release); n != len(first) || bytes.HasSuffix(first, discovery) {
			t.Fatal("the first response was not filtered")
		}
		ack := tcpPacket(splitClient, splitResolver, 5, 0x10, nil)
		binary.BigEndian.PutUint32(ack[ipv4HeaderLength+8:], next)
		sealIPv4(ack)
		if rig.outbound(ack) != len(ack) {
			t.Fatal("the acknowledgment was dropped")
		}
		other := framed(pack(t, reply(typeA, "other.net", recordA("other.net", "203.0.113.2"))))
		for _, offset := range []uint32{5, 0} {
			sequence := next - offset
			payload := slices.Concat(discovery[len(discovery)-int(offset):], other)
			packet := tcpPacket(splitResolver, splitClient, sequence, 0x18, payload)
			if n := rig.inbound(packet, rig.release); !bytes.Equal(packet[:n], tcpPacket(splitResolver, splitClient, sequence, tcpRST, nil)) {
				t.Fatalf("the reset did not follow the requested byte %d", sequence)
			}
		}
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

// The provider filters a mixed batch: only its one new host route might
// take the place of an existing one. Both tables must agree after done.
func TestSplitHoldReplacesOnlyRoutesNeededForAMixedBatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, spare := range []int{0, 1} {
			rig := openHold(t)
			original := make([]netip.Addr, splitMaxRouted-spare)
			for index := range original {
				original[index] = netip.MustParseAddr(fmt.Sprintf("203.0.%d.%d", index/256, index%256))
				rig.route(original[index])
			}
			const host = "www.example.com"
			var records []dnsmessage.Resource
			for index := 1; index <= 31; index++ {
				records = append(records, recordA(host, fmt.Sprintf("198.51.100.%d", index)))
			}
			fresh := netip.MustParseAddr("203.0.113.1")
			if !rig.offer(host, append(records, recordA(host, fresh.String()))...) {
				t.Fatal("mixed batch was not held")
			}
			batch, code := rig.next(time.Second)
			lines := strings.Fields(batch)
			if code != codeOK || len(lines) != 64-spare || lines[32] != "-"+original[0].String() {
				t.Fatalf("unexpected replacement candidates: %q", batch)
			}
			if !rig.offer(host, recordA(host, original[1].String())) {
				t.Fatal("an answer for a possible replacement did not wait")
			}
			// The provider already covers 198.51.100.0/24.
			rig.route(fresh)
			rig.done(splitRouted)
			if rig.out() != 2 || !rig.known[fresh].routed {
				t.Fatal("the accepted route or a waiting answer was lost")
			}
			for index, address := range original {
				known := rig.known[address]
				if kept := known != nil && known.routed; kept != (index >= 1-spare) {
					t.Fatalf("wrong route %v with %d spare places", address, spare)
				}
			}
			for _, text := range lines[:31] {
				if known := rig.known[netip.MustParseAddr(text)]; known == nil || !known.settled || known.routed {
					t.Fatalf("wrong state for an address covered by a prefix: %s", text)
				}
			}
		}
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

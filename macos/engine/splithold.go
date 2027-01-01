// SPDX-License-Identifier: MPL-2.0

package main

import (
	"cmp"
	"encoding/binary"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// Exclude mode of the split-tunnel domains. The gate keeps the answer of a
// covered name while the provider excludes its addresses from the tunnel
// (next, done), then delivers it: the first connection already leaves
// outside the VPN. An address without a route stays in the VPN, so whatever
// goes wrong or takes too long, the answer is delivered.
//
// Every application of tunnel settings can reset connections in progress,
// also those of other applications: the answers of one lookup make one batch,
// and batches are spaced. An address met when none may leave is not queued,
// and one whose answers were all delivered no longer is: a later route would
// cut the connection opened meanwhile. The next answer carries it again.

const (
	splitHoldLimit   = time.Second            // longest wait of an answer
	splitHoldSettle  = 100 * time.Millisecond // for other lookups made at the same time
	splitHoldPair    = 300 * time.Millisecond // for the other address family of a lookup
	splitHoldBurst   = 4                      // batches in a row
	splitHoldEvery   = 5 * time.Minute        // then one every
	splitMaxBatch    = 128                    // addresses
	splitMaxHeld     = 256
	splitMaxReleased = 512 // answers waiting for take
	splitMaxAsked    = 256 // questions without an answer yet
	splitAskedLife   = 5 * time.Second
	splitMaxNext     = 5 * time.Second
	splitMaxKnown    = 4096 // addresses, before those that need no route are forgotten
	splitMaxEvicted  = 1024 // TCP keys, before all untracked streams must reconnect

	// Room for any batch, one address per line, and as many to replace.
	splitBatchCapacity = splitMaxBatch * (39 + 1 + 1 + 39 + 1)
)

// Results of a batch (fuze_split_done).
const (
	splitFailed    int32 = 0 // the routes are not in force
	splitRouted    int32 = 1 // the settings were applied
	splitUnchanged int32 = 2 // nothing had to be applied
)

// splitAddress is what the gate knows of an address of a covered name.
type splitAddress struct {
	settled bool      // routed, or no route needed; false: in waiting or batch
	routed  bool      // the provider told its route
	seen    time.Time // the last answer with it
}

type heldAnswer struct {
	packet  []byte
	deliver func(packet []byte)
	stream  *splitStream            // it came over TCP
	missing map[netip.Addr]struct{} // not routed yet, or about to lose their route
	timer   *time.Timer
}

// splitQuestion is a question for the addresses of a name.
type splitQuestion struct {
	name string
	kind uint16 // A or AAAA
}

type splitHold struct {
	resolvers []netip.Addr
	aliasNow  func() splitAliasTime

	mu       sync.Mutex
	names    splitNames
	closed   bool
	served   bool          // next was called: somebody sets the routes
	changed  chan struct{} // closed and replaced when next may return
	known    map[netip.Addr]*splitAddress
	waiting  []netip.Addr        // the batch being formed
	since    time.Time           // when it was opened
	lookups  map[string]struct{} // the names it answers
	batch    []netip.Addr        // handed to the provider, nil when none is
	replaced []netip.Addr        // candidates to make room, oldest first
	reported bool                // split_table_full was logged
	asked    map[splitQuestion]time.Time
	held     []*heldAnswer
	released [][]byte
	tokens   int                         // batches allowed now
	refill   time.Time                   // when the next one is added
	evicted  map[splitStreamKey]struct{} // nil once an untracked stream could be an eviction
	splitStreams
}

func newSplitHold(names splitNames, resolvers []netip.Addr) *splitHold {
	names.aliases = map[string]struct{}{}
	names.links = make(map[string]map[splitAlias]splitAliasTime)
	return &splitHold{resolvers: resolvers, names: names, aliasNow: splitAliasNow, changed: make(chan struct{}),
		known: map[netip.Addr]*splitAddress{}, lookups: map[string]struct{}{}, asked: map[splitQuestion]time.Time{},
		tokens: splitHoldBurst, evicted: map[splitStreamKey]struct{}{},
		splitStreams: splitStreams{streams: map[splitStreamKey]*splitStream{}}}
}

// outbound notes the questions for the addresses of a covered name: a batch
// waits for the answers to both.
func (h *splitHold) outbound(packet []byte) int {
	_, destination, wire, ok := parseUDPPacket(packet)
	if !ok || destination.Port() != dnsPort || !slices.Contains(h.resolvers, destination.Addr()) ||
		len(wire) < dnsHeaderLength || wire[2]&0xf8 != 0 { // not a standard query
		return len(packet)
	}
	name, end, ok := readDNSName(wire, dnsHeaderLength)
	if !ok || end+4 > len(wire) {
		return len(packet)
	}
	question := splitQuestion{name, binary.BigEndian.Uint16(wire[end:])}
	if question.kind != dnsTypeA && question.kind != dnsTypeAAAA {
		return len(packet)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.aliasNow()
	h.names.expire(now)
	if h.closed || !h.names.covers(name) {
		return len(packet)
	}
	if len(h.asked) >= splitMaxAsked {
		maps.DeleteFunc(h.asked, func(_ splitQuestion, at time.Time) bool { return now.awake.Sub(at) > splitAskedLife })
	}
	if len(h.asked) < splitMaxAsked {
		h.asked[question] = now.awake
	}
	return len(packet)
}

func (h *splitHold) route(address netip.Addr) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.known[address.Unmap()] = &splitAddress{settled: true, routed: true, seen: time.Now()}
	return true
}

// readHoldAnswer makes the discovery decision once per DNS message, before
// any address can enter a batch. TCP keeps the cleared tail for framing.
func readHoldAnswer(wire []byte) (message dnsMessage, ok, stripped bool) {
	if !isDNSAnswer(wire) {
		return message, false, false
	}
	message, ok = readDNSMessage(wire)
	if message.end != 0 && slices.ContainsFunc(message.questions, isDiscoveryName) {
		message.strip(0)
		return message, true, true
	}
	return message, ok, false
}

func (h *splitHold) inbound(packet []byte, deliver func(packet []byte)) int {
	source, destination, wire, ok := parseUDPPacket(packet)
	if !ok {
		return h.segment(packet, deliver)
	}
	if source.Port() != dnsPort || !slices.Contains(h.resolvers, source.Addr()) {
		return len(packet)
	}
	message, ok, stripped := readHoldAnswer(wire)
	if !ok {
		return len(packet)
	}
	if stripped {
		if replaced, ok := buildUDPPacket(source, destination, wire[:message.end]); ok {
			return copy(packet, replaced)
		}
		return 0
	}
	if deliver == nil {
		return len(packet)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return len(packet)
	}
	addresses := h.answeredLocked(&message)
	if h.served && h.holdLocked(&heldAnswer{packet: packet, deliver: deliver}, message.questions, addresses) {
		return 0
	}
	return len(packet)
}

// openResolverLocked remembers evictions by key only. A suffix could finish
// a discovery answer whose prefix was handed to the system before eviction.
// If the key table fills up, require a fresh SYN for any untracked stream.
func (h *splitHold) openResolverLocked(segment splitSegment) {
	evicted := h.openLocked(segment)
	delete(h.evicted, segment.key)
	if h.evicted != nil && evicted.resolver.IsValid() {
		if len(h.evicted) == splitMaxEvicted {
			h.evicted = nil
		} else {
			h.evicted[evicted] = struct{}{}
		}
	}
}

// segment reads the answers a resolver sends over TCP. The segment that ends
// one waits as a UDP packet does; the system keeps those after it, which are
// out of order. Without a stream, complete discovery frames can still be
// suppressed, but the segment cannot be used to learn routes.
func (h *splitHold) segment(packet []byte, deliver func(packet []byte)) int {
	p, ok := parseIPPacket(packet)
	if !ok || p.protocol != protocolTCP || p.fragment {
		return len(packet)
	}
	address, _ := p.addresses()
	resolver, _ := netip.AddrFromSlice(address)
	if !slices.Contains(h.resolvers, resolver) {
		return len(packet)
	}
	segment, ok := p.segment(resolver)
	if !ok || binary.BigEndian.Uint16(p.transport()) != dnsPort {
		return len(packet)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return len(packet)
	}
	if segment.flags&tcpSYN != 0 {
		h.openResolverLocked(segment)
		segment.sequence++ // a SYN can also carry data
	}
	stream := h.streamLocked(segment)
	if len(segment.payload) == 0 {
		return len(packet)
	}
	if stream != nil && stream.reset {
		// The first local write lost may have preceded the reset itself.
		return p.resetTCP(segment.sequence)
	}
	if stream != nil && segment.sequence != stream.next {
		// A retransmission must wait for the same routes as the original.
		// Keep tracking a gap: passing the suffix now could complete an
		// unfiltered answer at the receiver when the prefix arrives.
		if slices.ContainsFunc(h.held, func(answer *heldAnswer) bool { return answer.stream == stream }) {
			return 0
		}
		return stream.replay(p, segment)
	}
	tracked := stream != nil
	if !tracked {
		if _, evicted := h.evicted[segment.key]; h.evicted == nil || evicted {
			return p.resetTCP(segment.sequence)
		}
		stream = &splitStream{}
		deliver = nil
	}
	var names []string
	var addresses []netip.Addr
	changed := false
	for begin, wire := range stream.messages(segment.payload) {
		message, ok, stripped := readHoldAnswer(wire)
		if !ok {
			continue
		}
		if stripped {
			if begin < 0 {
				// The header was already handed to the system. The end
				// cannot turn that answer into an empty one.
				return stream.abort(p)
			}
			copy(segment.payload[begin:], wire)
			changed = true
		} else if deliver != nil {
			names = append(names, message.questions...)
			addresses = append(addresses, h.answeredLocked(&message)...)
		}
	}
	if tracked {
		stream.remember(segment, changed)
	}
	if changed {
		p.seal()
	}
	if deliver != nil && h.served && h.holdLocked(&heldAnswer{packet: packet, deliver: deliver, stream: stream}, names, addresses) {
		return 0
	}
	return len(packet)
}

// answeredLocked returns the addresses of an answer that need a route, and
// notes that its question no longer waits.
func (h *splitHold) answeredLocked(message *dnsMessage) []netip.Addr {
	if len(message.questions) > 0 && message.wire[2]&dnsTruncated == 0 { // else asked again over TCP
		question := splitQuestion{message.questions[0], message.kind}
		if _, waits := h.asked[question]; waits {
			delete(h.asked, question)
			h.wakeLocked()
		}
	}
	return h.names.follow(message, h.aliasNow())
}

// holdLocked keeps an answer for those of its addresses that are, or can now
// be, on their way to a route, and for those whose route the batch replaces: a
// connection made before the settings would be cut. names are those it answers.
func (h *splitHold) holdLocked(answer *heldAnswer, names []string, addresses []netip.Addr) bool {
	if len(addresses) == 0 || len(h.held) >= splitMaxHeld {
		return false
	}
	now := time.Now()
	var unknown []netip.Addr
	answer.missing = map[netip.Addr]struct{}{}
	for _, address := range addresses {
		if known := h.known[address]; known != nil {
			known.seen = now
			if !known.settled || slices.Contains(h.replaced, address) {
				answer.missing[address] = struct{}{}
			}
		} else if !slices.Contains(unknown, address) {
			unknown = append(unknown, address)
		}
	}
	if len(unknown) > 0 && len(h.waiting)+len(unknown) <= splitMaxBatch && (len(h.waiting) > 0 || h.openBatchLocked()) {
		h.waiting = append(h.waiting, unknown...)
		for _, address := range unknown {
			h.known[address] = &splitAddress{seen: now}
			answer.missing[address] = struct{}{}
		}
		for _, name := range names {
			h.lookups[name] = struct{}{}
		}
		h.wakeLocked()
	}
	if len(answer.missing) == 0 {
		return false
	}
	answer.packet = slices.Clone(answer.packet)
	answer.timer = time.AfterFunc(splitHoldLimit, func() { h.expire(answer) })
	h.held = append(h.held, answer)
	return true
}

// openBatchLocked takes one of the batches allowed now.
func (h *splitHold) openBatchLocked() bool {
	now := time.Now()
	for h.tokens < splitHoldBurst && !now.Before(h.refill) {
		h.tokens++
		h.refill = h.refill.Add(splitHoldEvery)
	}
	if h.tokens == 0 {
		return false
	}
	if h.tokens == splitHoldBurst {
		h.refill = now.Add(splitHoldEvery)
	}
	h.tokens--
	h.since = now
	return true
}

// returnBatchLocked gives back a batch that changed nothing.
func (h *splitHold) returnBatchLocked() {
	h.tokens = min(h.tokens+1, splitHoldBurst)
}

// readyLocked returns when the batch being formed leaves: once the answers
// to both address questions of its names came, within a limit.
func (h *splitHold) readyLocked() time.Time {
	for name := range h.lookups {
		for _, kind := range []uint16{dnsTypeA, dnsTypeAAAA} {
			if at, waits := h.asked[splitQuestion{name, kind}]; waits && time.Since(at) <= splitAskedLife {
				return h.since.Add(splitHoldPair)
			}
		}
	}
	return h.since.Add(splitHoldSettle)
}

func (h *splitHold) wakeLocked() {
	close(h.changed)
	h.changed = make(chan struct{})
}

// makeRoomLocked offers replacement candidates, "-" before them in the
// batch: those whose address no answer has carried for the longest time.
// The provider uses the shortest prefix that fits the actual additions.
func (h *splitHold) makeRoomLocked() {
	if len(h.known) > splitMaxKnown {
		maps.DeleteFunc(h.known, func(_ netip.Addr, known *splitAddress) bool { return known.settled && !known.routed })
	}
	h.replaced = nil
	// Even if every known address has a route, the batch still fits.
	if len(h.known)+len(h.batch) <= splitMaxRouted {
		return
	}
	for address, known := range h.known {
		if known.routed {
			h.replaced = append(h.replaced, address)
		}
	}
	excess := max(0, len(h.replaced)+len(h.batch)-splitMaxRouted)
	if excess > 0 {
		slices.SortFunc(h.replaced, func(a, b netip.Addr) int {
			return cmp.Or(h.known[a].seen.Compare(h.known[b].seen), a.Compare(b))
		})
	}
	h.replaced = h.replaced[:min(excess, len(h.replaced))]
}

// next waits at most timeout for a batch of addresses to route and returns
// it, one per line, with replacement candidates (makeRoomLocked). An empty
// text means that none came, or that take has packets. The provider applies
// the batch, then calls done, before it asks for another one.
func (h *splitHold) next(timeout time.Duration) (string, int32) {
	h.done(splitFailed) // a batch left without a result
	deadline := time.Now().Add(timeout)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.served = true
	for !h.closed {
		if len(h.released) > 0 {
			return "", codeOK
		}
		wait := time.Until(deadline)
		if len(h.waiting) > 0 {
			ready := time.Until(h.readyLocked())
			if ready <= 0 {
				h.batch, h.waiting = h.waiting, nil
				clear(h.lookups)
				h.makeRoomLocked()
				lines := make([]string, 0, len(h.batch)+len(h.replaced))
				for _, address := range h.batch {
					lines = append(lines, address.String())
				}
				for _, address := range h.replaced {
					lines = append(lines, "-"+address.String())
				}
				return strings.Join(lines, "\n"), codeOK
			}
			wait = min(wait, ready)
		}
		if wait <= 0 {
			return "", codeOK
		}
		changed := h.changed
		h.mu.Unlock()
		timer := time.NewTimer(wait)
		select {
		case <-changed:
		case <-timer.C:
		}
		timer.Stop()
		h.mu.Lock()
	}
	return "", codeUnknownHandle
}

// done ends the batch of next and delivers the answers that wait for
// nothing else. After a failure, the next answer asks for the same
// addresses again. The routes it replaced are gone with the new settings
// only: the next answer with their address asks for it again.
func (h *splitHold) done(result int32) {
	h.mu.Lock()
	batch, replaced := h.batch, h.replaced
	h.batch, h.replaced = nil, nil
	for _, address := range batch {
		if result == splitFailed {
			delete(h.known, address)
		} else if known := h.known[address]; known != nil {
			known.settled = true
		}
	}
	if result == splitRouted && len(replaced) > 0 {
		// The provider called route for each addition that needed its own
		// route. A candidate already covered by a prefix took no room.
		routed := 0
		for _, known := range h.known {
			if known.routed {
				routed++
			}
		}
		excess := min(len(replaced), max(0, routed-splitMaxRouted))
		if excess > 0 && !h.reported {
			h.reported = true
			logCode(logWarn, logSplitTableFull)
		}
		for _, address := range replaced[:excess] {
			delete(h.known, address)
		}
	}
	if len(batch) > 0 && result == splitUnchanged {
		h.returnBatchLocked()
	}
	var ready []*heldAnswer
	h.held = slices.DeleteFunc(h.held, func(answer *heldAnswer) bool {
		for _, address := range batch {
			delete(answer.missing, address)
		}
		for _, address := range replaced {
			delete(answer.missing, address)
		}
		if len(answer.missing) > 0 {
			return false
		}
		answer.timer.Stop()
		ready = append(ready, answer)
		return true
	})
	h.mu.Unlock()
	for _, answer := range ready {
		answer.deliver(answer.packet)
	}
}

// expire delivers an answer whose routes take too long. The addresses that
// only this one waited for leave the batch being formed.
func (h *splitHold) expire(answer *heldAnswer) {
	h.mu.Lock()
	index := slices.Index(h.held, answer)
	if index >= 0 {
		h.held = slices.Delete(h.held, index, index+1)
		if len(h.waiting) > 0 {
			h.waiting = slices.DeleteFunc(h.waiting, func(address netip.Addr) bool {
				if _, missing := answer.missing[address]; !missing || slices.ContainsFunc(h.held, func(other *heldAnswer) bool {
					_, missing := other.missing[address]
					return missing
				}) {
					return false
				}
				delete(h.known, address)
				return true
			})
			if len(h.waiting) == 0 {
				clear(h.lookups)
				h.returnBatchLocked()
			}
		}
	}
	h.mu.Unlock()
	if index >= 0 {
		answer.deliver(answer.packet)
	}
}

// release keeps a packet for take (a tunnel whose packets the engine does
// not carry).
func (h *splitHold) release(packet []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.closed && len(h.released) < splitMaxReleased {
		h.released = append(h.released, packet)
		h.wakeLocked()
	}
}

func (h *splitHold) take() []byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.released) == 0 {
		return nil
	}
	packet := h.released[0]
	h.released[0] = nil
	h.released = h.released[1:]
	return packet
}

// close drops the answers still held and ends next. The gate then lets
// everything pass.
func (h *splitHold) close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	h.closed = true
	for _, answer := range h.held {
		answer.timer.Stop()
	}
	h.held, h.released, h.waiting, h.batch, h.replaced = nil, nil, nil, nil, nil
	h.wakeLocked()
}

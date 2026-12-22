// SPDX-License-Identifier: MPL-2.0

package main

import (
	"encoding/binary"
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
// Every application of tunnel settings can reset connections in progress:
// the answers of one lookup make one batch, and batches are spaced. An
// address met when none may leave is not queued: a later route would cut the
// connection opened meanwhile. The next answer carries it again.

const (
	splitHoldLimit   = time.Second            // longest wait of an answer
	splitHoldSettle  = 100 * time.Millisecond // for the other answers of a lookup
	splitHoldBurst   = 4                      // batches in a row
	splitHoldEvery   = time.Minute            // then one every
	splitMaxBatch    = 128                    // addresses
	splitMaxHeld     = 256
	splitMaxReleased = 512 // answers waiting for take
	splitMaxNext     = 5 * time.Second

	// Room for any batch, one address per line.
	splitBatchCapacity = splitMaxBatch * (39 + 1)
)

// Results of a batch (fuze_split_done).
const (
	splitFailed    int32 = 0 // the routes are not in force
	splitRouted    int32 = 1 // the settings were applied
	splitUnchanged int32 = 2 // nothing had to be applied
)

type heldAnswer struct {
	packet  []byte
	deliver func(packet []byte)
	missing map[netip.Addr]struct{} // not routed yet
	timer   *time.Timer
}

type splitHold struct {
	resolvers []netip.Addr

	mu       sync.Mutex
	names    splitNames
	closed   bool
	served   bool                // next was called: somebody sets the routes
	changed  chan struct{}       // closed and replaced when next may return
	settled  map[netip.Addr]bool // true: routed, or no route needed; false: in waiting or batch
	waiting  []netip.Addr        // the batch being formed
	since    time.Time           // when it was opened
	batch    []netip.Addr        // handed to the provider, nil when none is
	held     []*heldAnswer
	released [][]byte
	tokens   int       // batches allowed now
	refill   time.Time // when the next one is added
}

func newSplitHold(names splitNames, resolvers []netip.Addr) *splitHold {
	names.aliases = map[string]struct{}{}
	return &splitHold{resolvers: resolvers, names: names, changed: make(chan struct{}),
		settled: map[netip.Addr]bool{}, tokens: splitHoldBurst}
}

func (h *splitHold) outbound(packet []byte) int { return len(packet) }

func (h *splitHold) route(address netip.Addr) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.settled[address.Unmap()] = true
}

func (h *splitHold) inbound(packet []byte, deliver func(packet []byte)) int {
	source, destination, wire, ok := parseUDPPacket(packet)
	if !ok || source.Port() != dnsPort || !slices.Contains(h.resolvers, source.Addr()) || !isDNSAnswer(wire) {
		return len(packet)
	}
	message, ok := readDNSMessage(wire)
	if !ok {
		return len(packet)
	}
	if slices.ContainsFunc(message.questions, isDiscoveryName) {
		if replaced, ok := buildUDPPacket(source, destination, wire[:message.strip(0)]); ok {
			return copy(packet, replaced)
		}
		return 0
	}
	if deliver == nil {
		return len(packet)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed || !h.served || !h.names.coversMessage(&message) {
		return len(packet)
	}
	h.names.follow(&message)
	if h.holdLocked(packet, deliver, message.addresses()) {
		return 0
	}
	return len(packet)
}

// addresses returns those the answer section leads to, with the hints of
// its HTTPS and SVCB records: a client may use them at once.
func (m *dnsMessage) addresses() (addresses []netip.Addr) {
	add := func(data []byte, size int) {
		for ; len(data) >= size; data = data[size:] {
			address, _ := netip.AddrFromSlice(data[:size])
			if address = address.Unmap(); address.IsGlobalUnicast() && !slices.Contains(addresses, address) {
				addresses = append(addresses, address)
			}
		}
	}
	for _, record := range m.records {
		if !record.answer {
			continue
		}
		switch record.kind {
		case dnsTypeA:
			add(record.data, 4)
		case dnsTypeAAAA:
			add(record.data, 16)
		case dnsTypeSVCB, dnsTypeHTTPS:
			_, offset, _ := readDNSName(record.data, 2) // never compressed
			for offset > 0 && offset+4 <= len(record.data) {
				key, value := binary.BigEndian.Uint16(record.data[offset:]), record.data[offset+4:]
				size := int(binary.BigEndian.Uint16(record.data[offset+2:]))
				if size > len(value) {
					break
				}
				switch key {
				case 4: // ipv4hint
					add(value[:size], 4)
				case 6: // ipv6hint
					add(value[:size], 16)
				}
				offset += 4 + size
			}
		}
	}
	return addresses
}

// holdLocked keeps the packet when its addresses are, or can now be, on
// their way to a route.
func (h *splitHold) holdLocked(packet []byte, deliver func(packet []byte), addresses []netip.Addr) bool {
	var unknown []netip.Addr
	missing := map[netip.Addr]struct{}{}
	for _, address := range addresses {
		settled, known := h.settled[address]
		if !known {
			unknown = append(unknown, address)
		}
		if !settled {
			missing[address] = struct{}{}
		}
	}
	if len(missing) == 0 || len(h.held) >= splitMaxHeld {
		return false
	}
	if len(unknown) > 0 {
		if len(h.waiting)+len(unknown) > splitMaxBatch || len(h.waiting) == 0 && !h.openBatchLocked() {
			return false
		}
		h.waiting = append(h.waiting, unknown...)
		for _, address := range unknown {
			h.settled[address] = false
		}
		h.wakeLocked()
	}
	answer := &heldAnswer{packet: slices.Clone(packet), deliver: deliver, missing: missing}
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

func (h *splitHold) wakeLocked() {
	close(h.changed)
	h.changed = make(chan struct{})
}

// next waits at most timeout for a batch of addresses to route and returns
// it, one per line. An empty text means that none came, or that take has
// packets. The provider applies the batch, then calls done, before it asks
// for another one.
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
			ready := time.Until(h.since.Add(splitHoldSettle))
			if ready <= 0 {
				h.batch, h.waiting = h.waiting, nil
				lines := make([]string, len(h.batch))
				for index, address := range h.batch {
					lines[index] = address.String()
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
// addresses again.
func (h *splitHold) done(result int32) {
	h.mu.Lock()
	batch := h.batch
	h.batch = nil
	for _, address := range batch {
		if result == splitFailed {
			delete(h.settled, address)
		} else {
			h.settled[address] = true
		}
	}
	if len(batch) > 0 && result == splitUnchanged && h.tokens < splitHoldBurst {
		h.tokens++
	}
	var ready []*heldAnswer
	h.held = slices.DeleteFunc(h.held, func(answer *heldAnswer) bool {
		for _, address := range batch {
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

// expire delivers an answer whose routes take too long.
func (h *splitHold) expire(answer *heldAnswer) {
	h.mu.Lock()
	index := slices.Index(h.held, answer)
	if index >= 0 {
		h.held = slices.Delete(h.held, index, index+1)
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
	h.held, h.released, h.waiting, h.batch = nil, nil, nil, nil
	h.wakeLocked()
}

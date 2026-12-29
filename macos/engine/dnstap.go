// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

// DNS questions the engine asks through its own tunnel: the AmneziaWG
// check, handshake prompting and the split-tunnel domain lookups. macOS is
// expected to keep the provider's own sockets out of its tunnel, also one
// bound to the utun, so none can carry them: each question is handed
// to the device's read path as if the system had sent it, from the tunnel
// address, and its reply is taken out of the device's write path before it
// reaches the utun.

const (
	tapMaxPending = 64  // questions waiting for a reply
	tapMaxQueued  = 64  // questions not yet read by the device
	tapMaxQuery   = 512 // a DNS message without EDNS
	// Source ports of the questions: below the macOS ephemeral range
	// (net.inet.ip.portrange.first 49152), so that a reply can only be
	// mistaken for one to a system socket that bound such a port itself
	// and asked the same resolver with the same ID at the same time.
	tapFirstPort = 32768
	tapPortCount = 16384
)

func tapSourcePort() uint16 { return uint16(tapFirstPort + rand.IntN(tapPortCount)) }

var (
	errTapClosed  = errors.New("tunnel stopped")
	errTapBusy    = errors.New("too many questions")
	errTapInvalid = errors.New("invalid question")
)

type tapKey struct {
	local    netip.AddrPort // tunnel address and the question's source port
	resolver netip.Addr
	id       uint16
}

type queuedQuestion struct {
	packet []byte
	reply  chan []byte // unique to this exchange, even when a key is reused
	ctx    context.Context
}

type dnsTap struct {
	wake func() // a question was queued: interrupt a blocked device read

	mu      sync.Mutex
	closed  bool
	queue   []queuedQuestion
	waiters map[tapKey]chan []byte

	queued  atomic.Int32 // len(queue), read without the lock on every Read
	pending atomic.Int32 // len(waiters), read without the lock on every Write
}

func newDNSTap(wake func()) *dnsTap {
	if wake == nil {
		wake = func() {}
	}
	return &dnsTap{wake: wake, waiters: make(map[tapKey]chan []byte)}
}

// exchange asks resolver:53 from source and returns the payload of the
// first reply from that resolver to the question's source port with the
// question's ID. The caller validates the message itself.
func (tap *dnsTap) exchange(ctx context.Context, source, resolver netip.Addr, query []byte) ([]byte, error) {
	if len(query) < 12 || len(query) > tapMaxQuery || source.Is4() != resolver.Is4() {
		return nil, errTapInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	id := binary.BigEndian.Uint16(query)
	tap.mu.Lock()
	if tap.closed {
		tap.mu.Unlock()
		return nil, errTapClosed
	}
	if err := ctx.Err(); err != nil {
		tap.mu.Unlock()
		return nil, err
	}
	if len(tap.waiters) >= tapMaxPending || len(tap.queue) >= tapMaxQueued {
		tap.mu.Unlock()
		return nil, errTapBusy
	}
	var key tapKey
	for {
		key = tapKey{local: netip.AddrPortFrom(source, tapSourcePort()), resolver: resolver, id: id}
		if _, used := tap.waiters[key]; !used {
			break
		}
	}
	packet, ok := buildUDPPacket(key.local, netip.AddrPortFrom(resolver, dnsPort), query)
	if !ok {
		tap.mu.Unlock()
		return nil, errTapInvalid
	}
	reply := make(chan []byte, 1)
	tap.waiters[key] = reply
	tap.pending.Store(int32(len(tap.waiters)))
	tap.queue = append(tap.queue, queuedQuestion{packet: packet, reply: reply, ctx: ctx})
	tap.queued.Store(int32(len(tap.queue)))
	// Queued before the wake, and woken under the lock: once close()
	// returns, no wake reaches the device that stop() closes next.
	tap.wake()
	tap.mu.Unlock()
	defer tap.forget(key, reply)
	select {
	case answer, open := <-reply:
		if !open {
			return nil, errTapClosed
		}
		return answer, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (tap *dnsTap) forget(key tapKey, reply chan []byte) {
	tap.mu.Lock()
	if tap.waiters[key] == reply {
		delete(tap.waiters, key)
		tap.pending.Store(int32(len(tap.waiters)))
	}
	// A stalled reader must not leave the queue full of expired questions.
	tap.queue = slices.DeleteFunc(tap.queue, func(q queuedQuestion) bool { return q.reply == reply })
	tap.queued.Store(int32(len(tap.queue)))
	tap.mu.Unlock()
}

// next moves queued questions into the device's read buffers.
func (tap *dnsTap) next(buffers [][]byte, sizes []int, offset int) int {
	tap.mu.Lock()
	defer tap.mu.Unlock()
	count := 0
	for count < len(buffers) && len(tap.queue) > 0 {
		question := tap.queue[0]
		tap.queue[0] = queuedQuestion{}
		tap.queue = tap.queue[1:]
		if question.ctx.Err() != nil {
			// Cancellation raced the reader before forget acquired the lock.
			continue
		}
		packet := question.packet
		if len(buffers[count])-offset < len(packet) {
			continue
		}
		sizes[count] = copy(buffers[count][offset:], packet)
		count++
	}
	tap.queued.Store(int32(len(tap.queue)))
	return count
}

// offer takes packet when it is the reply to a pending question.
func (tap *dnsTap) offer(packet []byte) bool {
	if tap.pending.Load() == 0 {
		return false
	}
	source, destination, payload, ok := parseUDPPacket(packet)
	if !ok || source.Port() != dnsPort || len(payload) < 12 {
		return false
	}
	key := tapKey{local: destination, resolver: source.Addr(), id: binary.BigEndian.Uint16(payload)}
	tap.mu.Lock()
	reply, found := tap.waiters[key]
	if found {
		delete(tap.waiters, key)
		tap.pending.Store(int32(len(tap.waiters)))
	}
	tap.mu.Unlock()
	if found {
		reply <- slices.Clone(payload) // buffered, sent once
	}
	return found
}

// close fails every pending question and refuses new ones.
func (tap *dnsTap) close() {
	tap.mu.Lock()
	defer tap.mu.Unlock()
	if tap.closed {
		return
	}
	tap.closed = true
	for key, reply := range tap.waiters {
		close(reply)
		delete(tap.waiters, key)
	}
	tap.queue = nil
	tap.queued.Store(0)
	tap.pending.Store(0)
}

// readInterrupter makes a Read blocked in the wrapped device return.
type readInterrupter interface {
	interruptRead() error
	resumeRead() error
	readInterrupted(err error) bool
}

// The utun file is pollable (openUtun makes the duplicate non-blocking
// before os.NewFile): a read deadline in the past wakes its blocked Read
// with os.ErrDeadlineExceeded. Deadlines live in the Go poller only; the
// provider's own descriptor is not affected.
type fileInterrupter struct{ file *os.File }

func (f fileInterrupter) interruptRead() error { return f.file.SetReadDeadline(time.Unix(1, 0)) }
func (f fileInterrupter) resumeRead() error    { return f.file.SetReadDeadline(time.Time{}) }
func (fileInterrupter) readInterrupted(err error) bool {
	return errors.Is(err, os.ErrDeadlineExceeded)
}

// tapTUN puts a dnsTap, and the gate of the split-tunnel domains if there
// is one, between the device and the utun.
type tapTUN struct {
	tun.Device
	tap        *dnsTap
	receivedIP atomic.Uint64
	gate       splitGate
	own        func(packet []byte) bool // whether the device itself sent a packet; nil: not asked
	interrupt  readInterrupter          // nil: questions wait for the next system packet
}

// newTapTUN wraps adapter. A queued question wakes the adapter's blocked
// Read: through its own interruption (tests) or a read deadline on its
// file. When neither works, tap_wake_failed is logged once and the question
// leaves with the next system packet or times out.
func newTapTUN(adapter tun.Device) *tapTUN {
	wrapped := &tapTUN{Device: adapter}
	if interrupter, ok := adapter.(readInterrupter); ok {
		wrapped.interrupt = interrupter
	} else if file := adapter.File(); file != nil {
		wrapped.interrupt = fileInterrupter{file}
	}
	var reported atomic.Bool
	wrapped.tap = newDNSTap(func() {
		if wrapped.interrupt == nil || wrapped.interrupt.interruptRead() != nil {
			if !reported.Swap(true) {
				logCode(logWarn, logTapWakeFailed)
			}
		}
	})
	return wrapped
}

// Read serves queued questions first. The interruption never escapes: the
// device closes itself on any other read error. The deadline is cleared
// before the queue is checked again, so no wake is lost. A datagram of the
// device itself (endpointBind) and a packet the gate refuses get the size 0,
// which the device skips.
func (t *tapTUN) Read(buffers [][]byte, sizes []int, offset int) (int, error) {
	for {
		if t.tap.queued.Load() > 0 {
			if count := t.tap.next(buffers, sizes, offset); count > 0 {
				return count, nil
			}
		}
		count, err := t.Device.Read(buffers, sizes, offset)
		if count == 0 && err != nil && t.interrupt != nil && t.interrupt.readInterrupted(err) {
			if t.interrupt.resumeRead() != nil {
				return 0, err
			}
			continue
		}
		for index := range count {
			packet := buffers[index][offset:][:sizes[index]]
			if t.own != nil && t.own(packet) {
				sizes[index] = 0
			} else if t.gate != nil {
				sizes[index] = gateOutbound(t.gate, packet)
			}
		}
		return count, err
	}
}

// The utun writes a 4-byte address family before the packet.
const deliverHeadroom = 16

// deliver writes a packet the gate hands over. Writes may run at the same
// time; after the stop of the device they fail, which changes nothing.
func (t *tapTUN) deliver(packet []byte) {
	buffer := make([]byte, deliverHeadroom+len(packet))
	copy(buffer[deliverHeadroom:], packet)
	_, _ = t.Device.Write([][]byte{buffer}, deliverHeadroom)
}

// Write keeps the replies to pending questions, what the gate holds or
// refuses, and what is not an IP packet from the utun. The peer chooses these
// packets: amneziawg-go cuts an IPv6 one to the length its header gives plus
// 40, in 16 bits, so that 0 to 39 bytes can be left, and the write of an
// empty one to the utun panics. The device reuses its buffer list: a new one
// is built on the first packet taken or cut only. The peer's received counter
// already includes these packets (amneziawg-go counts before this Write).
func (t *tapTUN) Write(buffers [][]byte, offset int) (int, error) {
	kept, changed := buffers, false
	for index, buffer := range buffers {
		packet := buffer[offset:]
		length := len(packet)
		if !hasIPHeader(packet) {
			length = 0
		} else {
			// Count decrypted IP traffic before consuming a DNS reply.
			// The peer's byte counter also counts handshakes and keepalives.
			t.receivedIP.Add(1)
			if t.tap.offer(packet) {
				length = 0
			} else if t.gate != nil {
				length = gateInbound(t.gate, packet, t.deliver)
			}
		}
		if (length == 0 || length != len(packet)) && !changed {
			kept, changed = append(make([][]byte, 0, len(buffers)), buffers[:index]...), true
		}
		if changed && length > 0 {
			kept = append(kept, buffer[:offset+length])
		}
	}
	if len(kept) > 0 {
		if _, err := t.Device.Write(kept, offset); err != nil {
			return 0, err
		}
	}
	return len(buffers), nil
}

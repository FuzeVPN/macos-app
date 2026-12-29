// SPDX-License-Identifier: MPL-2.0

package main

import (
	"encoding/binary"
	"iter"
	"net/netip"
	"slices"
)

// The TCP connections of the resolvers, seen on their way to the system:
// answers too long for UDP come there.

const splitMaxStreams = 64        // connections followed
const splitReplayBytes = 16 << 10 // up to 1 MiB across all changed streams

type splitStreams struct {
	streams map[splitStreamKey]*splitStream
	uses    uint64 // of the connections a gate follows, counted
}

type splitStreamKey struct {
	resolver netip.Addr
	local    netip.AddrPort
}

// splitStream reassembles what a resolver sends on one TCP connection.
type splitStream struct {
	splitUse
	initial uint32 // resolver's initial sequence number
	ack     uint32 // client sequence acknowledged by the SYN-ACK
	next    uint32 // expected sequence number
	partial []byte // start of a message, already delivered
	changed bool   // a delivered segment was rewritten
	history []byte // last splitReplayBytes bytes handed to the receiver
}

// abort stops following the stream. Subsequent payloads receive a reset at
// their own sequence in case the local write of an earlier packet failed.
func (s *splitStream) abort(p ipPacket) int {
	s.reset, s.partial, s.history = true, nil, nil
	return p.resetTCP(s.next)
}

// remember records what the receiver should have seen. A write to the
// system can fail after messages has advanced next. Once the gate rewrites
// a message it must be able to replay even a differently segmented copy.
func (s *splitStream) remember(segment splitSegment, changed bool) {
	if !changed && !s.changed {
		return
	}
	s.changed = true
	if s.history == nil {
		s.history = make([]byte, 0, splitReplayBytes)
	}
	payload := segment.payload
	if len(payload) >= splitReplayBytes {
		payload = payload[len(payload)-splitReplayBytes:]
		s.history = s.history[:0]
	} else if excess := len(s.history) + len(payload) - splitReplayBytes; excess > 0 {
		s.history = s.history[:copy(s.history, s.history[excess:])]
	}
	s.history = append(s.history, payload...)
}

// replay serves a retransmission without advancing the parser. Never send
// the original in place of rewritten data. A gap waits for the missing
// segment. An overlap or a request older than the buffer gets an explicit
// reset at the requested byte, so a failed local write cannot stall DNS.
func (s *splitStream) replay(p ipPacket, segment splitSegment) int {
	back := int(int32(s.next - segment.sequence))
	if back <= 0 {
		return 0
	}
	if back < len(segment.payload) || s.changed && back > len(s.history) {
		s.next = segment.sequence
		return s.abort(p)
	}
	if s.changed {
		copy(segment.payload, s.history[len(s.history)-back:])
		p.seal()
	}
	return len(p.data)
}

// splitSegment is a TCP segment of a resolver.
type splitSegment struct {
	key      splitStreamKey
	sequence uint32
	ack      uint32
	flags    byte
	payload  []byte // in the packet
}

// segment reads an unfragmented TCP packet of a resolver.
func (p ipPacket) segment(resolver netip.Addr) (segment splitSegment, ok bool) {
	tcp := p.transport()
	if len(tcp) < tcpHeaderLength {
		return segment, false
	}
	header := int(tcp[12]>>4) * 4
	if header < tcpHeaderLength || header > len(tcp) {
		return segment, false
	}
	_, destination := p.addresses()
	local, _ := netip.AddrFromSlice(destination)
	return splitSegment{
		key:      splitStreamKey{resolver, netip.AddrPortFrom(local, binary.BigEndian.Uint16(tcp[2:]))},
		sequence: binary.BigEndian.Uint32(tcp[4:]), ack: binary.BigEndian.Uint32(tcp[8:]),
		flags: tcp[13], payload: tcp[header:],
	}, true
}

// openLocked follows the connection that this SYN opens and returns the
// key it displaced, or a zero key when there was room.
func (s *splitStreams) openLocked(segment splitSegment) (evicted splitStreamKey) {
	current := s.streams[segment.key]
	// A repeated SYN-ACK can arrive after the client has already acknowledged
	// data. Keep the parser and the rewritten bytes on that connection.
	// A different sequence at either end or a completed stream starts afresh.
	if current != nil && !current.ended && segment.flags&tcpACK != 0 &&
		current.initial == segment.sequence && current.ack == segment.ack {
		return evicted
	}
	if current == nil && len(s.streams) >= splitMaxStreams {
		evicted = forgetOne(s.streams, func(stream *splitStream) *splitUse { return &stream.splitUse })
	}
	stream := &splitStream{initial: segment.sequence, ack: segment.ack, next: segment.sequence + 1}
	s.useLocked(&stream.splitUse, segment.flags)
	s.streams[segment.key] = stream
	return evicted
}

// streamLocked returns the connection of a segment, nil when its start was
// not seen.
func (s *splitStreams) streamLocked(segment splitSegment) *splitStream {
	stream := s.streams[segment.key]
	if stream != nil {
		s.useLocked(&stream.splitUse, segment.flags)
	}
	return stream
}

// useLocked notes a packet of a connection, with its TCP flags.
func (s *splitStreams) useLocked(use *splitUse, flags byte) {
	s.uses++
	use.last = s.uses
	use.ended = (use.ended || flags&(tcpFIN|tcpRST) != 0) && flags&tcpSYN == 0
}

// messages gives a copy of each message that payload, the next data of the
// connection, completes. begin is its offset in payload, negative when its
// start came before. Stopping early leaves the connection as it was.
func (s *splitStream) messages(payload []byte) iter.Seq2[int, []byte] {
	return func(yield func(begin int, message []byte) bool) {
		data := append(slices.Clone(s.partial), payload...)
		start := 0
		for len(data)-start >= 2 {
			end := start + 2 + int(binary.BigEndian.Uint16(data[start:]))
			if end > len(data) {
				break
			}
			if !yield(start+2-len(s.partial), data[start+2:end]) {
				return
			}
			start = end
		}
		s.next += uint32(len(payload))
		s.partial = slices.Clone(data[start:])
	}
}

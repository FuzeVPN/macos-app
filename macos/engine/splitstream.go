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

const splitMaxStreams = 64 // connections followed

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
	next    uint32 // expected sequence number
	partial []byte // start of a message, already delivered
	changed bool   // a delivered segment was rewritten
}

// splitSegment is a TCP segment of a resolver.
type splitSegment struct {
	key      splitStreamKey
	sequence uint32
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
		sequence: binary.BigEndian.Uint32(tcp[4:]), flags: tcp[13], payload: tcp[header:],
	}, true
}

// openLocked follows the connection that this SYN opens.
func (s *splitStreams) openLocked(segment splitSegment) {
	if s.streams[segment.key] == nil && len(s.streams) >= splitMaxStreams {
		forgetOne(s.streams, func(stream *splitStream) *splitUse { return &stream.splitUse })
	}
	stream := &splitStream{next: segment.sequence + 1}
	s.useLocked(&stream.splitUse, segment.flags)
	s.streams[segment.key] = stream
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

// passed reports whether the data of a segment was all seen before.
func (s *splitStream) passed(segment splitSegment) bool {
	return int32(segment.sequence+uint32(len(segment.payload))-s.next) <= 0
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

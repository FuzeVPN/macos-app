// SPDX-License-Identifier: MPL-2.0

package main

import (
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// Include mode of the split-tunnel domains. The gate gives every address of
// a covered name a substitute from a pool that the first tunnel settings
// route into the tunnel, one for one, puts it in the answer, and translates
// the packets between the two. No address of a covered name therefore ever
// needs a route of its own, and a substitute reaches nothing outside the
// tunnel. Substitutes are IPv4 only: a covered name has no IPv6 address.
//
// The system never learns that a covered name is an alias (CNAME) either: it
// would ask for the target by itself, possibly to a resolver outside the
// tunnel, since the target belongs to no listed domain.
//
// The provider still routes some real addresses itself: the listed ranges
// (left as they are in the answers), and the addresses the listed names had
// when the tunnel started (route), for the applications that do not ask the
// system's resolver. The connections these open to a real address are not
// translated.

const (
	splitMinPoolBits = 14 // a pool of at least 2^14 addresses
	splitMaxPoolBits = 16
	splitMaxRouted   = 1024
	splitMaxFlows    = 4096 // connections to addresses of route
	splitMaxStreams  = 64   // DNS connections followed over TCP

	// Longest life of a substitute in the caches of the system, which may
	// outlive the tunnel.
	splitMaxTTL = 60
	// A substitute no answer nor packet used for that long is given to
	// another address once the pool is used up.
	splitIdle = time.Hour
)

type splitMap struct {
	resolvers []netip.Addr
	direct    []netip.Prefix
	pool      uint32 // first address
	size      uint32
	first     uint32 // offset of the first substitute given

	names  splitNames
	opened time.Time

	mu       sync.Mutex
	forward  map[[4]byte]uint32 // real address -> its place in given
	given    []splitPlace       // in the order of the substitutes
	reuse    uint32             // place to look at first once the pool is used up
	routed   map[[4]byte]struct{}
	flows    map[splitFlow]*splitUse
	streams  map[splitStreamKey]*splitStream
	uses     uint64 // of the flows and streams, counted
	reported bool   // split_table_full was logged
}

// splitPlace is what stands behind one substitute.
type splitPlace struct {
	real [4]byte
	used time.Duration // last use, since the gate opened
}

// splitFlow is a connection the system opened to a real address of route.
type splitFlow struct {
	protocol      byte
	local, remote uint16
	address       [4]byte
}

// splitUse tells which connection can be forgotten first.
type splitUse struct {
	last  uint64 // splitMap.uses at its last packet
	ended bool   // it carried a FIN or a RST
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

func newSplitMap(names splitNames, resolvers []netip.Addr, pool string, direct []string) (splitGate, error) {
	prefix, err := netip.ParsePrefix(pool)
	if err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() ||
		prefix.Bits() < 32-splitMaxPoolBits || prefix.Bits() > 32-splitMinPoolBits {
		return nil, errInvalidConfig
	}
	base := prefix.Addr().As4()
	m := &splitMap{
		resolvers: resolvers, names: names, pool: binary.BigEndian.Uint32(base[:]), size: 1 << (32 - prefix.Bits()),
		opened: time.Now(), forward: map[[4]byte]uint32{}, routed: map[[4]byte]struct{}{}, flows: map[splitFlow]*splitUse{},
		streams: map[splitStreamKey]*splitStream{},
	}
	for _, text := range direct {
		prefix, err := netip.ParsePrefix(text)
		if err != nil {
			return nil, errInvalidConfig
		}
		m.direct = append(m.direct, prefix.Masked())
	}
	// A substitute some cache kept from a previous tunnel must not lead to
	// another host in this one.
	m.first = rand.Uint32N(m.size)
	return m, nil
}

func (m *splitMap) route(address netip.Addr) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if address = address.Unmap(); address.Is4() && len(m.routed) < splitMaxRouted {
		m.routed[address.As4()] = struct{}{}
	}
}

// The routes never change in include mode.
func (m *splitMap) next(time.Duration) (string, int32) { return "", codeInvalidConfig }
func (m *splitMap) done(int32)                         {}
func (m *splitMap) take() []byte                       { return nil }

// close changes nothing: a tunnel that still runs goes on translating.
func (m *splitMap) close() {}

// keeps reports whether an answer gives this address as it is: it leads
// nowhere outside the Mac, or the provider sees to its route.
func (m *splitMap) keeps(address netip.Addr) bool {
	return address.IsUnspecified() || address.IsLoopback() || address.IsMulticast() ||
		address == netip.AddrFrom4([4]byte{255, 255, 255, 255}) || slices.Contains(m.resolvers, address) ||
		slices.ContainsFunc(m.direct, func(prefix netip.Prefix) bool { return prefix.Contains(address) })
}

func (m *splitMap) substitute(place uint32) (address [4]byte) {
	binary.BigEndian.PutUint32(address[:], m.pool+(m.first+place)%m.size)
	return address
}

// giveLocked returns the substitute of a real address; false when the pool
// is used up and every substitute still serves.
func (m *splitMap) giveLocked(real [4]byte) ([4]byte, bool) {
	if _, known := m.forward[real]; !known {
		place, ok := m.placeLocked()
		if !ok {
			return [4]byte{}, false
		}
		m.given[place].real = real
		m.forward[real] = place
	}
	return m.substituteLocked(real), true
}

// placeLocked returns a free place of the pool, or one idle long enough.
func (m *splitMap) placeLocked() (uint32, bool) {
	if place := uint32(len(m.given)); place < m.size {
		m.given = append(m.given, splitPlace{})
		return place, true
	}
	now := time.Since(m.opened)
	for range m.size {
		place := m.reuse
		m.reuse = (m.reuse + 1) % m.size
		if idle := &m.given[place]; now-idle.used >= splitIdle {
			delete(m.forward, idle.real)
			return place, true
		}
	}
	return 0, false
}

// substituteLocked returns the substitute given to a real address, which is
// used now.
func (m *splitMap) substituteLocked(real [4]byte) [4]byte {
	place := m.forward[real]
	m.given[place].used = time.Since(m.opened)
	return m.substitute(place)
}

// realLocked returns the real address behind a substitute, which is used
// now. pooled tells whether address belongs to the pool at all.
func (m *splitMap) realLocked(address []byte) (real [4]byte, pooled, known bool) {
	offset := binary.BigEndian.Uint32(address) - m.pool
	if offset >= m.size {
		return real, false, false
	}
	if place := (offset + m.size - m.first) % m.size; place < uint32(len(m.given)) {
		m.given[place].used = time.Since(m.opened)
		return m.given[place].real, true, true
	}
	return real, true, false
}

// outbound replaces a substitute by the real address.
func (m *splitMap) outbound(packet []byte) int {
	p, ok := parseIPPacket(packet)
	if !ok || !p.ipv4() {
		return len(packet)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	_, destination := p.addresses()
	real, pooled, known := m.realLocked(destination)
	if pooled {
		if !known || !p.replaceAddress(destination, real) {
			return 0
		}
		if _, routed := m.routed[real]; routed {
			delete(m.flows, flowOf(p.protocol, p.transportStart(), real, true))
		}
	} else if _, routed := m.routed[[4]byte(destination)]; routed && p.first {
		m.openFlowLocked(flowOf(p.protocol, p.transport(), [4]byte(destination), true), p.tcpFlags())
	}
	// An ICMP error quotes the packet as the system received it.
	if quoted := p.quoted(); quoted != nil {
		if real, _, known := m.realLocked(quoted[12:16]); known {
			replaceQuoted(quoted, 12, real)
		}
	}
	return len(packet)
}

// inbound replaces the real address by its substitute, and rewrites the
// answers of the resolvers.
func (m *splitMap) inbound(packet []byte, _ func(packet []byte)) int {
	p, ok := parseIPPacket(packet)
	if !ok {
		return len(packet)
	}
	source, _ := p.addresses()
	from, _ := netip.AddrFromSlice(source)
	m.mu.Lock()
	defer m.mu.Unlock()
	if p.protocol != protocolICMP && slices.Contains(m.resolvers, from) {
		return m.answerLocked(p, from)
	}
	if !p.ipv4() {
		return len(packet)
	}
	if real := [4]byte(source); m.translatesLocked(flowOf(p.protocol, p.transportStart(), real, false), p.tcpFlags()) {
		if !p.replaceAddress(source, m.substituteLocked(real)) {
			return 0
		}
	}
	// An ICMP error quotes the packet as it left the tunnel.
	if quoted := p.quoted(); quoted != nil {
		real := [4]byte(quoted[16:20])
		if m.translatesLocked(flowOf(quoted[9], quoted[int(quoted[0]&0x0f)*4:], real, true), 0) {
			replaceQuoted(quoted, 16, m.substituteLocked(real))
		}
	}
	return len(packet)
}

// translatesLocked reports whether a connection with a real address goes
// through its substitute.
func (m *splitMap) translatesLocked(flow splitFlow, flags byte) bool {
	if _, given := m.forward[flow.address]; !given {
		return false
	}
	use, direct := m.flows[flow]
	if direct {
		m.useLocked(use, flags)
	}
	return !direct
}

func (m *splitMap) openFlowLocked(flow splitFlow, flags byte) {
	use, known := m.flows[flow]
	if !known {
		if len(m.flows) >= splitMaxFlows {
			forgetOne(m.flows, func(use *splitUse) *splitUse { return use })
		}
		use = &splitUse{}
		m.flows[flow] = use
	}
	m.useLocked(use, flags)
}

// useLocked notes a packet of a connection, with its TCP flags.
func (m *splitMap) useLocked(use *splitUse, flags byte) {
	m.uses++
	use.last = m.uses
	use.ended = (use.ended || flags&(tcpFIN|tcpRST) != 0) && flags&tcpSYN == 0
}

// forgetOne removes the connection that has been silent the longest, among
// those that ended if there are any.
func forgetOne[K comparable, V any](connections map[K]V, use func(V) *splitUse) {
	var key K
	var first *splitUse
	for other, connection := range connections {
		if next := use(connection); first == nil || next.ended && !first.ended ||
			next.ended == first.ended && next.last < first.last {
			key, first = other, next
		}
	}
	delete(connections, key)
}

// flowOf names the connection of a packet: transport is the start of its
// transport header, empty in a later fragment; sent tells whether the system
// sends it.
func flowOf(protocol byte, transport []byte, address [4]byte, sent bool) splitFlow {
	flow := splitFlow{protocol: protocol, address: address}
	switch {
	case len(transport) < 8:
	case protocol == protocolTCP || protocol == protocolUDP:
		flow.local, flow.remote = binary.BigEndian.Uint16(transport), binary.BigEndian.Uint16(transport[2:])
		if !sent {
			flow.local, flow.remote = flow.remote, flow.local
		}
	case protocol == protocolICMP: // the identifier of an echo
		flow.local = binary.BigEndian.Uint16(transport[4:])
	}
	return flow
}

// tcpFlags are those of a TCP segment, 0 for anything else.
func (p ipPacket) tcpFlags() byte {
	if tcp := p.transportStart(); p.protocol == protocolTCP && len(tcp) >= tcpHeaderLength {
		return tcp[13]
	}
	return 0
}

// transportStart is the transport header, nil in a later fragment.
func (p ipPacket) transportStart() []byte {
	if !p.first {
		return nil
	}
	return p.transport()
}

// quoted returns the packet an ICMP error quotes: a whole IPv4 header at
// least.
func (p ipPacket) quoted() []byte {
	transport := p.transportStart()
	if !p.ipv4() || p.protocol != protocolICMP || len(transport) < icmpHeaderLength+ipv4HeaderLength {
		return nil
	}
	switch transport[0] {
	case 3, 4, 5, 11, 12: // unreachable, quench, redirect, time exceeded, parameter problem
	default:
		return nil
	}
	quoted := transport[icmpHeaderLength:]
	if header := int(quoted[0]&0x0f) * 4; quoted[0]>>4 != 4 || header < ipv4HeaderLength || header > len(quoted) {
		return nil
	}
	return quoted
}

// replaceQuoted changes an address in the quoted header with its checksum:
// their sum stays the same, and with it the checksum of the ICMP message.
func replaceQuoted(quoted []byte, offset int, address [4]byte) {
	previous := [4]byte(quoted[offset:])
	copy(quoted[offset:], address[:])
	updateChecksum(quoted[10:12], previous[:], address[:])
}

// answerLocked rewrites what a resolver sends from its DNS port. What cannot
// be read is not delivered.
func (m *splitMap) answerLocked(p ipPacket, resolver netip.Addr) int {
	if p.fragment {
		return p.answerInPieces()
	}
	transport := p.transport()
	if p.protocol != protocolUDP && p.protocol != protocolTCP {
		return len(p.data)
	}
	if len(transport) < 4 {
		return 0
	}
	if binary.BigEndian.Uint16(transport) != dnsPort {
		return len(p.data)
	}
	if p.protocol == protocolTCP {
		return m.streamLocked(p, resolver)
	}
	if len(transport) < udpHeaderLength {
		return 0
	}
	length := int(binary.BigEndian.Uint16(transport[4:]))
	if length < udpHeaderLength || length > len(transport) {
		return 0
	}
	size, changed := m.messageLocked(transport[udpHeaderLength:length], true, false)
	if size == 0 {
		return 0
	}
	if !changed {
		return len(p.data)
	}
	return p.resize(size)
}

// answerInPieces makes the first fragment of an answer a whole answer that
// has to be asked again over TCP, where it can be read. The other fragments
// are not delivered: nothing in them tells what they belong to.
func (p ipPacket) answerInPieces() int {
	if p.ipv4() {
		p.data[6], p.data[7] = 0, 0
	} else if header := p.transport(); len(header) >= fragmentHeaderLength && binary.BigEndian.Uint16(header[2:])>>3 == 0 {
		p.protocol, p.first = header[0], true
		p.data = p.data[:p.header+copy(header, header[fragmentHeaderLength:])]
		p.data[6] = p.protocol
	}
	transport := p.transport()
	if !p.first || p.protocol != protocolUDP || len(transport) < udpHeaderLength ||
		binary.BigEndian.Uint16(transport) != dnsPort || !isDNSAnswer(transport[udpHeaderLength:]) {
		return 0
	}
	message, _ := readDNSMessage(transport[udpHeaderLength:])
	if message.end == 0 {
		return 0
	}
	return p.resize(message.truncate())
}

// resize sets the length of the payload of a UDP packet, not longer than it
// was, and computes every length and checksum again.
func (p ipPacket) resize(size int) int {
	length := udpHeaderLength + size
	p.data = p.data[:p.header+length]
	binary.BigEndian.PutUint16(p.transport()[4:], uint16(length))
	if p.ipv4() {
		header := p.data[:p.header]
		binary.BigEndian.PutUint16(header[2:], uint16(len(p.data)))
		header[10], header[11] = 0, 0
		binary.BigEndian.PutUint16(header[10:], internetChecksum(header, 0))
	} else {
		binary.BigEndian.PutUint16(p.data[4:], uint16(length))
	}
	p.seal()
	return len(p.data)
}

// messageLocked rewrites one message in place and returns its new length, 0
// to refuse it. begun tells that its start is already delivered.
func (m *splitMap) messageLocked(wire []byte, udp, begun bool) (size int, changed bool) {
	if !isDNSAnswer(wire) {
		return len(wire), false
	}
	message, ok := readDNSMessage(wire)
	if !ok {
		if udp && wire[2]&dnsTruncated != 0 && message.end != 0 {
			return message.truncate(), true
		}
		return 0, false
	}
	if slices.ContainsFunc(message.questions, isDiscoveryName) {
		return message.strip(0), true
	}
	covered := m.names.coversMessage(&message)
	if covered && len(message.questions) != 1 {
		return message.strip(dnsCodeServerFailure), true // no resolver sends that
	}
	if covered && slices.ContainsFunc(message.records, func(record dnsRecord) bool { return record.answer }) {
		switch message.kind {
		case dnsTypeA:
			return m.addressesLocked(&message, udp), true
		case dnsTypeAAAA, dnsTypeSVCB, dnsTypeHTTPS, dnsTypeCNAME, dnsTypeDNAME, dnsTypeANY:
			// No substitute for IPv6; the addresses a service record suggests
			// are optional, and the system also asks for the A record.
			return message.strip(0), true
		}
	}
	if covered && slices.ContainsFunc(message.records, func(record dnsRecord) bool {
		return record.answer && record.owner != message.questions[0]
	}) {
		if size, ok = message.regroup(); ok {
			return size, true
		}
	}
	for index := range message.records {
		record := &message.records[index]
		// Beside the answer to another name, only what a covered one owns, and
		// not at the price of the whole answer.
		if covered || !begun && m.names.covers(record.owner) {
			changed = m.recordLocked(&message, record) || changed
		}
	}
	if changed {
		wire[3] &^= dnsAuthenticated
	}
	return len(wire), changed
}

// addressesLocked makes the answer to an A question its addresses alone, as
// if the name asked for had them itself.
func (m *splitMap) addressesLocked(message *dnsMessage, udp bool) int {
	var addresses [][4]byte
	ttl, full := uint32(splitMaxTTL), false
	for _, record := range message.records {
		if !record.answer {
			continue
		}
		if record.kind == dnsTypeA || record.kind == dnsTypeCNAME {
			ttl = min(ttl, binary.BigEndian.Uint32(message.wire[record.start+4:]))
		}
		if record.kind != dnsTypeA {
			continue
		}
		address, ok := m.addressLocked(record.data)
		if ok {
			addresses = append(addresses, address)
		} else {
			full = true
		}
	}
	switch {
	case len(addresses) > 0:
		// Some are enough: no need to ask for the others over TCP.
		return message.answer(addresses, ttl)
	case full:
		return message.strip(dnsCodeServerFailure)
	case udp && message.wire[2]&dnsTruncated != 0:
		return message.truncate()
	}
	return message.strip(message.wire[3] & dnsCode)
}

// addressLocked returns what the system gets for the data of an A record;
// false for nothing.
func (m *splitMap) addressLocked(data []byte) (address [4]byte, ok bool) {
	if len(data) != 4 {
		return address, false
	}
	if address = [4]byte(data); m.keeps(netip.AddrFrom4(address)) {
		return address, true
	}
	if address, ok = m.giveLocked(address); !ok && !m.reported {
		m.reported = true
		logCode(logWarn, logSplitTableFull)
	}
	return address, ok
}

// recordLocked rewrites a record in an answer to a question for something
// else than addresses, and reports whether it did.
func (m *splitMap) recordLocked(message *dnsMessage, record *dnsRecord) bool {
	kind := message.wire[record.start:]
	switch record.kind {
	case dnsTypeA:
		address, ok := m.addressLocked(record.data)
		if !ok {
			break
		}
		ttl := kind[4:8]
		if address == [4]byte(record.data) && binary.BigEndian.Uint32(ttl) <= splitMaxTTL {
			return false
		}
		copy(record.data, address[:])
		binary.BigEndian.PutUint32(ttl, min(splitMaxTTL, binary.BigEndian.Uint32(ttl)))
		return true
	case dnsTypeAAAA, dnsTypeSVCB, dnsTypeHTTPS:
	case dnsTypeCNAME, dnsTypeDNAME:
		// The names after it may point into its data, which stays.
		binary.BigEndian.PutUint16(kind, dnsTypeNULL)
		return true
	default:
		if !record.answer || record.owner == message.questions[0] {
			return false
		}
		// What the target of the alias has, with compressed names in its data.
		// The owner is then a pointer as well; no other form leaves room for
		// the name asked for.
		if record.start == record.name+2 {
			binary.BigEndian.PutUint16(message.wire[record.name:], dnsFirstQuestion)
			return true
		}
	}
	binary.BigEndian.PutUint16(kind, dnsTypeNULL) // a record nobody reads
	clear(record.data)
	return true
}

// streamLocked rewrites the messages of a TCP connection, whose lengths stay
// the same. A covered message is only changed when one segment holds it
// whole; otherwise its start has already left, and the connection ends there.
func (m *splitMap) streamLocked(p ipPacket, resolver netip.Addr) int {
	tcp := p.transport()
	if len(tcp) < tcpHeaderLength {
		return 0
	}
	header := int(tcp[12]>>4) * 4
	if header < tcpHeaderLength || header > len(tcp) {
		return 0
	}
	_, destination := p.addresses()
	local, _ := netip.AddrFromSlice(destination)
	key := splitStreamKey{resolver, netip.AddrPortFrom(local, binary.BigEndian.Uint16(tcp[2:]))}
	sequence, payload := binary.BigEndian.Uint32(tcp[4:]), tcp[header:]
	stream := m.streams[key]
	if tcp[13]&tcpSYN != 0 {
		if len(payload) > 0 {
			return 0
		}
		if stream == nil && len(m.streams) >= splitMaxStreams {
			forgetOne(m.streams, func(stream *splitStream) *splitUse { return &stream.splitUse })
		}
		stream = &splitStream{next: sequence + 1}
		m.useLocked(&stream.splitUse, tcp[13])
		m.streams[key] = stream
		return len(p.data)
	}
	if stream != nil {
		m.useLocked(&stream.splitUse, tcp[13])
	}
	if len(payload) == 0 {
		return len(p.data)
	}
	if stream == nil {
		return 0
	}
	if sequence != stream.next {
		// Sent again after its delivery, unless the first copy was rewritten;
		// anything else comes again in order.
		if int32(sequence+uint32(len(payload))-stream.next) <= 0 && !stream.changed {
			return len(p.data)
		}
		return 0
	}
	data := append(slices.Clone(stream.partial), payload...)
	start, changed := 0, false
	for len(data)-start >= 2 {
		end := start + 2 + int(binary.BigEndian.Uint16(data[start:]))
		if end > len(data) {
			break
		}
		message := data[start+2 : end]
		begin := start + 2 - len(stream.partial)
		size, altered := m.messageLocked(message, false, begin < 0)
		if size == 0 && len(message) > 0 || altered && begin < 0 {
			delete(m.streams, key)
			return 0
		}
		if altered {
			copy(payload[begin:], message)
			changed = true
		}
		start = end
	}
	stream.next += uint32(len(payload))
	stream.partial = slices.Clone(data[start:])
	if changed {
		stream.changed = true
		p.seal()
	}
	return len(p.data)
}

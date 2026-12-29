// SPDX-License-Identifier: MPL-2.0

package main

import (
	"encoding/binary"
	"net/netip"
)

// IPv4 and IPv6 datagrams of the DNS traffic in the tunnel: the engine's own
// questions (dnstap.go) and the answers of split-tunnel domains
// (splitdns.go). Only what they need: no IPv6 extension headers and no
// fragments; the parsers skip IPv4 options and refuse the rest. Replies are
// authenticated by the tunnel itself, so their checksum is not verified.

const (
	ipv4HeaderLength = 20
	ipv6HeaderLength = 40
	udpHeaderLength  = 8
	tcpHeaderLength  = 20
	icmpHeaderLength = 8
	tcpFIN           = 0x01
	tcpSYN           = 0x02
	tcpRST           = 0x04
	tcpACK           = 0x10
	protocolICMP     = 1
	protocolTCP      = 6
	protocolUDP      = 17
	protocolFragment = 44 // IPv6 fragment header

	fragmentHeaderLength = 8
	dnsPort              = 53
)

// buildUDPPacket returns the packet carrying payload from source to
// destination, which must be of the same family.
func buildUDPPacket(source, destination netip.AddrPort, payload []byte) ([]byte, bool) {
	src, dst := source.Addr(), destination.Addr()
	if !src.IsValid() || !dst.IsValid() || src.Is4() != dst.Is4() || src.Is4In6() || dst.Is4In6() ||
		src.Zone() != "" || dst.Zone() != "" || source.Port() == 0 || destination.Port() == 0 {
		return nil, false
	}
	header := ipv6HeaderLength
	if src.Is4() {
		header = ipv4HeaderLength
	}
	length := udpHeaderLength + len(payload)
	if header+length > 0xffff {
		return nil, false
	}
	packet := make([]byte, header+length)
	from, to := src.AsSlice(), dst.AsSlice()
	if src.Is4() {
		packet[0] = 0x45
		binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
		packet[6] = 0x40 // don't fragment; identification 0 (RFC 6864)
		packet[8] = 64
		packet[9] = protocolUDP
		copy(packet[12:16], from)
		copy(packet[16:20], to)
		binary.BigEndian.PutUint16(packet[10:], internetChecksum(packet[:ipv4HeaderLength], 0))
	} else {
		packet[0] = 0x60
		binary.BigEndian.PutUint16(packet[4:], uint16(length))
		packet[6] = protocolUDP
		packet[7] = 64
		copy(packet[8:24], from)
		copy(packet[24:40], to)
	}
	udp := packet[header:]
	binary.BigEndian.PutUint16(udp[0:], source.Port())
	binary.BigEndian.PutUint16(udp[2:], destination.Port())
	binary.BigEndian.PutUint16(udp[4:], uint16(length))
	copy(udp[udpHeaderLength:], payload)
	sum := internetChecksum(udp, pseudoHeaderSum(from, to, protocolUDP, length))
	if sum == 0 {
		sum = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:], sum)
	return packet, true
}

// parseUDPPacket reads an unfragmented IPv4 or IPv6 UDP packet. The
// payload aliases packet.
func parseUDPPacket(packet []byte) (source, destination netip.AddrPort, payload []byte, ok bool) {
	if len(packet) == 0 {
		return
	}
	var src, dst netip.Addr
	var udp []byte
	switch packet[0] >> 4 {
	case 4:
		if len(packet) < ipv4HeaderLength {
			return
		}
		header := int(packet[0]&0x0f) * 4
		total := int(binary.BigEndian.Uint16(packet[2:]))
		if header < ipv4HeaderLength || total < header+udpHeaderLength || total > len(packet) ||
			binary.BigEndian.Uint16(packet[6:])&0x3fff != 0 || packet[9] != protocolUDP {
			return
		}
		src = netip.AddrFrom4([4]byte(packet[12:16]))
		dst = netip.AddrFrom4([4]byte(packet[16:20]))
		udp = packet[header:total]
	case 6:
		if len(packet) < ipv6HeaderLength {
			return
		}
		total := ipv6HeaderLength + int(binary.BigEndian.Uint16(packet[4:]))
		if packet[6] != protocolUDP || total < ipv6HeaderLength+udpHeaderLength || total > len(packet) {
			return
		}
		src = netip.AddrFrom16([16]byte(packet[8:24]))
		dst = netip.AddrFrom16([16]byte(packet[24:40]))
		udp = packet[ipv6HeaderLength:total]
	default:
		return
	}
	length := int(binary.BigEndian.Uint16(udp[4:]))
	if length < udpHeaderLength || length > len(udp) {
		return
	}
	source = netip.AddrPortFrom(src, binary.BigEndian.Uint16(udp[0:]))
	destination = netip.AddrPortFrom(dst, binary.BigEndian.Uint16(udp[2:]))
	return source, destination, udp[udpHeaderLength:length], true
}

// hasIPHeader tells whether packet has at least the fixed header of its IP
// version.
func hasIPHeader(packet []byte) bool {
	if len(packet) == 0 {
		return false
	}
	switch packet[0] >> 4 {
	case 4:
		return len(packet) >= ipv4HeaderLength
	case 6:
		return len(packet) >= ipv6HeaderLength
	}
	return false
}

// udpFlow returns the source port and the destination of a UDP packet, or of
// the first fragment of one.
func udpFlow(packet []byte) (source uint16, destination netip.AddrPort, ok bool) {
	p, ok := parseIPPacket(packet)
	if !ok {
		return 0, netip.AddrPort{}, false
	}
	protocol, first, udp := p.protocol, p.first, p.transport()
	if !p.ipv4() && protocol == protocolFragment && len(udp) >= fragmentHeaderLength {
		protocol, first = udp[0], binary.BigEndian.Uint16(udp[2:])&0xfff8 == 0
		udp = udp[fragmentHeaderLength:]
	}
	if protocol != protocolUDP || !first || len(udp) < udpHeaderLength {
		return 0, netip.AddrPort{}, false
	}
	_, field := p.addresses()
	address, _ := netip.AddrFromSlice(field)
	return binary.BigEndian.Uint16(udp), netip.AddrPortFrom(address, binary.BigEndian.Uint16(udp[2:])), true
}

// ipPacket is a view of an IPv4 or IPv6 packet, cut to its length. header is
// the offset of what follows the IP header.
type ipPacket struct {
	data     []byte
	header   int
	protocol byte
	fragment bool // part of a datagram
	first    bool // carries the start of the datagram
}

func parseIPPacket(packet []byte) (p ipPacket, ok bool) {
	if len(packet) == 0 {
		return
	}
	switch packet[0] >> 4 {
	case 4:
		if len(packet) < ipv4HeaderLength {
			return
		}
		header, total := int(packet[0]&0x0f)*4, int(binary.BigEndian.Uint16(packet[2:]))
		if header < ipv4HeaderLength || total < header || total > len(packet) {
			return
		}
		flags := binary.BigEndian.Uint16(packet[6:])
		return ipPacket{data: packet[:total], header: header, protocol: packet[9],
			fragment: flags&0x3fff != 0, first: flags&0x1fff == 0}, true
	case 6:
		if len(packet) < ipv6HeaderLength {
			return
		}
		total := ipv6HeaderLength + int(binary.BigEndian.Uint16(packet[4:]))
		if total > len(packet) {
			return
		}
		fragment := packet[6] == protocolFragment
		return ipPacket{data: packet[:total], header: ipv6HeaderLength, protocol: packet[6],
			fragment: fragment, first: !fragment}, true
	}
	return
}

func (p ipPacket) ipv4() bool { return p.data[0]>>4 == 4 }

// addresses are the source and destination fields of the header.
func (p ipPacket) addresses() (source, destination []byte) {
	if p.ipv4() {
		return p.data[12:16], p.data[16:20]
	}
	return p.data[8:24], p.data[24:40]
}

// transport is what follows the IP header.
func (p ipPacket) transport() []byte { return p.data[p.header:] }

// checksumField locates the TCP or UDP checksum in the transport header; ok
// is false when the packet is too short for it, field nil when the protocol
// has none that covers the addresses, or when the field is in another
// fragment.
func (p ipPacket) checksumField() (field []byte, ok bool) {
	transport := p.transport()
	switch {
	case !p.first:
		return nil, true
	case p.protocol == protocolTCP:
		if len(transport) < tcpHeaderLength {
			return nil, false
		}
		return transport[16:18], true
	case p.protocol == protocolUDP:
		if len(transport) < udpHeaderLength {
			return nil, false
		}
		return transport[6:8], true
	}
	return nil, true
}

// seal computes the TCP or UDP checksum of an unfragmented packet again
// after a change of its payload.
func (p ipPacket) seal() {
	field, ok := p.checksumField()
	if !ok || field == nil {
		return
	}
	source, destination := p.addresses()
	transport := p.transport()
	field[0], field[1] = 0, 0
	sum := internetChecksum(transport, pseudoHeaderSum(source, destination, int(p.protocol), len(transport)))
	if sum == 0 && p.protocol == protocolUDP {
		sum = 0xffff
	}
	binary.BigEndian.PutUint16(field, sum)
}

// replaceAddress writes address over one of the address fields of an IPv4
// packet and updates the checksums that cover it. False: the packet is too
// short to be updated.
func (p ipPacket) replaceAddress(field []byte, address [4]byte) bool {
	checksum, ok := p.checksumField()
	if !ok {
		return false
	}
	previous := [4]byte(field)
	copy(field, address[:])
	updateChecksum(p.data[10:12], previous[:], address[:])
	if checksum == nil || p.protocol == protocolUDP && checksum[0]|checksum[1] == 0 {
		return true // UDP without a checksum stays so
	}
	updateChecksum(checksum, previous[:], address[:])
	if p.protocol == protocolUDP && checksum[0]|checksum[1] == 0 {
		checksum[0], checksum[1] = 0xff, 0xff
	}
	return true
}

// updateChecksum replaces previous by current under a checksum (RFC 1624).
func updateChecksum(checksum, previous, current []byte) {
	sum := uint64(^binary.BigEndian.Uint16(checksum))
	for i := 0; i+1 < len(previous); i += 2 {
		sum += uint64(^binary.BigEndian.Uint16(previous[i:])) + uint64(binary.BigEndian.Uint16(current[i:]))
	}
	binary.BigEndian.PutUint16(checksum, internetChecksum(nil, sum))
}

func internetChecksum(data []byte, initial uint64) uint16 {
	sum := initial
	for len(data) >= 2 {
		sum += uint64(binary.BigEndian.Uint16(data))
		data = data[2:]
	}
	if len(data) == 1 {
		sum += uint64(data[0]) << 8
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

func pseudoHeaderSum(source, destination []byte, protocol, length int) uint64 {
	var sum uint64
	for _, address := range [][]byte{source, destination} {
		for i := 0; i+1 < len(address); i += 2 {
			sum += uint64(binary.BigEndian.Uint16(address[i:]))
		}
	}
	return sum + uint64(protocol) + uint64(length)
}

// dnsQueryPacket is fuze_dns_packet_build: the packet of one DNS question
// from a tunnel address to port 53 of a resolver of the same family, from a
// random source port, for a tunnel whose packets the engine does not carry
// (OpenVPN). The caller hands it to that tunnel.
func dnsQueryPacket(sourceText, resolverText string, query []byte) ([]byte, int32) {
	source, err1 := netip.ParseAddr(sourceText)
	resolver, err2 := netip.ParseAddr(resolverText)
	if err1 != nil || err2 != nil || len(query) < 12 || len(query) > tapMaxQuery ||
		!source.IsGlobalUnicast() || !resolver.IsGlobalUnicast() {
		return nil, codeInvalidConfig
	}
	packet, ok := buildUDPPacket(netip.AddrPortFrom(source, tapSourcePort()), netip.AddrPortFrom(resolver, dnsPort), query)
	if !ok {
		return nil, codeInvalidConfig
	}
	return packet, codeOK
}

// dnsReplyPayload is fuze_dns_packet_reply: the DNS message of packet when
// it comes from the question's resolver port 53 to the question's source
// address and port, with the question's ID. The result aliases packet.
func dnsReplyPayload(question, packet []byte) ([]byte, bool) {
	asked, to, query, ok := parseUDPPacket(question)
	if !ok || to.Port() != dnsPort || len(query) < 12 {
		return nil, false
	}
	from, back, reply, ok := parseUDPPacket(packet)
	if !ok || from != to || back != asked || len(reply) < 12 || reply[0] != query[0] || reply[1] != query[1] {
		return nil, false
	}
	return reply, true
}

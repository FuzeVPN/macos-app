// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

var (
	splitResolver  = netip.MustParseAddrPort("10.64.0.1:53")
	splitResolver6 = netip.MustParseAddrPort("[fd00::1]:53")
	splitClient    = netip.MustParseAddrPort("10.66.0.2:50123")
	splitClient6   = netip.MustParseAddrPort("[fd00::2]:50123")
	splitPool      = netip.MustParsePrefix("240.96.0.0/17")
	splitServer    = netip.MustParseAddr("203.0.113.1") // www.example.com
)

const (
	typeA     = dnsmessage.TypeA
	typeAAAA  = dnsmessage.TypeAAAA
	typeHTTPS = dnsmessage.TypeHTTPS

	dnsTypeTXT = uint16(dnsmessage.TypeTXT)
)

func splitJSON(t testing.TB, mode string, edit func(config *splitConfig)) []byte {
	t.Helper()
	config := splitConfig{Mode: mode, Domains: []string{"example.com"}, Resolvers: []string{"10.64.0.1", "fd00::1"}, Direct: []string{}}
	if mode == "include" {
		config.Pool, config.Direct = splitPool.String(), []string{"192.168.0.0/16", "198.51.100.0/24"}
	}
	if edit != nil {
		edit(&config)
	}
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func openMap(t testing.TB) *splitMap {
	t.Helper()
	gate, err := newSplitGate(splitJSON(t, "include", nil))
	if err != nil {
		t.Fatal(err)
	}
	return gate.(*splitMap)
}

func name(text string) dnsmessage.Name { return dnsmessage.MustNewName(text + ".") }

func resource(owner string, body dnsmessage.ResourceBody) dnsmessage.Resource {
	return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: name(owner), Class: dnsmessage.ClassINET, TTL: 3600}, Body: body}
}

func recordA(owner, address string) dnsmessage.Resource {
	return resource(owner, &dnsmessage.AResource{A: netip.MustParseAddr(address).As4()})
}

func recordAAAA(owner, address string) dnsmessage.Resource {
	return resource(owner, &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr(address).As16()})
}

func recordCNAME(owner, target string) dnsmessage.Resource {
	return resource(owner, &dnsmessage.CNAMEResource{CNAME: name(target)})
}

func recordHTTPS(owner, target string) dnsmessage.Resource {
	body := &dnsmessage.HTTPSResource{SVCBResource: dnsmessage.SVCBResource{Priority: 1, Target: name(target)}}
	body.SetParam(dnsmessage.SVCParamALPN, []byte("\x02h2"))
	body.SetParam(dnsmessage.SVCParamIPv4Hint, []byte{203, 0, 113, 3, 203, 0, 113, 4})
	body.SetParam(dnsmessage.SVCParamIPv6Hint, netip.MustParseAddr("2001:db8::3").AsSlice())
	return resource(owner, body)
}

func recordSOA(owner string) dnsmessage.Resource {
	return resource(owner, &dnsmessage.SOAResource{NS: name("ns." + owner), MBox: name("admin." + owner), MinTTL: 300})
}

func pack(t testing.TB, message *dnsmessage.Message) []byte {
	t.Helper()
	wire, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

// packPlain is pack without compressed names, as some resolvers answer.
func packPlain(t testing.TB, message *dnsmessage.Message) []byte {
	t.Helper()
	builder := dnsmessage.NewBuilder(nil, message.Header)
	err := builder.StartQuestions()
	for _, question := range message.Questions {
		err = errors.Join(err, builder.Question(question))
	}
	err = errors.Join(err, builder.StartAnswers())
	for _, record := range message.Answers {
		switch body := record.Body.(type) {
		case *dnsmessage.CNAMEResource:
			err = errors.Join(err, builder.CNAMEResource(record.Header, *body))
		case *dnsmessage.TXTResource:
			err = errors.Join(err, builder.TXTResource(record.Header, *body))
		case *dnsmessage.MXResource:
			err = errors.Join(err, builder.MXResource(record.Header, *body))
		case *dnsmessage.SRVResource:
			err = errors.Join(err, builder.SRVResource(record.Header, *body))
		case *dnsmessage.SOAResource:
			err = errors.Join(err, builder.SOAResource(record.Header, *body))
		case *dnsmessage.AResource:
			err = errors.Join(err, builder.AResource(record.Header, *body))
		default:
			t.Fatal("unexpected record")
		}
	}
	wire, end := builder.Finish()
	if err = errors.Join(err, end); err != nil {
		t.Fatal(err)
	}
	return wire
}

func reply(kind dnsmessage.Type, asked string, answers ...dnsmessage.Resource) *dnsmessage.Message {
	return &dnsmessage.Message{
		Header: dnsmessage.Header{ID: 0x1234, Response: true, RecursionDesired: true, RecursionAvailable: true,
			AuthenticData: true},
		Questions: []dnsmessage.Question{{Name: name(asked), Type: kind, Class: dnsmessage.ClassINET}},
		Answers:   answers,
	}
}

func udpPacket(t testing.TB, source, destination netip.AddrPort, payload []byte) []byte {
	t.Helper()
	packet, ok := buildUDPPacket(source, destination, payload)
	if !ok {
		t.Fatal("cannot build the packet")
	}
	return packet
}

// tcpPacket returns an IPv4 segment with valid checksums.
func tcpPacket(source, destination netip.AddrPort, sequence uint32, flags byte, payload []byte) []byte {
	packet := make([]byte, ipv4HeaderLength+tcpHeaderLength, ipv4HeaderLength+tcpHeaderLength+len(payload))
	packet = append(packet, payload...)
	packet[0], packet[8], packet[9] = 0x45, 64, protocolTCP
	binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
	copy(packet[12:], source.Addr().AsSlice())
	copy(packet[16:], destination.Addr().AsSlice())
	tcp := packet[ipv4HeaderLength:]
	binary.BigEndian.PutUint16(tcp, source.Port())
	binary.BigEndian.PutUint16(tcp[2:], destination.Port())
	binary.BigEndian.PutUint32(tcp[4:], sequence)
	tcp[12], tcp[13] = tcpHeaderLength/4<<4, flags
	sealIPv4(packet)
	return packet
}

// icmpPacket returns an ICMP message of one 8-byte header and a body.
func icmpPacket(source, destination netip.Addr, kind byte, body []byte) []byte {
	packet := append(make([]byte, ipv4HeaderLength+icmpHeaderLength), body...)
	packet[0], packet[8], packet[9] = 0x45, 64, protocolICMP
	binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
	copy(packet[12:], source.AsSlice())
	copy(packet[16:], destination.AsSlice())
	packet[ipv4HeaderLength] = kind
	packet[ipv4HeaderLength+5] = 77 // identifier of an echo
	binary.BigEndian.PutUint16(packet[ipv4HeaderLength+2:], internetChecksum(packet[ipv4HeaderLength:], 0))
	sealIPv4(packet)
	return packet
}

func sealIPv4(packet []byte) {
	packet[10], packet[11] = 0, 0
	binary.BigEndian.PutUint16(packet[10:], internetChecksum(packet[:ipv4HeaderLength], 0))
	if p, ok := parseIPPacket(packet); ok {
		p.seal()
	}
}

// checkSums verifies every checksum of an unfragmented packet.
func checkSums(t testing.TB, packet []byte) {
	t.Helper()
	p, ok := parseIPPacket(packet)
	if !ok || len(p.data) != len(packet) {
		t.Fatal("wrong packet length")
	}
	if p.ipv4() && internetChecksum(packet[:p.header], 0) != 0 {
		t.Fatal("wrong IPv4 header checksum")
	}
	source, destination := p.addresses()
	transport := p.transport()
	switch p.protocol {
	case protocolUDP:
		if int(binary.BigEndian.Uint16(transport[4:])) != len(transport) {
			t.Fatal("wrong UDP length")
		}
		if transport[6]|transport[7] == 0 {
			return
		}
		fallthrough
	case protocolTCP:
		if internetChecksum(transport, pseudoHeaderSum(source, destination, int(p.protocol), len(transport))) != 0 {
			t.Fatal("wrong transport checksum")
		}
	case protocolICMP:
		if internetChecksum(transport, 0) != 0 {
			t.Fatal("wrong ICMP checksum")
		}
	}
}

func endpoints(t testing.TB, packet []byte) (source, destination netip.Addr) {
	t.Helper()
	p, ok := parseIPPacket(packet)
	if !ok {
		t.Fatal("unreadable packet")
	}
	from, to := p.addresses()
	source, _ = netip.AddrFromSlice(from)
	destination, _ = netip.AddrFromSlice(to)
	return source, destination
}

// receive passes a packet to the system and returns what is delivered.
func receive(t testing.TB, gate splitGate, packet []byte) []byte {
	t.Helper()
	packet = bytes.Clone(packet)
	packet = packet[:gate.inbound(packet, nil)]
	if len(packet) > 0 {
		checkSums(t, packet)
	}
	return packet
}

func send(t testing.TB, gate splitGate, packet []byte) []byte {
	t.Helper()
	packet = bytes.Clone(packet)
	packet = packet[:gate.outbound(packet)]
	if len(packet) > 0 {
		checkSums(t, packet)
	}
	return packet
}

// ask returns the answer the system reads, nil when it gets none.
func ask(t testing.TB, gate splitGate, message *dnsmessage.Message) *dnsmessage.Message {
	t.Helper()
	return readAnswer(t, receive(t, gate, udpPacket(t, splitResolver, splitClient, pack(t, message))))
}

func readAnswer(t testing.TB, packet []byte) *dnsmessage.Message {
	t.Helper()
	if len(packet) == 0 {
		return nil
	}
	_, _, wire, ok := parseUDPPacket(packet)
	var got dnsmessage.Message
	if !ok || got.Unpack(wire) != nil {
		t.Fatal("unreadable answer")
	}
	return &got
}

func addressesOf(message *dnsmessage.Message) (addresses []netip.Addr) {
	for _, record := range slices.Concat(message.Answers, message.Authorities, message.Additionals) {
		switch body := record.Body.(type) {
		case *dnsmessage.AResource:
			addresses = append(addresses, netip.AddrFrom4(body.A))
		case *dnsmessage.AAAAResource:
			addresses = append(addresses, netip.AddrFrom16(body.AAAA))
		}
	}
	return addresses
}

// substituteOf asks for a name and returns its only address, which must
// belong to the pool.
func substituteOf(t testing.TB, gate splitGate, host, address string) netip.Addr {
	t.Helper()
	got := addressesOf(ask(t, gate, reply(typeA, host, recordA(host, address))))
	if len(got) != 1 || !splitPool.Contains(got[0]) {
		t.Fatalf("%s has the addresses %v", host, got)
	}
	return got[0]
}

func TestSplitMapTranslatesASubdomain(t *testing.T) {
	gate := openMap(t)
	for _, host := range []string{"example.com", "www.example.com", "WWW.Example.COM", "a.b.example.com"} {
		if got := substituteOf(t, gate, host, "203.0.113.1"); got != substituteOf(t, gate, "example.com", "203.0.113.1") {
			t.Fatal("one address has two substitutes")
		}
	}
	substitute := substituteOf(t, gate, "www.example.com", "203.0.113.1")
	if substitute == substituteOf(t, gate, "www.example.com", "203.0.113.2") {
		t.Fatal("two addresses share a substitute")
	}

	local, remote := splitClient, netip.AddrPortFrom(substitute, 443)
	server := netip.AddrPortFrom(splitServer, 443)
	withoutChecksum := udpPacket(t, local, remote, []byte("datagram"))
	withoutChecksum[26], withoutChecksum[27] = 0, 0
	for index, packet := range [][]byte{
		tcpPacket(local, remote, 1, 0x02, nil), tcpPacket(local, remote, 1, 0x18, []byte("odd")),
		udpPacket(t, local, remote, []byte("datagram")), withoutChecksum, icmpPacket(local.Addr(), substitute, 8, []byte("ping")),
	} {
		sent := send(t, gate, packet)
		if from, to := endpoints(t, sent); from != local.Addr() || to != splitServer {
			t.Fatalf("packet %d went from %v to %v", index, from, to)
		}
		if index == 3 && sent[26]|sent[27] != 0 {
			t.Fatal("a checksum appeared")
		}
	}
	for index, packet := range [][]byte{
		tcpPacket(server, local, 1, 0x12, nil), udpPacket(t, server, local, []byte("datagram")),
		icmpPacket(splitServer, local.Addr(), 0, []byte("ping")),
	} {
		if from, to := endpoints(t, receive(t, gate, packet)); from != substitute || to != local.Addr() {
			t.Fatalf("packet %d came from %v to %v", index, from, to)
		}
	}
	stray := netip.AddrPortFrom(strayOf(gate, substitute), 443)
	if len(send(t, gate, tcpPacket(local, stray, 1, 0x02, nil))) != 0 {
		t.Fatal("an unknown substitute left")
	}
}

// A UDP checksum of zero would mean that there is none.
func TestSplitMapNeverWritesAZeroChecksum(t *testing.T) {
	gate := openMap(t)
	remote := netip.AddrPortFrom(substituteOf(t, gate, "www.example.com", "203.0.113.1"), 443)
	packet := udpPacket(t, splitClient, remote, []byte{0, 0})
	wrapped := false
	for payload := range 1 << 16 {
		sent := bytes.Clone(packet)
		binary.BigEndian.PutUint16(sent[28:], uint16(payload))
		sealIPv4(sent)
		if gate.outbound(sent) != len(sent) || sent[26]|sent[27] == 0 {
			t.Fatal("a checksum disappeared")
		}
		wrapped = wrapped || sent[26]&sent[27] == 0xff
	}
	if !wrapped {
		t.Fatal("the case was not met")
	}
}

// strayOf returns an address of the pool that was never given, in a gate
// that gave a few.
func strayOf(gate *splitMap, given netip.Addr) netip.Addr {
	offset := binary.BigEndian.Uint32(given.AsSlice()) - gate.pool
	return netip.AddrFrom4([4]byte(binary.BigEndian.AppendUint32(nil, gate.pool+(offset+9)%gate.size)))
}

// What has nothing to do with the listed domains is not touched.
func TestSplitMapLeavesTheRest(t *testing.T) {
	gate := openMap(t)
	substituteOf(t, gate, "www.example.com", "203.0.113.1")
	question := reply(typeA, "www.example.com")
	question.Response = false
	other := netip.MustParseAddrPort("203.0.113.9:443")
	for index, packet := range [][]byte{
		udpPacket(t, splitResolver, splitClient, pack(t, reply(typeA, "example.org", recordA("example.org", "203.0.113.1")))),
		udpPacket(t, splitResolver, splitClient, pack(t, reply(typeA, "notexample.com", recordA("notexample.com", "203.0.113.1")))),
		udpPacket(t, splitResolver, splitClient, pack(t, reply(typeAAAA, "example.com.evil.net", recordAAAA("example.com.evil.net", "2001:db8::1")))),
		udpPacket(t, splitResolver, splitClient, pack(t, reply(typeHTTPS, "example.org", recordHTTPS("example.org", "cdn.example.org")))),
		udpPacket(t, splitResolver, splitClient, pack(t, question)),
		udpPacket(t, splitResolver, splitClient, []byte("short")),
		udpPacket(t, netip.MustParseAddrPort("10.64.0.1:5353"), splitClient, pack(t, reply(typeA, "www.example.com", recordA("www.example.com", "203.0.113.1")))),
		udpPacket(t, other, splitClient, []byte("datagram")), tcpPacket(other, splitClient, 1, 0x10, []byte("data")),
		udpPacket(t, splitClient6, splitResolver6, []byte("datagram")),
		icmpPacket(splitResolver.Addr(), splitClient.Addr(), 0, []byte("ping")),
	} {
		if !bytes.Equal(receive(t, gate, packet), packet) || !bytes.Equal(send(t, gate, packet), packet) {
			t.Fatalf("packet %d was changed", index)
		}
	}
	for _, packet := range [][]byte{{0x45}, {0x60, 1}, {0}, bytes.Repeat([]byte{0x45}, 20)} {
		if gate.inbound(packet, nil) != len(packet) || gate.outbound(packet) != len(packet) {
			t.Fatal("an unreadable packet was changed")
		}
	}
}

// Addresses that lead nowhere outside the Mac, or that the provider routes,
// stay as they are; any other one gets a substitute.
func TestSplitMapKeepsDirectAddresses(t *testing.T) {
	gate := openMap(t)
	for address, kept := range map[string]bool{
		"0.0.0.0": true, "127.0.0.1": true, "224.0.0.1": true, "255.255.255.255": true, "10.64.0.1": true,
		"192.168.1.10": true, "198.51.100.77": true, "10.0.0.8": false, "169.254.1.1": false, "240.96.0.1": false,
	} {
		got := addressesOf(ask(t, gate, reply(typeA, "nas.example.com", recordA("nas.example.com", address))))
		if len(got) != 1 || (got[0].String() == address) != kept || !kept && !splitPool.Contains(got[0]) {
			t.Fatalf("%s became %v", address, got)
		}
	}
}

// The other ways to an address of a covered name are closed.
func TestSplitMapHidesOtherRecords(t *testing.T) {
	gate := openMap(t)
	denied := reply(typeAAAA, "www.example.com", recordCNAME("www.example.com", "cdn.net"))
	denied.RCode = dnsmessage.RCodeNameError
	for _, message := range []*dnsmessage.Message{
		reply(typeAAAA, "www.example.com", recordAAAA("www.example.com", "2001:db8::1")),
		reply(typeAAAA, "www.example.com", recordCNAME("www.example.com", "cdn.net"), recordAAAA("cdn.net", "2001:db8::1")),
		reply(typeHTTPS, "www.example.com", recordHTTPS("www.example.com", "edge.example.net")),
		reply(dnsmessage.TypeALL, "www.example.com", recordA("www.example.com", "203.0.113.1")),
		reply(dnsmessage.TypeCNAME, "www.example.com", recordCNAME("www.example.com", "cdn.net")),
		reply(dnsTypeDNAME, "example.com", resource("example.com", &dnsmessage.UnknownResource{Type: dnsTypeDNAME, Data: []byte("\x03cdn\x03net\x00")})),
		denied,
		reply(dnsmessage.TypeSVCB, "_dns.resolver.arpa", recordHTTPS("_dns.resolver.arpa", "dns.vpn.net")),
		reply(typeA, "use-application-dns.net", recordA("use-application-dns.net", "203.0.113.8")),
		// Another name that leads to a covered one.
		reply(typeAAAA, "shop.partner.net", recordCNAME("shop.partner.net", "shop.example.com"), recordAAAA("shop.example.com", "2001:db8::1")),
	} {
		got := ask(t, gate, message)
		if got == nil || got.RCode != dnsmessage.RCodeSuccess || got.ID != message.ID || got.AuthenticData || got.Truncated ||
			len(got.Questions) != 1 || len(got.Answers)+len(got.Authorities)+len(got.Additionals) != 0 {
			t.Fatalf("%v gave %v", message.Questions, got)
		}
	}
	// A denial goes through whole: the system keeps it as long as its SOA says.
	denial := reply(typeAAAA, "www.example.com")
	denial.Authorities = []dnsmessage.Resource{recordSOA("example.com")}
	if got := ask(t, gate, denial); len(got.Authorities) != 1 || got.Authorities[0].Header.Name != name("example.com") {
		t.Fatal("a denial lost its SOA record")
	}
	// Beside another question, the addresses are replaced or blanked.
	mail := reply(dnsmessage.TypeMX, "example.com", resource("example.com", &dnsmessage.MXResource{Pref: 1, MX: name("mx.example.com")}))
	mail.Additionals = []dnsmessage.Resource{recordA("mx.example.com", "203.0.113.7"), recordAAAA("mx.example.com", "2001:db8::7"), recordHTTPS("mx.example.com", "mx.example.com")}
	packet := receive(t, gate, udpPacket(t, splitResolver, splitClient, pack(t, mail)))
	if bytes.Contains(packet, netip.MustParseAddr("2001:db8::").AsSlice()[:8]) || bytes.Contains(packet, []byte{203, 0, 113}) {
		t.Fatal("a real address can still be read")
	}
	got := readAnswer(t, packet)
	if addresses := addressesOf(got); len(addresses) != 1 || !splitPool.Contains(addresses[0]) || len(got.Answers) != 1 || len(got.Additionals) != 3 {
		t.Fatalf("the additional section holds %v", addresses)
	}
}

// The system would ask for the target of an alias by itself, possibly outside
// the tunnel: every record is given to the name asked for, and no answer
// names a target.
func TestSplitMapHidesAliases(t *testing.T) {
	gate := openMap(t)
	text := func(owner string) dnsmessage.Resource {
		return resource(owner, &dnsmessage.TXTResource{TXT: []string{"v=1"}})
	}
	denied := reply(typeA, "www.example.com", recordCNAME("www.example.com", "cdn.net"))
	denied.RCode = dnsmessage.RCodeNameError
	denied.Authorities = []dnsmessage.Resource{recordSOA("cdn.net")}
	for index, tc := range []struct {
		message *dnsmessage.Message
		records int // of the answer, that can be read
	}{
		{reply(typeA, "www.example.com", recordA("edge.cdn.net", "203.0.113.5"), recordA("edge.cdn.net", "203.0.113.6"),
			recordCNAME("mid.cdn.net", "edge.cdn.net"), recordCNAME("www.example.com", "mid.cdn.net")), 2},
		{reply(typeA, "shop.partner.net", recordCNAME("shop.partner.net", "shop.example.com"),
			recordCNAME("shop.example.com", "shop.host.net"), recordA("shop.host.net", "203.0.113.5")), 1},
		{denied, 0},
		{reply(dnsmessage.TypeTXT, "www.example.com", recordCNAME("www.example.com", "cdn.net"), text("cdn.net"), text("cdn.net")), 2},
		{reply(dnsmessage.TypeTXT, "www.example.com", text("www.example.com")), 1},
	} {
		got := ask(t, gate, tc.message)
		if got.RCode != tc.message.RCode {
			t.Fatalf("answer %d has the code %v", index, got.RCode)
		}
		records := 0
		for _, record := range got.Answers {
			switch record.Header.Type {
			case dnsmessage.TypeCNAME:
				t.Fatalf("answer %d names a target", index)
			case dnsTypeNULL:
				continue
			}
			records++
			if record.Header.Name != got.Questions[0].Name || record.Header.Class != dnsmessage.ClassINET {
				t.Fatalf("answer %d gives a record to %v", index, record.Header)
			}
		}
		if records != tc.records {
			t.Fatalf("answer %d has %d records", index, records)
		}
		for _, address := range addressesOf(got) {
			if !splitPool.Contains(address) {
				t.Fatalf("answer %d gives %v", index, address)
			}
		}
	}
	// What a target has stays readable, however the resolver writes it.
	for _, body := range []dnsmessage.ResourceBody{
		&dnsmessage.TXTResource{TXT: []string{"v=1"}},
		&dnsmessage.MXResource{Pref: 1, MX: name("mx.cdn.net")},
		&dnsmessage.SRVResource{Port: 5060, Target: name("sip.cdn.net")},
		&dnsmessage.SOAResource{NS: name("ns.cdn.net"), MBox: name("admin.cdn.net"), MinTTL: 300},
	} {
		record := resource("cdn.net", body)
		message := reply(dnsmessage.Type(kindOf(t, record)), "www.example.com", recordCNAME("www.example.com", "cdn.net"), record, record)
		message.Truncated = true
		message.Authorities = []dnsmessage.Resource{resource("cdn.net", &dnsmessage.TXTResource{TXT: []string{"v=2"}})}
		for index, wire := range [][]byte{pack(t, message), packPlain(t, message)} {
			got := readAnswer(t, receive(t, gate, udpPacket(t, splitResolver, splitClient, wire)))
			kept := slices.DeleteFunc(got.Answers, func(record dnsmessage.Resource) bool { return record.Header.Type == dnsTypeNULL })
			if len(kept) != 2 || !got.Truncated || got.AuthenticData {
				t.Fatalf("form %d of %v gave %v", index, record, got)
			}
			for _, record := range kept {
				if record.Header.Name != name("www.example.com") || record.Header.TTL != 3600 || record.Body.GoString() != body.GoString() {
					t.Fatalf("form %d of %v gave %v", index, body, record)
				}
			}
		}
	}
	// Whole over TCP too, and never with an address.
	mixed := reply(dnsmessage.TypeTXT, "www.example.com", recordCNAME("www.example.com", "cdn.net"), text("cdn.net"), recordA("cdn.net", "203.0.113.5"))
	stream := framed(packPlain(t, mixed), pack(t, reply(typeA, "example.org")))
	got := segments(t, gate, splitClient, stream)[0]
	var message dnsmessage.Message
	if len(got) != len(stream) || message.Unpack(got[2:]) != nil || len(message.Answers) != 1 || bytes.Contains(got, []byte{203, 0, 113}) {
		t.Fatalf("got %v", message)
	}
	rooted := reply(dnsmessage.TypeTXT, "www.example.com", text("cdn.net"))
	rooted.Answers[0].Header.Name = dnsmessage.MustNewName(".")
	if got := ask(t, gate, rooted); len(got.Answers) != 1 || got.Answers[0].Header.Type != dnsTypeNULL {
		t.Fatalf("got %v", got)
	}
	// A compressed name in the data cannot move, and an owner written whole
	// leaves no room.
	wire := pack(t, reply(dnsmessage.TypeMX, "www.example.com", recordCNAME("www.example.com", "cdn.net")))
	binary.BigEndian.PutUint16(wire[6:], 2)
	wire = append(wire, "\x03cdn\x03net\x00\x00\x0f\x00\x01\x00\x00\x00\x09\x00\x04\x00\x01\xc0\x0c"...)
	blank := readAnswer(t, receive(t, gate, udpPacket(t, splitResolver, splitClient, wire)))
	if len(blank.Answers) != 2 || blank.Answers[0].Header.Type != dnsTypeNULL || blank.Answers[1].Header.Type != dnsTypeNULL {
		t.Fatalf("got %v", blank)
	}
	// The target itself is another name: nobody has to ask for it.
	other := udpPacket(t, splitResolver, splitClient, pack(t, reply(typeA, "edge.cdn.net", recordA("edge.cdn.net", "203.0.113.5"))))
	if !bytes.Equal(receive(t, gate, other), other) {
		t.Fatal("the target of an alias is covered")
	}
}

// kindOf reads the type back: Pack sets it from the body.
func kindOf(t testing.TB, record dnsmessage.Resource) uint16 {
	t.Helper()
	message, ok := readDNSMessage(pack(t, reply(typeA, "example.org", record)))
	if !ok {
		t.Fatal("unreadable record")
	}
	return message.records[0].kind
}

// A listed domain often runs the name servers of others: an answer that only
// tells about them stays, except for their addresses.
func TestSplitMapLeavesOtherZones(t *testing.T) {
	gate := openMap(t)
	message := reply(typeA, "example.org", recordA("example.org", "203.0.113.1"))
	message.Authorities = []dnsmessage.Resource{resource("example.org", &dnsmessage.NSResource{NS: name("ns.example.com")})}
	packet := udpPacket(t, splitResolver, splitClient, pack(t, message))
	if !bytes.Equal(receive(t, gate, packet), packet) {
		t.Fatal("the answer was changed")
	}
	message.Additionals = []dnsmessage.Resource{recordA("ns.example.org", "203.0.113.2"),
		recordA("ns.example.com", "203.0.113.3"), recordAAAA("ns.example.com", "2001:db8::3")}
	got := ask(t, gate, message)
	addresses := addressesOf(got)
	if len(addresses) != 3 || addresses[0] != splitServer || addresses[1].String() != "203.0.113.2" ||
		!splitPool.Contains(addresses[2]) || got.AuthenticData {
		t.Fatalf("got %v", addresses)
	}
	// In pieces, the answer matters more.
	stream := framed(pack(t, message))
	if parts := segments(t, gate, splitClient, stream[:30], stream[30:]); !bytes.Equal(slices.Concat(parts...), stream) {
		t.Fatal("the answer did not pass in pieces")
	}
}

// Any lifetime on the way to an address counts, and none is long.
func TestSplitMapBoundsTheCaches(t *testing.T) {
	gate := openMap(t)
	short := recordCNAME("www.example.com", "cdn.net")
	short.Header.TTL = 5
	for want, records := range map[uint32][]dnsmessage.Resource{
		splitMaxTTL: {recordA("www.example.com", "203.0.113.1")},
		5:           {short, recordA("cdn.net", "203.0.113.1")},
	} {
		if got := ask(t, gate, reply(typeA, "www.example.com", records...)); got.Answers[0].Header.TTL != want || got.AuthenticData {
			t.Fatalf("unexpected answer %v", got)
		}
	}
	mail := reply(dnsmessage.TypeMX, "example.com")
	mail.Additionals = []dnsmessage.Resource{recordA("nas.example.com", "192.168.1.10")}
	if got := ask(t, gate, mail); got.Additionals[0].Header.TTL != splitMaxTTL {
		t.Fatalf("unexpected answer %v", got)
	}
}

// A truncated answer is used with the addresses it has; without any, it is
// asked again over TCP and carries no real address.
func TestSplitMapTruncatedAnswers(t *testing.T) {
	gate := openMap(t)
	some := reply(typeA, "www.example.com", recordA("www.example.com", "203.0.113.1"))
	some.Truncated = true
	if got := ask(t, gate, some); got.Truncated || !splitPool.Contains(addressesOf(got)[0]) {
		t.Fatalf("got %v", got)
	}
	none := reply(typeA, "www.example.com", recordCNAME("www.example.com", "cdn.net"))
	none.Truncated = true
	if got := ask(t, gate, none); !got.Truncated || len(got.Answers) != 0 {
		t.Fatalf("got %v", got)
	}
	wire := pack(t, some)
	cut := udpPacket(t, splitResolver, splitClient, wire[:len(wire)-2])
	if got := readAnswer(t, receive(t, gate, cut)); got == nil || !got.Truncated || len(got.Answers) != 0 {
		t.Fatalf("got %v", got)
	}
	wire[2] &^= dnsTruncated
	if len(receive(t, gate, udpPacket(t, splitResolver, splitClient, wire[:len(wire)-2]))) != 0 {
		t.Fatal("an unreadable answer was delivered")
	}
}

// Messages no resolver sends give no address either.
func TestSplitMapOddAnswers(t *testing.T) {
	gate := openMap(t)
	double := reply(typeA, "example.org", recordA("example.org", "203.0.113.1"), recordA("www.example.com", "203.0.113.1"))
	double.Questions = append(double.Questions, dnsmessage.Question{Name: name("www.example.com"), Type: typeA, Class: dnsmessage.ClassINET})
	rooted := reply(typeA, "www.example.com", resource("www.example.com", &dnsmessage.AResource{A: splitServer.As4()}))
	rooted.Answers[0].Header.Name = dnsmessage.MustNewName(".")
	short := reply(typeA, "www.example.com", resource("www.example.com", &dnsmessage.UnknownResource{Type: typeA, Data: []byte{203, 0, 113}}))
	for index, message := range []*dnsmessage.Message{double, rooted, short} {
		if got := ask(t, gate, message); got.RCode != dnsmessage.RCodeServerFailure || len(got.Answers) != 0 {
			t.Fatalf("answer %d gave %v", index, got)
		}
	}
	beside := reply(typeA, "www.example.com", recordA("www.example.com", "203.0.113.1"))
	beside.Additionals = []dnsmessage.Resource{recordA("ns.example.com", "203.0.113.2")}
	if got := ask(t, gate, beside); len(got.Answers) != 1 || len(got.Additionals) != 0 {
		t.Fatalf("got %v", got)
	}
}

func TestSplitMapOverIPv6Resolvers(t *testing.T) {
	gate := openMap(t)
	for _, message := range []*dnsmessage.Message{
		reply(typeA, "www.example.com", recordA("www.example.com", "203.0.113.1")),
		reply(typeAAAA, "www.example.com", recordAAAA("www.example.com", "2001:db8::1")),
	} {
		got := readAnswer(t, receive(t, gate, udpPacket(t, splitResolver6, splitClient6, pack(t, message))))
		if addresses := addressesOf(got); len(addresses) > 1 || len(addresses) == 1 && !splitPool.Contains(addresses[0]) {
			t.Fatalf("got %v", addresses)
		}
	}
	// Without its fragment header, the first fragment is an answer to ask
	// again over TCP.
	whole := udpPacket(t, splitResolver6, splitClient6, pack(t, reply(typeA, "example.org", recordA("example.org", "203.0.113.1"))))
	fragment := func(next byte, position uint16, payload []byte) []byte {
		part := append(bytes.Clone(whole[:40]), next, 0, 0, 0, 0, 0, 0, 9)
		binary.BigEndian.PutUint16(part[42:], position)
		part = append(part, payload...)
		part[6] = protocolFragment
		binary.BigEndian.PutUint16(part[4:], uint16(len(part)-40))
		return part
	}
	got := readAnswer(t, receive(t, gate, fragment(protocolUDP, 1, whole[40:80])))
	if got == nil || !got.Truncated || got.Questions[0].Name != name("example.org") || len(got.Answers) != 0 {
		t.Fatalf("got %v", got)
	}
	for index, other := range [][]byte{fragment(protocolUDP, 8, whole[40:80]), fragment(protocolTCP, 1, whole[40:80]),
		fragment(protocolUDP, 1, whole[40:60]), fragment(protocolUDP, 1, nil)[:44]} {
		binary.BigEndian.PutUint16(other[4:], uint16(len(other)-40))
		if gate.inbound(other, nil) != 0 {
			t.Fatalf("fragment %d of an answer was delivered", index)
		}
	}
}

// An answer in fragments cannot be read: the system asks again over TCP.
func TestSplitMapFragmentedAnswers(t *testing.T) {
	gate := openMap(t)
	fragment := func(whole []byte, start, end int) []byte {
		part := append(bytes.Clone(whole[:20]), whole[20+start:min(20+end, len(whole))]...)
		binary.BigEndian.PutUint16(part[2:], uint16(len(part)))
		flags := uint16(start / 8)
		if 20+end < len(whole) {
			flags |= 0x2000
		}
		binary.BigEndian.PutUint16(part[6:], flags)
		part[10], part[11] = 0, 0
		binary.BigEndian.PutUint16(part[10:], internetChecksum(part[:20], 0))
		return part
	}
	long := strings.Repeat("x", 200)
	for _, host := range []string{"www.example.com", "example.org"} {
		message := reply(typeA, host, recordA(host, "203.0.113.1"), resource(host, &dnsmessage.TXTResource{TXT: []string{long, long}}))
		whole := udpPacket(t, splitResolver, splitClient, pack(t, message))
		got := readAnswer(t, receive(t, gate, fragment(whole, 0, 160)))
		if got == nil || !got.Truncated || got.ID != message.ID || len(got.Questions) != 1 || len(got.Answers) != 0 {
			t.Fatalf("%s: got %v", host, got)
		}
		if len(receive(t, gate, fragment(whole, 160, 1000))) != 0 {
			t.Fatal("the end of an answer was delivered")
		}
		later := fragment(whole, 0, 160)
		later[7] = 20
		sealIPv4(later)
		for _, other := range [][]byte{later, fragment(whole, 0, 8), fragment(whole, 0, 24),
			fragment(udpPacket(t, netip.AddrPortFrom(splitResolver.Addr(), 54), splitClient, whole[28:]), 0, 160)} {
			if gate.inbound(other, nil) != 0 {
				t.Fatal("an unreadable fragment was delivered")
			}
		}
	}
}

// ICMP errors quote a packet: both its addresses must be the ones the
// receiver knows, or path MTU discovery and refusals are lost.
func TestSplitMapTranslatesQuotedPackets(t *testing.T) {
	gate := openMap(t)
	substitute := substituteOf(t, gate, "www.example.com", "203.0.113.1")
	router := splitResolver.Addr() // the gateway is often the resolver
	left := tcpPacket(splitClient, netip.AddrPortFrom(splitServer, 443), 1, 0x10, []byte("data"))
	got := receive(t, gate, icmpPacket(router, splitClient.Addr(), 3, left[:28]))
	quoted := got[28:]
	if from, _ := endpoints(t, got); from != router || netip.AddrFrom4([4]byte(quoted[16:20])) != substitute ||
		internetChecksum(quoted[:20], 0) != 0 {
		t.Fatal("the quoted packet is not the one the system sent")
	}
	seen := udpPacket(t, netip.AddrPortFrom(substitute, 443), splitClient, []byte("datagram"))
	sent := send(t, gate, icmpPacket(splitClient.Addr(), substitute, 3, seen[:28]))
	quoted = sent[28:]
	if _, to := endpoints(t, sent); to != splitServer || netip.AddrFrom4([4]byte(quoted[12:16])) != splitServer ||
		internetChecksum(quoted[:20], 0) != 0 {
		t.Fatal("the quoted packet is not the one the server sent")
	}
	for _, short := range [][]byte{left[:19], bytes.Repeat([]byte{0x4f}, 20), bytes.Repeat([]byte{0x60}, 40)} {
		receive(t, gate, icmpPacket(router, splitClient.Addr(), 3, short))
		send(t, gate, icmpPacket(splitClient.Addr(), substitute, 3, short))
	}
}

func TestSplitMapTranslatesFragments(t *testing.T) {
	gate := openMap(t)
	substitute := substituteOf(t, gate, "www.example.com", "203.0.113.1")
	whole := udpPacket(t, splitClient, netip.AddrPortFrom(substitute, 443), bytes.Repeat([]byte("fragment"), 40))
	first, last := bytes.Clone(whole[:20+160]), append(bytes.Clone(whole[:20]), whole[20+160:]...)
	for index, part := range [][]byte{first, last} {
		binary.BigEndian.PutUint16(part[2:], uint16(len(part)))
		part[6], part[7] = []byte{0x20, 0}[index], []byte{0, 20}[index]
		part[10], part[11] = 0, 0
		binary.BigEndian.PutUint16(part[10:], internetChecksum(part[:20], 0))
		if gate.outbound(part) != len(part) || internetChecksum(part[:20], 0) != 0 {
			t.Fatal("a fragment was refused")
		}
		if _, to := endpoints(t, part); to != splitServer {
			t.Fatal("a fragment kept the substitute")
		}
	}
	joined := append(bytes.Clone(first), last[20:]...)
	joined[6] = 0
	binary.BigEndian.PutUint16(joined[2:], uint16(len(joined)))
	joined[10], joined[11] = 0, 0
	binary.BigEndian.PutUint16(joined[10:], internetChecksum(joined[:20], 0))
	checkSums(t, joined)
	// Too short to be translated.
	tiny := tcpPacket(splitClient, netip.AddrPortFrom(substitute, 443), 1, 2, nil)[:28]
	back := tcpPacket(netip.AddrPortFrom(splitServer, 443), splitClient, 1, 2, nil)[:28]
	tiny[3], back[3] = 28, 28
	if gate.outbound(tiny) != 0 || gate.inbound(back, nil) != 0 {
		t.Fatal("a packet without its checksum passed")
	}
}

// The provider routes the addresses of the listed names themselves too, for
// the applications that do not ask the system: their connections keep the
// real address, beside those that use the substitute.
func TestSplitMapKeepsDirectConnections(t *testing.T) {
	gate := openMap(t)
	gate.route(splitServer)
	server := netip.AddrPortFrom(splitServer, 443)
	direct := netip.MustParseAddrPort("10.66.0.2:50001")
	other := netip.MustParseAddrPort("10.66.0.2:50002")
	packet := tcpPacket(direct, server, 1, 2, nil)
	if !bytes.Equal(send(t, gate, packet), packet) {
		t.Fatal("a direct connection was changed")
	}
	substitute := substituteOf(t, gate, "www.example.com", "203.0.113.1")
	send(t, gate, tcpPacket(other, netip.AddrPortFrom(substitute, 443), 1, 2, nil))
	from := func(local netip.AddrPort) netip.Addr {
		source, _ := endpoints(t, receive(t, gate, tcpPacket(server, local, 1, 0x12, nil)))
		return source
	}
	if from(direct) != splitServer || from(other) != substitute {
		t.Fatal("two connections were mixed up")
	}
	// An error about the direct connection, then the port used again.
	refused := receive(t, gate, icmpPacket(splitResolver.Addr(), direct.Addr(), 3, packet[:28]))
	if netip.AddrFrom4([4]byte(refused[44:48])) != splitServer {
		t.Fatal("an error about a direct connection was translated")
	}
	send(t, gate, tcpPacket(direct, netip.AddrPortFrom(substitute, 443), 1, 2, nil))
	if from(direct) != substitute {
		t.Fatal("a port used again kept the old connection")
	}
}

// A long datagram comes in fragments, and only the first one tells its ports:
// they all keep the address of its connection, or the system cannot join them.
func TestSplitMapKeepsFragmentsTogether(t *testing.T) {
	gate := openMap(t)
	gate.route(splitServer)
	server := netip.AddrPortFrom(splitServer, 4500)
	direct := netip.MustParseAddrPort("10.66.0.2:50001")
	other := netip.MustParseAddrPort("10.66.0.2:50002")
	send(t, gate, udpPacket(t, direct, server, []byte("question")))
	substitute := substituteOf(t, gate, "www.example.com", "203.0.113.1")
	send(t, gate, udpPacket(t, other, netip.AddrPortFrom(substitute, 4500), []byte("question")))
	fragments := func(local netip.AddrPort, id uint16) (parts [2][]byte) {
		whole := udpPacket(t, server, local, bytes.Repeat([]byte("fragment"), 200))
		parts[0], parts[1] = bytes.Clone(whole[:20+1360]), append(bytes.Clone(whole[:20]), whole[20+1360:]...)
		for index, part := range parts {
			binary.BigEndian.PutUint16(part[2:], uint16(len(part)))
			binary.BigEndian.PutUint16(part[4:], id)
			binary.BigEndian.PutUint16(part[6:], []uint16{0x2000, 1360 / 8}[index])
			part[10], part[11] = 0, 0
			binary.BigEndian.PutUint16(part[10:], internetChecksum(part[:20], 0))
		}
		return parts
	}
	from := func(part []byte) netip.Addr {
		part = bytes.Clone(part)
		if gate.inbound(part, nil) != len(part) || internetChecksum(part[:20], 0) != 0 {
			t.Fatal("a fragment was refused")
		}
		source, _ := endpoints(t, part)
		return source
	}
	// The other connection gets the identifier of the first one afterwards.
	for index, tc := range []struct {
		local netip.AddrPort
		want  netip.Addr
	}{{direct, splitServer}, {other, substitute}, {direct, splitServer}} {
		for _, part := range fragments(tc.local, 7) {
			if got := from(part); got != tc.want {
				t.Fatalf("datagram %d: a fragment came from %v", index, got)
			}
		}
	}
	// Several datagrams at once, more than are remembered in the end.
	for id := uint16(100); id < 300; id += 2 {
		one, two := fragments(direct, id), fragments(direct, id+1)
		for _, part := range [][]byte{one[0], two[0], one[1], two[1]} {
			if from(part) != splitServer {
				t.Fatal("a fragment was translated")
			}
		}
	}
}

// The table of the direct connections forgets those that ended, then those
// that are silent: a live one would be reset.
func TestSplitMapForgetsDirectConnections(t *testing.T) {
	gate := openMap(t)
	gate.route(splitServer)
	substituteOf(t, gate, "www.example.com", "203.0.113.1")
	server := netip.AddrPortFrom(splitServer, 443)
	local := func(port int) netip.AddrPort { return netip.AddrPortFrom(splitClient.Addr(), uint16(port)) }
	direct := func(port int) bool {
		source, _ := endpoints(t, receive(t, gate, tcpPacket(server, local(port), 1, 0x10, nil)))
		return source == splitServer
	}
	open := func(port int) { send(t, gate, tcpPacket(local(port), server, 1, tcpSYN, nil)) }
	for port := range splitMaxFlows {
		open(1 + port)
	}
	send(t, gate, tcpPacket(local(9), server, 2, tcpFIN|0x10, nil))
	receive(t, gate, tcpPacket(server, local(7), 2, tcpRST, nil))
	send(t, gate, tcpPacket(local(8), server, 2, tcpFIN|0x10, nil))
	open(8) // used again
	send(t, gate, tcpPacket(local(9), server, 3, 0x10, nil))
	open(5001)
	open(5002)
	if direct(7) || direct(9) || len(gate.flows) != splitMaxFlows {
		t.Fatal("a connection that ended was kept")
	}
	if !direct(1) || !direct(8) {
		t.Fatal("a live connection was forgotten")
	}
	open(5003)
	if direct(2) || !direct(1) || !direct(3) || !direct(5001) {
		t.Fatal("the wrong connection was forgotten")
	}
	for port := range splitMaxFlows {
		open(10000 + port)
		if !direct(1) {
			t.Fatal("a connection that only receives was forgotten")
		}
	}
}

// A full table answers with a failure: the system must not turn to another
// resolver, and no real address may come out.
func TestSplitMapFullTables(t *testing.T) {
	logs := recordLogs(t)
	gate := openMap(t)
	first := substituteOf(t, gate, "www.example.com", "203.0.113.1")
	for place := uint32(len(gate.given)); place < gate.size; place++ {
		gate.giveLocked([4]byte(binary.BigEndian.AppendUint32(nil, 0x0b000000+place)))
	}
	for range 2 {
		got := ask(t, gate, reply(typeA, "new.example.com", recordA("new.example.com", "203.0.113.200")))
		if got.RCode != dnsmessage.RCodeServerFailure || len(got.Answers) != 0 {
			t.Fatalf("got %v", got)
		}
	}
	if substituteOf(t, gate, "www.example.com", "203.0.113.1") != first {
		t.Fatal("an older substitute was lost")
	}
	// The addresses that have one are enough.
	some := ask(t, gate, reply(typeA, "www.example.com", recordA("www.example.com", "203.0.113.200"), recordA("www.example.com", "203.0.113.1")))
	if got := addressesOf(some); len(got) != 1 || got[0] != first {
		t.Fatalf("got %v", got)
	}
	mail := reply(dnsmessage.TypeMX, "example.com")
	mail.Additionals = []dnsmessage.Resource{recordA("mx.example.com", "203.0.113.200")}
	if got := addressesOf(ask(t, gate, mail)); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
	if got := logs.all(); !slices.Equal(got, []string{logSplitTableFull}) {
		t.Fatalf("logged %v", got)
	}
}

// Once the pool is used up, the substitutes nobody uses any more serve
// again; those an answer or a packet still uses stay.
func TestSplitMapReusesIdleSubstitutes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gate := openMap(t)
		host := func(index int) (string, string) {
			return fmt.Sprintf("h%d.example.com", index), fmt.Sprintf("203.0.113.%d", index)
		}
		var given []netip.Addr
		for index := range 4 {
			name, address := host(index)
			given = append(given, substituteOf(t, gate, name, address))
		}
		for place := uint32(len(gate.given)); place < gate.size; place++ {
			gate.giveLocked([4]byte(binary.BigEndian.AppendUint32(nil, 0x0b000000+place)))
		}
		time.Sleep(splitIdle - time.Second)
		sent := send(t, gate, tcpPacket(splitClient, netip.AddrPortFrom(given[0], 443), 1, 2, nil))
		if _, to := endpoints(t, sent); to.String() != "203.0.113.0" {
			t.Fatalf("the packet reached %v", to)
		}
		receive(t, gate, tcpPacket(netip.MustParseAddrPort("203.0.113.1:443"), splitClient, 1, 0x10, nil))
		substituteOf(t, gate, "h2.example.com", "203.0.113.2")
		got := ask(t, gate, reply(typeA, "new.example.com", recordA("new.example.com", "203.0.113.200")))
		if got.RCode != dnsmessage.RCodeServerFailure {
			t.Fatal("a substitute was taken back too early")
		}
		time.Sleep(time.Second)
		if got := substituteOf(t, gate, "new.example.com", "203.0.113.200"); got != given[3] {
			t.Fatalf("%v was given, not %v", got, given[3])
		}
		if _, known := gate.forward[[4]byte{203, 0, 113, 3}]; known || uint32(len(gate.forward)) != gate.size {
			t.Fatal("the previous address still has its substitute")
		}
		for index := range 3 {
			if name, address := host(index); substituteOf(t, gate, name, address) != given[index] {
				t.Fatalf("substitute %d was taken back", index)
			}
		}
		if substituteOf(t, gate, "h3.example.com", "203.0.113.3") == given[3] {
			t.Fatal("a substitute serves twice")
		}
	})
}

func framed(messages ...[]byte) (stream []byte) {
	for _, message := range messages {
		stream = append(binary.BigEndian.AppendUint16(stream, uint16(len(message))), message...)
	}
	return stream
}

// segments passes the parts of a TCP stream and returns what was delivered.
func segments(t *testing.T, gate splitGate, local netip.AddrPort, parts ...[]byte) (delivered [][]byte) {
	t.Helper()
	sequence := uint32(0xffffff00) // wraps
	if len(receive(t, gate, tcpPacket(splitResolver, local, sequence, 0x12, nil))) == 0 {
		t.Fatal("no connection")
	}
	sequence++
	for _, part := range parts {
		packet := receive(t, gate, tcpPacket(splitResolver, local, sequence, 0x18, part))
		if len(packet) > 0 {
			packet = packet[40:]
		}
		delivered = append(delivered, packet)
		sequence += uint32(len(part))
	}
	return delivered
}

func TestSplitMapOverTCP(t *testing.T) {
	gate := openMap(t)
	covered := pack(t, reply(typeA, "www.example.com", recordA("www.example.com", "203.0.113.1")))
	hidden := pack(t, reply(typeAAAA, "www.example.com", recordAAAA("www.example.com", "2001:db8::1")))
	other := pack(t, reply(typeA, "example.org", recordA("example.org", "203.0.113.1")))
	local := func(port uint16) netip.AddrPort { return netip.AddrPortFrom(splitClient.Addr(), port) }

	// Whole messages in one segment, and a length sent apart.
	stream := framed(other, covered, hidden)
	got := segments(t, gate, local(1), stream)[0]
	if len(got) != len(stream) || !bytes.Equal(got[:len(other)+2], stream[:len(other)+2]) {
		t.Fatal("the stream changed its length or another message")
	}
	var message dnsmessage.Message
	if rest := got[len(other)+4:]; message.Unpack(rest[:len(covered)]) != nil || !splitPool.Contains(addressesOf(&message)[0]) {
		t.Fatal("the covered message was not rewritten")
	}
	if rest := got[len(stream)-len(hidden):]; message.Unpack(rest) != nil || len(message.Answers) != 0 ||
		bytes.Contains(rest, netip.MustParseAddr("2001:db8::1").AsSlice()) {
		t.Fatal("the hidden message still shows its address")
	}
	stream = framed(covered)
	for _, cut := range []int{1, 2} {
		parts := segments(t, gate, local(uint16(1+cut)), stream[:cut], stream[cut:])
		if whole := slices.Concat(parts...); len(whole) != len(stream) || message.Unpack(whole[2:]) != nil ||
			!splitPool.Contains(addressesOf(&message)[0]) {
			t.Fatalf("a length of %d bytes apart was not joined", cut)
		}
	}
	// Another name in pieces passes; a covered one stops there.
	stream = framed(other)
	if parts := segments(t, gate, local(4), stream[:9], stream[9:20], stream[20:]); !bytes.Equal(slices.Concat(parts...), stream) {
		t.Fatal("another name did not pass in pieces")
	}
	stream = framed(covered, other)
	parts := segments(t, gate, local(5), stream[:9], stream[9:len(covered)+2], stream[len(covered)+2:])
	if len(parts[0]) != 9 || len(parts[1])+len(parts[2]) != 0 {
		t.Fatal("a covered message left in pieces")
	}
	// Unreadable, or never opened here.
	if parts := segments(t, gate, local(6), framed(covered[:len(covered)-3])); len(parts[0]) != 0 {
		t.Fatal("an unreadable message was delivered")
	}
	// Data that comes with the start of the connection is not read. This
	// connection and one without a SYN both get a reset without payload.
	if len(receive(t, gate, tcpPacket(splitResolver, local(8), 1, 0x12, framed(covered)))) != 0 {
		t.Fatal("a connection that starts with data was delivered")
	}
	for _, port := range []uint16{7, 8} {
		got := receive(t, gate, tcpPacket(splitResolver, local(port), 2, 0x18, framed(other)))
		if len(got) != 40 || got[33] != tcpRST || binary.BigEndian.Uint32(got[24:]) != 2 {
			t.Fatal("an unknown connection did not receive an empty reset")
		}
	}
}

func TestSplitMapTCPOrder(t *testing.T) {
	gate := openMap(t)
	other := framed(pack(t, reply(typeA, "example.org", recordA("example.org", "203.0.113.1"))))
	covered := framed(pack(t, reply(typeA, "www.example.com", recordA("www.example.com", "203.0.113.1"))))
	deliver := func(sequence uint32, payload []byte) bool {
		return len(receive(t, gate, tcpPacket(splitResolver, splitClient, sequence, 0x18, payload))) > 0
	}
	segments(t, gate, splitClient)
	const start = 0xffffff01
	if deliver(start+5, other) {
		t.Fatal("a segment after a gap was delivered")
	}
	next := uint32(start) + uint32(len(other))
	if !deliver(start, other) || !deliver(start, other) || !deliver(next, nil) {
		t.Fatal("a repeated segment was refused")
	}
	original := tcpPacket(splitResolver, splitClient, next, 0x18, covered)
	first, repeated := receive(t, gate, original), receive(t, gate, original)
	if len(first) != len(original) || bytes.Equal(first[40:], covered) || !bytes.Equal(first, repeated) {
		t.Fatal("a retransmission did not repeat the rewritten data")
	}
	// A retransmission straddling old and new data ends the stream.
	// A later retry starts at the receiver's actual next byte.
	next += uint32(len(covered))
	for _, step := range []struct {
		position uint32
		data     []byte
	}{{next - 5, slices.Concat(covered[len(covered)-5:], other)}, {next, other}} {
		got := receive(t, gate, tcpPacket(splitResolver, splitClient, step.position, 0x18, step.data))
		if len(got) != 40 || got[33] != tcpRST || binary.BigEndian.Uint32(got[24:]) != step.position {
			t.Fatal("an overlap was delivered or reset at the wrong byte")
		}
	}
}

// A connection still in use outlives those that ended or went silent.
func TestSplitMapForgetsOldConnections(t *testing.T) {
	gate := openMap(t)
	local := func(port int) netip.AddrPort { return netip.AddrPortFrom(splitClient.Addr(), uint16(port)) }
	other := framed(pack(t, reply(typeA, "example.org", recordA("example.org", "203.0.113.1"))))
	kept := func(port int) bool {
		_, followed := gate.streams[splitStreamKey{splitResolver.Addr(), local(port)}]
		return followed
	}
	const start = 0xffffff01
	for port := range splitMaxStreams {
		segments(t, gate, local(1+port))
	}
	receive(t, gate, tcpPacket(splitResolver, local(1), start, 0x18, other))
	receive(t, gate, tcpPacket(splitResolver, local(7), start, 0x19, other)) // ends with its data
	receive(t, gate, tcpPacket(splitResolver, local(9), start, 0x04, nil))
	segments(t, gate, local(1001))
	segments(t, gate, local(1002))
	if kept(7) || kept(9) || !kept(2) {
		t.Fatal("a connection that ended was kept")
	}
	segments(t, gate, local(1003))
	if kept(2) || !kept(1) || !kept(3) || len(gate.streams) != splitMaxStreams {
		t.Fatal("the wrong connection was forgotten")
	}
}

// What needs no change passes in pieces for a covered name as well.
func TestSplitMapLongAnswersOverTCP(t *testing.T) {
	gate := openMap(t)
	texts := make([]dnsmessage.Resource, 20)
	for index := range texts {
		texts[index] = resource("example.com", &dnsmessage.TXTResource{TXT: []string{strings.Repeat("x", 200)}})
	}
	stream := framed(pack(t, reply(dnsmessage.TypeTXT, "example.com", texts...)))
	parts := segments(t, gate, splitClient, stream[:1368], stream[1368:2736], stream[2736:])
	if !bytes.Equal(slices.Concat(parts...), stream) {
		t.Fatal("a long answer was cut")
	}
}

func TestReadDNSName(t *testing.T) {
	label := func(length int) string { return string(rune(length)) + strings.Repeat("A", length) }
	for _, tc := range []struct {
		wire   string
		offset int
		name   string
		next   int
		ok     bool
	}{
		{"\x03WwW\x02cd\x00", 0, "www.cd", 8, true},
		{"\x02cd\x00\x03www\xc0\x00..", 4, "www.cd", 10, true},
		{"\x00", 0, "", 1, true},
		{"", 0, "", 0, false},
		{"\x03ww", 0, "", 0, false},
		{"\x03www", 0, "", 0, false},
		{"\xc0", 0, "", 0, false},
		{"\xc0\x00", 0, "", 0, false},      // to itself
		{"\xc0\x02\x00", 0, "", 0, false},  // forwards
		{"\x01a\xc0\x00", 2, "", 0, false}, // back, then to itself
		{"\x41a\x00", 0, "", 0, false},     // unknown label type
		{label(63) + label(63) + label(63) + label(61) + "\x00", 0, strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("a", 61), 255, true},
		{label(63) + label(63) + label(63) + label(63) + label(3) + "\x00", 0, "", 0, false},
	} {
		name, next, ok := readDNSName([]byte(tc.wire), tc.offset)
		if name != tc.name || next != tc.next || ok != tc.ok {
			t.Fatalf("%q gave %q, %d, %v", tc.wire, name, next, ok)
		}
	}
}

func TestDNSRecordMovable(t *testing.T) {
	for index, tc := range []struct {
		kind uint16
		data string
		want bool
	}{
		{dnsTypeTXT, "\xc0\x0c", true},
		{dnsTypeNS, "\x02ns\x00", true},
		{dnsTypePTR, "\x02ns\xc0\x0c", false},
		{dnsTypeNS, "\x02ns", false},
		{dnsTypeNS, "\x41ns", false},
		{dnsTypeNS, "", false},
		{dnsTypeNS, "\xc0" + strings.Repeat("n", 0xc0) + "\x00", false},
		{dnsTypeMX, "\xc0\x0c\x02mx\x00", true},
		{dnsTypeMX, "\x00\x00\x02mx\xc0\x0c", false},
		{dnsTypeSRV, "\xc0\x00\xc0\x00\xc0\x00\x01s\x00", true},
		{dnsTypeSRV, "\x00\x00\x00\x00\x00\x00\x01s\xc0\x0c", false},
		{dnsTypeSOA, "\x02ns\x00\x01a\x00\xff\xff", true},
		{dnsTypeSOA, "\x02ns\x00\xc0\x0c", false},
	} {
		if got := (&dnsRecord{kind: tc.kind, data: []byte(tc.data)}).movable(); got != tc.want {
			t.Fatalf("record %d movable: %v", index, got)
		}
	}
}

func TestSplitGateConfiguration(t *testing.T) {
	for _, mode := range []string{"include", "exclude"} {
		if _, err := newSplitGate(splitJSON(t, mode, nil)); err != nil {
			t.Fatal(err)
		}
		for index, edit := range []func(*splitConfig){
			func(c *splitConfig) { c.Mode = "off" },
			func(c *splitConfig) { c.Domains = nil },
			func(c *splitConfig) { c.Domains = make([]string, splitMaxDomains+1) },
			func(c *splitConfig) { c.Domains = []string{"Example.com"} },
			func(c *splitConfig) { c.Domains = []string{".example.com"} },
			func(c *splitConfig) { c.Domains = []string{"example.com."} },
			func(c *splitConfig) { c.Domains = []string{""} },
			func(c *splitConfig) { c.Resolvers = nil },
			func(c *splitConfig) { c.Resolvers = []string{"resolver"} },
			func(c *splitConfig) { c.Resolvers = []string{"fe80::1%en0"} },
			func(c *splitConfig) { c.Pool = "240.0.0.0/8" },
			func(c *splitConfig) { c.Pool = "240.0.0.0/24" },
			func(c *splitConfig) { c.Pool = "240.0.0.1/17" },
			func(c *splitConfig) { c.Pool = "fd00::/112" },
			func(c *splitConfig) { c.Direct = []string{"10.0.0.1"} },
			func(c *splitConfig) { c.Direct = make([]string, splitMaxDirect+1) },
		} {
			if _, err := newSplitGate(splitJSON(t, mode, edit)); err == nil {
				t.Fatalf("%s: configuration %d was accepted", mode, index)
			}
		}
	}
	for _, text := range []string{"", "{}", "[]", `{"mode":"include","extra":1}`, strings.Repeat(" ", maxProfileSize+1)} {
		if _, err := newSplitGate([]byte(text)); err == nil {
			t.Fatalf("%.20q was accepted", text)
		}
	}
}

// checkHidden verifies that an answer the system reads gives no real address
// of a covered name, nor the target of its alias.
func checkHidden(t *testing.T, gate *splitMap, wire []byte) {
	t.Helper()
	var message dnsmessage.Message
	if message.Unpack(wire) != nil || !message.Response || message.OpCode != 0 {
		return
	}
	if !slices.ContainsFunc(message.Questions, func(question dnsmessage.Question) bool {
		text := strings.ToLower(question.Name.String())
		return text == "example.com." || strings.HasSuffix(text, ".example.com.")
	}) {
		return
	}
	for _, record := range message.Answers {
		if record.Header.Type == dnsmessage.TypeCNAME || record.Header.Type == dnsTypeDNAME {
			t.Fatal("the target of an alias came out")
		}
	}
	for _, address := range addressesOf(&message) {
		if !splitPool.Contains(address) && !gate.keeps(address) {
			t.Fatalf("the real address %v came out", address)
		}
	}
}

// Whatever a resolver sends, over UDP or TCP, the system never reads the real
// address of a covered name, and nothing breaks.
func FuzzSplitGate(f *testing.F) {
	chain := reply(typeA, "www.example.com", recordCNAME("www.example.com", "cdn.net"), recordA("cdn.net", "203.0.113.1"))
	chain.Additionals = []dnsmessage.Resource{recordAAAA("cdn.net", "2001:db8::1"), recordHTTPS("www.example.com", "cdn.net")}
	for _, message := range []*dnsmessage.Message{chain,
		reply(typeAAAA, "www.example.com", recordAAAA("www.example.com", "2001:db8::1")),
		reply(typeHTTPS, "www.example.com", recordHTTPS("www.example.com", "cdn.net")),
		reply(typeA, "example.org", recordA("example.org", "203.0.113.1")),
	} {
		wire := pack(f, message)
		f.Add(udpPacket(f, splitResolver, splitClient, wire), wire, uint16(0))
		f.Add(udpPacket(f, splitResolver6, splitClient6, wire), wire, uint16(1))
		f.Add(tcpPacket(splitResolver, splitClient, 1, 0x18, framed(wire)), wire, uint16(len(wire)+2))
	}
	f.Add(icmpPacket(splitResolver.Addr(), splitClient.Addr(), 3, tcpPacket(splitClient, splitResolver, 1, 2, nil)), []byte("x"), uint16(2))
	f.Fuzz(func(t *testing.T, packet, wire []byte, cut uint16) {
		gate, hold := openMap(t), newSplitHold(splitNames{domains: []string{"example.com"}},
			[]netip.Addr{splitResolver.Addr(), splitResolver6.Addr()})
		defer hold.close()
		hold.served = true
		for _, each := range []splitGate{gate, hold} {
			for range 2 {
				if n := each.inbound(bytes.Clone(packet), func([]byte) {}); n < 0 || n > len(packet) {
					t.Fatal("wrong length")
				}
				if n := each.outbound(bytes.Clone(packet)); n < 0 || n > len(packet) {
					t.Fatal("wrong length")
				}
			}
		}
		if len(wire) > 1400 {
			return
		}
		if _, _, got, ok := parseUDPPacket(receive(t, gate, udpPacket(t, splitResolver, splitClient, wire))); ok {
			checkHidden(t, gate, got)
		}
		// Over TCP: two messages in one segment, then cut anywhere, then any
		// bytes. An exclude gate changes nothing.
		stream := framed(wire, wire)
		at := int(cut) % (len(stream) + 1)
		local := func(port uint16) netip.AddrPort { return netip.AddrPortFrom(splitClient.Addr(), port) }
		for index, parts := range [][][]byte{{stream}, {stream[:at], stream[at:]}, {wire, packet[:min(len(packet), 1400)]}} {
			got := slices.Concat(segments(t, gate, local(uint16(1+index)), parts...)...)
			if index < 2 && len(got) == len(stream) {
				checkHidden(t, gate, got[2:][:len(wire)])
				checkHidden(t, gate, got[4+len(wire):])
			}
			sequence := uint32(7)
			hold.inbound(tcpPacket(splitResolver, local(uint16(1+index)), sequence-1, 0x12, nil), func([]byte) {})
			for _, part := range parts {
				segment := tcpPacket(splitResolver, local(uint16(1+index)), sequence, 0x18, part)
				same := bytes.Clone(segment)
				if n := hold.inbound(segment, func([]byte) {}); n != 0 && n != len(segment) || !bytes.Equal(segment, same) {
					t.Fatal("an exclude gate changed a segment")
				}
				sequence += uint32(len(part))
			}
		}
	})
}

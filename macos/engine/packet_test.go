// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"testing"
)

func verifies(t *testing.T, packet []byte) {
	t.Helper()
	header := ipv6HeaderLength
	var src, dst []byte
	if packet[0]>>4 == 4 {
		header = int(packet[0]&0x0f) * 4
		if internetChecksum(packet[:header], 0) != 0 {
			t.Fatal("bad IPv4 header checksum")
		}
		src, dst = packet[12:16], packet[16:20]
	} else {
		src, dst = packet[8:24], packet[24:40]
	}
	udp := packet[header:]
	if internetChecksum(udp, pseudoHeaderSum(src, dst, protocolUDP, len(udp))) != 0 {
		t.Fatal("bad UDP checksum")
	}
}

func TestUDPPacketRoundTrip(t *testing.T) {
	payload := []byte("0123456789abcdefg") // odd length
	for _, pair := range [][2]string{{"10.66.0.2:50000", "10.64.0.1:53"}, {"[fd66::2]:50000", "[fd00::1]:53"}} {
		source, destination := netip.MustParseAddrPort(pair[0]), netip.MustParseAddrPort(pair[1])
		packet, ok := buildUDPPacket(source, destination, payload)
		if !ok {
			t.Fatal("build failed")
		}
		verifies(t, packet)
		src, dst, data, ok := parseUDPPacket(packet)
		if !ok || src != source || dst != destination || !bytes.Equal(data, payload) {
			t.Fatalf("round trip gave %v %v %q %v", src, dst, data, ok)
		}
	}
}

// Reference encodings computed by an independent implementation (RFC 791,
// RFC 768, RFC 8200 pseudo-header), payload "hi".
func TestUDPPacketMatchesReferenceEncodings(t *testing.T) {
	for _, tc := range []struct{ source, destination, want string }{
		{"10.0.0.1:12345", "10.0.0.2:53", "4500001e00004000401126cd0a0000010a00000230390035000a53006869"},
		{"[fd66::2]:50000", "[fd00::1]:53", "60000000000a1140fd660000000000000000000000000002" +
			"fd000000000000000000000000000001c3500035000ad9806869"},
	} {
		packet, ok := buildUDPPacket(netip.MustParseAddrPort(tc.source), netip.MustParseAddrPort(tc.destination), []byte("hi"))
		if got := hex.EncodeToString(packet); !ok || got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.source, got, tc.want)
		}
	}
}

func TestParseUDPPacketRejects(t *testing.T) {
	good, _ := buildUDPPacket(netip.MustParseAddrPort("10.64.0.1:53"), netip.MustParseAddrPort("10.66.0.2:50000"), make([]byte, 12))
	mutate := func(edit func([]byte) []byte) []byte { return edit(bytes.Clone(good)) }
	for name, packet := range map[string][]byte{
		"empty":          nil,
		"short":          good[:19],
		"fragment":       mutate(func(p []byte) []byte { p[6] = 0x20; return p }),
		"later fragment": mutate(func(p []byte) []byte { p[7] = 1; return p }),
		"tcp":            mutate(func(p []byte) []byte { p[9] = 6; return p }),
		"total too long": mutate(func(p []byte) []byte { binary.BigEndian.PutUint16(p[2:], 200); return p }),
		"bad header":     mutate(func(p []byte) []byte { p[0] = 0x44; return p }),
		"udp too long":   mutate(func(p []byte) []byte { binary.BigEndian.PutUint16(p[24:], 100); return p }),
		"udp too short":  mutate(func(p []byte) []byte { binary.BigEndian.PutUint16(p[24:], 7); return p }),
		"version 5":      mutate(func(p []byte) []byte { p[0] = 0x55; return p }),
	} {
		if _, _, _, ok := parseUDPPacket(packet); ok {
			t.Errorf("%s accepted", name)
		}
	}
	v6, _ := buildUDPPacket(netip.MustParseAddrPort("[fd00::1]:53"), netip.MustParseAddrPort("[fd66::2]:50000"), make([]byte, 12))
	hop := bytes.Clone(v6)
	hop[6] = 0 // a hop-by-hop extension header
	if _, _, _, ok := parseUDPPacket(hop); ok {
		t.Error("extension header accepted")
	}
	// IPv4 options are skipped.
	options := append(append(append([]byte{}, good[:20]...), 1, 1, 1, 1), good[20:]...)
	options[0] = 0x46
	binary.BigEndian.PutUint16(options[2:], uint16(len(options)))
	if _, _, data, ok := parseUDPPacket(options); !ok || len(data) != 12 {
		t.Error("IPv4 options not skipped")
	}
	if _, ok := buildUDPPacket(netip.MustParseAddrPort("10.0.0.1:1"), netip.MustParseAddrPort("[fd00::1]:53"), nil); ok {
		t.Error("mixed families built")
	}
}

func TestDNSPacketHelpersPairQuestionAndReply(t *testing.T) {
	query := make([]byte, 20)
	query[0], query[1] = 0x12, 0x34
	question, code := dnsQueryPacket("10.66.0.2", "10.64.0.1", query)
	if code != codeOK {
		t.Fatal(code)
	}
	source, destination, _, _ := parseUDPPacket(question)
	if destination != netip.MustParseAddrPort("10.64.0.1:53") || source.Addr() != netip.MustParseAddr("10.66.0.2") ||
		source.Port() < tapFirstPort || source.Port() >= tapFirstPort+tapPortCount {
		t.Fatalf("unexpected question %v -> %v", source, destination)
	}
	answer := bytes.Clone(query)
	answer[2] = 0x81
	reply, _ := buildUDPPacket(destination, source, answer)
	if got, ok := dnsReplyPayload(question, reply); !ok || !bytes.Equal(got, answer) {
		t.Fatal("reply not recognised")
	}
	other := bytes.Clone(answer)
	other[1]++
	wrongID, _ := buildUDPPacket(destination, source, other)
	wrongPort, _ := buildUDPPacket(destination, netip.AddrPortFrom(source.Addr(), source.Port()+1), answer)
	wrongResolver, _ := buildUDPPacket(netip.MustParseAddrPort("10.64.0.9:53"), source, answer)
	for _, packet := range [][]byte{wrongID, wrongPort, wrongResolver, question} {
		if _, ok := dnsReplyPayload(question, packet); ok {
			t.Fatal("a packet that is not the reply was taken")
		}
	}
	for _, bad := range [][2]string{{"fd66::2", "10.64.0.1"}, {"0.0.0.0", "10.64.0.1"}, {"10.66.0.2", "x"}} {
		if _, code := dnsQueryPacket(bad[0], bad[1], query); code != codeInvalidConfig {
			t.Fatalf("%v accepted", bad)
		}
	}
}

func FuzzParseUDPPacket(f *testing.F) {
	good, _ := buildUDPPacket(netip.MustParseAddrPort("10.64.0.1:53"), netip.MustParseAddrPort("10.66.0.2:50000"), make([]byte, 12))
	f.Add(good)
	f.Fuzz(func(t *testing.T, packet []byte) {
		if _, _, data, ok := parseUDPPacket(packet); ok && len(data) > len(packet) {
			t.Fatal("payload larger than the packet")
		}
	})
}

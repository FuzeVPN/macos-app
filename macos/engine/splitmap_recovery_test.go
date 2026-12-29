// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func tcpWithAck(from, to netip.AddrPort, sequence, ack uint32, flags byte, data []byte) []byte {
	packet := tcpPacket(from, to, sequence, flags, data)
	binary.BigEndian.PutUint32(packet[28:], ack)
	binary.BigEndian.PutUint16(packet[34:], 65535)
	sealIPv4(packet)
	return packet
}

// A delayed copy of the handshake must preserve the offset, partial message
// and rewritten bytes of an established connection in either mode.
func TestSplitDNSDelayedSynAck(t *testing.T) {
	const host = "use-application-dns.net"
	query := func(name string) []byte {
		message := reply(typeA, name)
		message.Response = false
		return framed(pack(t, message))
	}
	firstQuery, secondQuery := query(host), query("example.org")
	discovery := framed(pack(t, reply(typeA, host, recordA(host, "203.0.113.8"))))
	ordinary := framed(pack(t, reply(typeA, "example.org", recordA("example.org", "203.0.113.9"))))
	for _, mode := range []string{"include", "exclude"} {
		t.Run(mode, func(t *testing.T) {
			// A zero acknowledgment is valid after sequence wraparound.
			for _, opening := range [][2]uint32{{1000, 501}, {0xfffffff0, 0}} {
				gate, err := newSplitGate(splitJSON(t, mode, nil))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(gate.close)
				server, client := opening[0], opening[1]
				start := server + 1
				head := tcpWithAck(splitResolver, splitClient, server, client, 0x12, nil)
				send(t, gate, tcpPacket(splitClient, splitResolver, client-1, tcpSYN, nil))
				receive(t, gate, head)
				send(t, gate, tcpWithAck(splitClient, splitResolver, client, start, 0x10, nil))
				send(t, gate, tcpWithAck(splitClient, splitResolver, client, start, 0x18, firstQuery))
				client += uint32(len(firstQuery))
				first := tcpWithAck(splitResolver, splitClient, start, client, 0x18, discovery)
				changed := receive(t, gate, first)
				if len(changed) != len(first) || bytes.Equal(changed[40:], discovery) {
					t.Fatal("the first DNS answer was not filtered")
				}
				next := start + uint32(len(discovery))
				send(t, gate, tcpWithAck(splitClient, splitResolver, client, next, 0x10, nil))
				receive(t, gate, head)
				send(t, gate, tcpWithAck(splitClient, splitResolver, client, next, 0x18, secondQuery))
				client += uint32(len(secondQuery))
				second := tcpWithAck(splitResolver, splitClient, next, client, 0x18, ordinary)
				if got := receive(t, gate, second); !bytes.Equal(got, second) {
					t.Fatal("a duplicate SYN-ACK blocked the next answer")
				}
				receive(t, gate, head)
				if got := receive(t, gate, first); !bytes.Equal(got, changed) {
					t.Fatal("a duplicate SYN-ACK lost the rewritten reply")
				}
				next += uint32(len(ordinary))
				const cut = 12
				before := tcpWithAck(splitResolver, splitClient, next, client, 0x18, ordinary[:cut])
				after := tcpWithAck(splitResolver, splitClient, next+cut, client, 0x18, ordinary[cut:])
				if !bytes.Equal(receive(t, gate, before), before) {
					t.Fatal("lost the prefix")
				}
				receive(t, gate, head)
				if !bytes.Equal(receive(t, gate, after), after) {
					t.Fatal("a duplicate SYN-ACK lost the pending message")
				}

				// The resolver has not closed the connection when a local
				// reset is lost. A retry must still obtain that reset.
				next += uint32(len(ordinary))
				receive(t, gate, tcpWithAck(splitResolver, splitClient, next, client, 0x18, discovery[:cut]))
				tail := tcpWithAck(splitResolver, splitClient, next+cut, client, 0x18, discovery[cut:])
				reset := tcpPacket(splitResolver, splitClient, next+cut, tcpRST, nil)
				if !bytes.Equal(receive(t, gate, tail), reset) {
					t.Fatal("the split discovery message did not reset the connection")
				}
				receive(t, gate, head)
				if !bytes.Equal(receive(t, gate, tail), reset) {
					t.Fatal("a duplicate SYN-ACK cancelled the pending reset")
				}
			}
		})
	}
}

func TestSplitDNSReusedClientPort(t *testing.T) {
	const host = "use-application-dns.net"
	discovery := framed(pack(t, reply(typeA, host, recordA(host, "203.0.113.8"))))
	ordinary := framed(pack(t, reply(typeA, "example.org", recordA("example.org", "203.0.113.9"))))
	for _, mode := range []string{"include", "exclude"} {
		t.Run(mode, func(t *testing.T) {
			gate, err := newSplitGate(splitJSON(t, mode, nil))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(gate.close)
			// First change only the client sequence, then only the server
			// sequence. Reuse both after a reset.
			for _, opening := range [][2]uint32{{1000, 501}, {1000, 502}, {2000, 502}} {
				server, client := opening[0], opening[1]
				head := tcpWithAck(splitResolver, splitClient, server, client, 0x12, nil)
				receive(t, gate, head)
				data := tcpWithAck(splitResolver, splitClient, server+1, client, 0x18, discovery)
				if server == 1000 && client == 502 {
					data = tcpWithAck(splitResolver, splitClient, server+1, client, 0x18, ordinary)
					if !bytes.Equal(receive(t, gate, data), data) {
						t.Fatal("new client sequence inherited the old rewrite")
					}
				} else if got := receive(t, gate, data); len(got) != len(data) || bytes.Equal(got, data) {
					t.Fatal("a fresh handshake did not start a fresh parser")
				}
			}
			receive(t, gate, tcpPacket(splitResolver, splitClient, 2001+uint32(len(discovery)), tcpRST, nil))
			receive(t, gate, tcpWithAck(splitResolver, splitClient, 2000, 502, 0x12, nil))
			packet := tcpWithAck(splitResolver, splitClient, 2001, 502, 0x18, ordinary)
			if !bytes.Equal(receive(t, gate, packet), packet) {
				t.Fatal("a connection after reset inherited the old rewrite")
			}
		})
	}
}

func TestSplitMapReplaysLostDNSData(t *testing.T) {
	gate := openMap(t)
	const host = "www.example.com"
	const start uint32 = 0xfffffff0 // wrapped TCP sequence numbers
	sendPart := func(sequence uint32, data []byte) []byte {
		return receive(t, gate, tcpPacket(splitResolver, splitClient, sequence, 0x18, data))
	}
	receive(t, gate, tcpPacket(splitResolver, splitClient, start-1, 0x12, nil))
	wire := framed(pack(t, reply(typeA, host, recordA(host, splitServer.String()))))
	first := sendPart(start, wire)
	if len(first) != len(wire)+40 || bytes.Equal(first[40:], wire) {
		t.Fatal("the first response was not rewritten")
	}
	var answer dnsmessage.Message
	if answer.Unpack(first[42:]) != nil || len(addressesOf(&answer)) != 1 ||
		!splitPool.Contains(addressesOf(&answer)[0]) {
		t.Fatal("the rewritten response did not contain a substitute")
	}
	// The first local write failed. Retries may come in smaller pieces,
	// or coalesced with the following unmodified message.
	other := framed(pack(t, reply(typeA, "example.org", recordA("example.org", "203.0.113.8"))))
	next := start + uint32(len(wire))
	if got := sendPart(next, other); !bytes.Equal(got[40:], other) {
		t.Fatal("a subsequent answer changed")
	}
	want := slices.Concat(first[40:], other)
	original := slices.Concat(wire, other)
	for _, span := range [][2]int{{0, len(wire)}, {0, 5}, {5, len(wire)}, {0, len(original)}, {len(wire), len(original)}} {
		from, until := span[0], span[1]
		got := sendPart(start+uint32(from), original[from:until])
		if len(got) != 40+until-from || !bytes.Equal(got[40:], want[from:until]) {
			t.Fatalf("retransmission %v did not give the same bytes", span)
		}
	}
	next += uint32(len(other))
	for range splitReplayBytes/len(other) + 1 {
		sendPart(next, other)
		next += uint32(len(other))
	}
	key := splitStreamKey{splitResolver.Addr(), splitClient}
	if history := gate.streams[key].history; len(history) != splitReplayBytes || cap(history) > splitReplayBytes {
		t.Fatal("replay storage is not bounded")
	}
	if got := sendPart(start, wire); len(got) != 40 || got[33] != tcpRST || binary.BigEndian.Uint32(got[24:]) != start {
		t.Fatal("an expired copy did not reset the local connection")
	}
}

func TestSplitMapResetsEvictedStream(t *testing.T) {
	gate := openMap(t)
	const host = "www.example.com"
	data := framed(pack(t, reply(typeA, host, recordA(host, splitServer.String()))))
	cut := 2 + dnsHeaderLength
	segments(t, gate, splitClient, data[:cut])
	for port := range splitMaxStreams {
		segments(t, gate, netip.AddrPortFrom(splitClient.Addr(), uint16(52000+port)))
	}
	seq := uint32(0xffffff01) + uint32(cut)
	for range 4 {
		got := receive(t, gate, tcpPacket(splitResolver, splitClient, seq, 0x18, data[cut:]))
		if len(got) != 40 || got[33] != tcpRST || binary.BigEndian.Uint32(got[24:]) != seq {
			t.Fatal("the missing suffix neither triggered a reset nor stayed hidden")
		}
	}
	if got := segments(t, gate, splitClient, data)[0]; len(got) != len(data) || bytes.Equal(got, data) {
		t.Fatal("a new connection did not restore translation")
	}
}

func TestSplitMapReservationsRollback(t *testing.T) {
	t.Cleanup(stopAll)
	config := splitJSON(t, "include", nil)
	handle := splitOpen(config)
	gate := lookupSplit(handle).(*splitMap)
	const committed = "203.0.113.19"
	if splitRoute(handle, committed) != codeOK || splitDone(handle, splitRouted) != codeOK {
		t.Fatal("could not commit the first route")
	}
	// All these failed settings are on one gate. The domains return new
	// addresses on each retry. A repeated earlier route must stay committed.
	for round := range 4 {
		splitRoute(handle, committed)
		for domain := range 16 {
			for ip := range 16 {
				address := fmt.Sprintf("203.%d.%d.%d", round+1, domain+1, ip+1)
				if splitRoute(handle, address) != codeOK {
					t.Fatalf("round %d: address slots lost on retry", round)
				}
			}
		}
		if splitDone(handle, splitFailed) != codeOK || len(gate.routed) != 1 ||
			!gate.routed[netip.MustParseAddr(committed).As4()] {
			t.Fatal("rollback lost a committed address or kept a reservation")
		}
	}
	if splitRoute(handle, splitServer.String()) != codeOK {
		t.Fatal("lost direct route")
	}
	// The gate must already know a direct flow while the settings apply.
	direct := netip.MustParseAddrPort("10.66.0.2:50001")
	origin := netip.AddrPortFrom(splitServer, 4500)
	send(t, gate, udpPacket(t, direct, origin, []byte("first")))
	if splitDone(handle, splitRouted) != codeOK {
		t.Fatal("could not commit the new address")
	}
	sub := substituteOf(t, gate, "www.example.com", splitServer.String())
	send(t, gate, udpPacket(t, splitClient, netip.AddrPortFrom(sub, 4500), []byte("second")))
	for local, want := range map[netip.AddrPort]netip.Addr{direct: splitServer, splitClient: sub} {
		incoming := receive(t, gate, udpPacket(t, origin, local, []byte("answer")))
		if got, _ := endpoints(t, incoming); got != want {
			t.Fatalf("source %v, want %v", got, want)
		}
	}
	for i := range splitMaxRouted - 2 {
		if splitRoute(handle, fmt.Sprintf("203.1.%d.%d", i/256, i%256)) != codeOK {
			t.Fatal("could not fill table")
		}
	}
	if splitRoute(handle, splitServer.String()) != codeOK || splitRoute(handle, "2001:db8::1") != codeOK ||
		splitRoute(handle, "203.0.113.36") != codeExhausted {
		t.Fatal("capacity errors not reported correctly")
	}
	if splitDone(handle, splitFailed) != codeOK || len(gate.routed) != 2 {
		t.Fatal("failed partial announcements were not cancelled")
	}
	// Same map, new handle. The late result of the previous application
	// cannot cancel the next tunnel's pending route.
	newHandle := splitOpen(config)
	if lookupSplit(newHandle) != gate || splitRoute(newHandle, splitServer.String()) != codeOK ||
		splitDone(handle, splitFailed) != codeUnknownHandle || splitRoute(handle, committed) != codeUnknownHandle ||
		splitDone(newHandle, splitRouted) != codeOK || len(gate.routed) != 1 || !gate.routed[splitServer.As4()] {
		t.Fatal("an obsolete handle affected a reopened gate")
	}
}

func TestSplitMapResetsIncompleteDNSStream(t *testing.T) {
	gate := openMap(t)
	host := "www.example.com"
	query := reply(typeA, host)
	query.Truncated = true
	if got := ask(t, gate, query); got == nil || !got.Truncated {
		t.Fatal("the initial UDP reply did not request TCP")
	}
	covered := framed(pack(t, reply(typeA, host, recordA(host, splitServer.String()))))
	other := framed(pack(t, reply(typeA, "example.org", recordA("example.org", splitServer.String()))))
	const start uint32 = 0xfffffffe
	for at := 1; at < len(covered); at++ {
		sendPart := func(sequence uint32, flags byte, data []byte) []byte {
			return receive(t, gate, tcpPacket(splitResolver, splitClient, sequence, flags, data))
		}
		// Each cut starts a separate connection on the same port.
		receive(t, gate, tcpWithAck(splitResolver, splitClient, start-1, uint32(at), 0x12, nil))
		first := sendPart(start, 0x18, covered[:at])
		last := sendPart(start+uint32(at), 0x18, slices.Concat(covered[at:], other))
		if at <= 2 {
			wire := slices.Concat(first[40:], last[40:])
			var answer dnsmessage.Message
			if answer.Unpack(wire[2:len(covered)]) != nil || len(addressesOf(&answer)) != 1 ||
				!splitPool.Contains(addressesOf(&answer)[0]) || !bytes.Equal(wire[len(covered):], other) {
				t.Fatalf("cut %d: changed the second reply or lost the substitution", at)
			}
			continue
		}
		if len(last) != 40 || last[33] != tcpRST || binary.BigEndian.Uint32(last[24:]) != start+uint32(at) ||
			!bytes.Equal(last[20:24], first[20:24]) {
			t.Fatalf("cut %d: no clean reset at the expected sequence number", at)
		}
		if got := sendPart(start+uint32(at), 0x18, covered[at:]); !bytes.Equal(got, last) {
			t.Fatalf("cut %d: retransmitted contents survived the reset", at)
		}
		sendPart(10, 0x12, nil)
		if got := sendPart(11, 0x18, other); len(got) < 40 || !bytes.Equal(got[40:], other) {
			t.Fatalf("cut %d: fresh transaction failed", at)
		}
	}
}

func TestSplitMapResetTCPOverIPv6(t *testing.T) {
	// TCP options must not survive the reset.
	packet := make([]byte, ipv6HeaderLength+32+40)
	packet[0], packet[6], packet[7] = 0x60, protocolTCP, 64
	binary.BigEndian.PutUint16(packet[4:], uint16(len(packet)-ipv6HeaderLength))
	copy(packet[8:], splitResolver6.Addr().AsSlice())
	copy(packet[24:], splitClient6.Addr().AsSlice())
	tcp := packet[ipv6HeaderLength:]
	binary.BigEndian.PutUint16(tcp, dnsPort)
	binary.BigEndian.PutUint16(tcp[2:], splitClient6.Port())
	tcp[12], tcp[13] = 8<<4, 0x18
	p, _ := parseIPPacket(packet)
	n := p.resetTCP(42)
	checkSums(t, packet[:n])
	if n != ipv6HeaderLength+tcpHeaderLength || tcp[12] != 5<<4 || tcp[13] != tcpRST ||
		binary.BigEndian.Uint32(tcp[4:]) != 42 {
		t.Fatal("wrong reset")
	}
}

func TestSplitMapIncompleteAliasRetry(t *testing.T) {
	gate := openMap(t)
	const host, alias = "www.example.com", "cdn.net"
	edge := recordCNAME(host, alias)
	port := splitClient.Port()
	readTCP := func(msg *dnsmessage.Message) dnsmessage.Message {
		port++
		client := netip.AddrPortFrom(splitClient.Addr(), port)
		got := segments(t, gate, client, framed(pack(t, msg)))[0]
		var decoded dnsmessage.Message
		if len(got) < 2 || decoded.Unpack(got[2:]) != nil || bytes.Contains(got, []byte("cdn")) ||
			decoded.AuthenticData || len(decoded.Questions) != 1 || decoded.Questions[0].Name != name(host) {
			t.Fatal("TCP exposed an alias or lost the question")
		}
		return decoded
	}
	for _, incomplete := range []*dnsmessage.Message{
		reply(typeA, host, edge),
		reply(typeA, host, edge, recordCNAME(alias, host)),
	} {
		got := ask(t, gate, incomplete)
		if got == nil || !got.Truncated || got.RCode != dnsmessage.RCodeSuccess || got.AuthenticData ||
			got.ID != incomplete.ID || len(got.Questions) != 1 || got.Questions[0].Name != name(host) ||
			len(got.Answers)+len(got.Authorities)+len(got.Additionals) != 0 {
			t.Fatalf("incomplete alias was not retried safely: %v", got)
		}
		next := readTCP(incomplete)
		if next.Truncated || next.RCode != dnsmessage.RCodeServerFailure || len(next.Answers) != 0 {
			t.Fatalf("expected a recoverable failure: %v", next)
		}
	}
	resolved := readTCP(reply(typeA, host, edge, recordA(alias, splitServer.String())))
	if len(resolved.Answers) != 1 || !splitPool.Contains(addressesOf(&resolved)[0]) ||
		resolved.Answers[0].Header.Name != name(host) {
		t.Fatal("the retry did not yield a substitute")
	}
	for _, code := range []dnsmessage.RCode{dnsmessage.RCodeSuccess, dnsmessage.RCodeNameError} {
		denial := reply(typeA, host, edge)
		denial.RCode = code
		denial.Authorities = []dnsmessage.Resource{recordSOA(alias)}
		if got := ask(t, gate, denial); got == nil || got.Truncated || got.RCode != code ||
			len(got.Answers)+len(got.Authorities)+len(got.Additionals) != 0 {
			t.Fatalf("terminal reply changed: %v", got)
		}
	}
}

// Each piece has a valid IPv4 header. The UDP checksum spans all three.
func splitPieces(t *testing.T, client netip.AddrPort, id uint16) [][]byte {
	t.Helper()
	packet := udpPacket(t, netip.AddrPortFrom(splitServer, 4500), client, bytes.Repeat([]byte("abcd"), 825))
	var fragments [][]byte
	for offset := 0; offset < len(packet)-20; offset += 1200 {
		end := min(20+offset+1200, len(packet))
		part := slices.Concat(packet[:20], packet[20+offset:end])
		binary.BigEndian.PutUint16(part[2:], uint16(len(part)))
		binary.BigEndian.PutUint16(part[4:], id)
		flags := uint16(offset / 8)
		if end < len(packet) {
			flags |= 0x2000
		}
		binary.BigEndian.PutUint16(part[6:], flags)
		part[10], part[11] = 0, 0
		binary.BigEndian.PutUint16(part[10:], internetChecksum(part[:20], 0))
		fragments = append(fragments, part)
	}
	return fragments
}

func TestSplitMapUnorderedFragments(t *testing.T) {
	t.Cleanup(stopAll)
	handle := splitOpen(splitJSON(t, "include", nil))
	gate := lookupSplit(handle).(*splitMap)
	gate.route(splitServer)
	substitute := substituteOf(t, gate, "www.example.com", splitServer.String())
	direct := netip.MustParseAddrPort("10.66.0.2:50001")
	send(t, gate, udpPacket(t, direct, netip.AddrPortFrom(splitServer, 4500), []byte("query")))
	send(t, gate, udpPacket(t, splitClient, netip.AddrPortFrom(substitute, 4500), []byte("query")))
	for _, order := range [][]int{{2, 1, 0}, {1, 0, 2}, {2, 0, 1}, {0, 2, 1}, {1, 2, 0}, {0, 1, 2}} {
		for _, bridge := range []bool{false, true} {
			for _, flow := range []struct {
				client netip.AddrPort
				want   netip.Addr
			}{{direct, splitServer}, {splitClient, substitute}} {
				// Reuse the identifier after each complete datagram.
				parts := splitPieces(t, flow.client, 7)
				var packets [][]byte
				add := func(packet []byte) { packets = append(packets, slices.Clone(packet)) }
				for _, index := range order {
					packet := parts[index]
					if bridge {
						if n := splitInbound(handle, packet); n > 0 {
							add(packet[:n])
						}
						if index == 0 {
							for {
								extra, code := splitTake(handle)
								if code != codeOK {
									t.Fatalf("take failed: %d", code)
								}
								if extra == nil {
									break
								}
								add(extra)
							}
						}
					} else if n := gate.inbound(packet, add); n > 0 {
						add(packet[:n])
					}
					clear(packet) // bridge and utun reuse their buffers
				}
				if len(packets) != len(parts) {
					t.Fatalf("%v: got %d pieces", order, len(packets))
				}
				joined := make([]byte, 20+8+3300)
				for _, part := range packets {
					from, _ := endpoints(t, part)
					if from != flow.want || internetChecksum(part[:20], 0) != 0 {
						t.Fatalf("%v: wrong source %s or header checksum", order, from)
					}
					offset := int(binary.BigEndian.Uint16(part[6:])&0x1fff) * 8
					copy(joined, part[:20])
					copy(joined[20+offset:], part[20:])
				}
				binary.BigEndian.PutUint16(joined[2:], uint16(len(joined)))
				clear(joined[6:8])
				clear(joined[10:12])
				binary.BigEndian.PutUint16(joined[10:], internetChecksum(joined[:20], 0))
				checkSums(t, joined)
				gate.mu.Lock()
				clean := len(gate.cut)+gate.pieces+gate.bytes == 0
				gate.mu.Unlock()
				if !clean {
					t.Fatal("completed datagram kept its buffers")
				}
			}
		}
	}
}

func TestSplitMapFragmentLimits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gate := openMap(t)
		usage := func() (int, int, int) {
			gate.mu.Lock()
			defer gate.mu.Unlock()
			return len(gate.cut), gate.pieces, gate.bytes
		}
		substituteOf(t, gate, "www.example.com", splitServer.String())
		for id := range splitMaxCut + 2 {
			parts := splitPieces(t, splitClient, uint16(id))
			for _, part := range [][]byte{parts[1], parts[1], parts[2]} {
				if gate.inbound(part, nil) != 0 {
					t.Fatal("passed an ambiguous or duplicate fragment")
				}
			}
		}
		if sets, count, size := usage(); sets != splitMaxCut || count != splitMaxPieces || size > splitPieceBytes {
			t.Fatal("unexpected bounds")
		}
		time.Sleep(splitPieceLife + time.Millisecond)
		synctest.Wait()
		if sets, count, size := usage(); sets+count+size != 0 {
			t.Fatal("incomplete datagrams never expired")
		}
		// The byte budget applies independently of the count limits.
		const size = 60000
		for id := range 8 {
			large := make([]byte, size)
			copy(large, splitPieces(t, splitClient, uint16(id))[1])
			binary.BigEndian.PutUint16(large[2:], size)
			binary.BigEndian.PutUint16(large[6:], 1) // last, after eight bytes
			clear(large[10:12])
			binary.BigEndian.PutUint16(large[10:], internetChecksum(large[:20], 0))
			if gate.inbound(large, nil) != 0 {
				t.Fatal("a fragment passed without its first piece")
			}
		}
		if _, count, held := usage(); count != splitPieceBytes/size || held != count*size {
			t.Fatal("byte limit not enforced")
		}
		gate.reopen()
		parts := splitPieces(t, splitClient, 0)
		gate.inbound(parts[1], nil)
		gate.reopen()
		gate.inbound(parts[0], nil)
		if gate.take() != nil {
			t.Fatal("delivered a fragment from a previous tunnel")
		}
	})
}

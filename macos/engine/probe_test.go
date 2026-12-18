// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func probeResolver(t *testing.T) (*net.UDPConn, uint32) {
	t.Helper()
	index := loopbackIndex(t)
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	if err := server.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return server, index
}

func TestProbeDNSLoopback(t *testing.T) {
	question := probeQuestion
	for _, tc := range []struct {
		name string
		want bool
		edit func(*dnsmessage.Message)
	}{
		{"A", true, nil},
		{"NXDOMAIN", true, func(m *dnsmessage.Message) { m.RCode, m.Answers = dnsmessage.RCodeNameError, nil }},
		{"mismatched ID", false, func(m *dnsmessage.Message) { m.ID++ }},
		{"wrong opcode", false, func(m *dnsmessage.Message) { m.OpCode = 1 }},
		{"missing question", false, func(m *dnsmessage.Message) { m.Questions = nil }},
		{"wrong class", false, func(m *dnsmessage.Message) { m.Questions[0].Class = dnsmessage.ClassCHAOS }},
		{"wrong type", false, func(m *dnsmessage.Message) { m.Questions[0].Type = dnsmessage.TypeAAAA }},
		{"wrong name", false, func(m *dnsmessage.Message) { m.Questions[0].Name = dnsmessage.MustNewName("example.test.") }},
		{"extra question", false, func(m *dnsmessage.Message) { m.Questions = append(m.Questions, question) }},
		{"missing answer", false, func(m *dnsmessage.Message) { m.Answers = nil }},
		{"wrong answer class", false, func(m *dnsmessage.Message) { m.Answers[0].Header.Class = dnsmessage.ClassCHAOS }},
		{"unrelated answer", false, func(m *dnsmessage.Message) { m.Answers[0].Header.Name = dnsmessage.MustNewName("example.test.") }},
		{"NXDOMAIN with answer", false, func(m *dnsmessage.Message) { m.RCode = dnsmessage.RCodeNameError }},
		{"not a reply", false, func(m *dnsmessage.Message) { m.Response = false }},
		{"truncated", false, func(m *dnsmessage.Message) { m.Truncated = true }},
		{"server failure", false, func(m *dnsmessage.Message) { m.RCode = dnsmessage.RCodeServerFailure }},
		{"malformed", false, nil},
		{"oversized", false, nil},
		{"canceled while reading", false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, index := probeResolver(t)
			resolver := server.LocalAddr().(*net.UDPAddr).AddrPort()
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			done := make(chan bool, 1)
			go func() { done <- probeDNS(ctx, index, resolver.Addr(), resolver) }()

			var packet [1024]byte
			n, client, err := server.ReadFromUDPAddrPort(packet[:])
			if err != nil {
				t.Fatal(err)
			}
			var message dnsmessage.Message
			if client.Addr() != resolver.Addr() || message.Unpack(packet[:n]) != nil || message.Response ||
				len(message.Questions) != 1 || message.Questions[0] != question {
				t.Fatal("expected a single fuzevpn.com. IN A query from the bound loopback address")
			}
			if tc.name == "canceled while reading" {
				cancel()
			} else {
				message.Response = true
				message.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: question.Name, Class: question.Class, TTL: 60},
					Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}},
				}}
				if tc.edit != nil {
					tc.edit(&message)
				}
				wire, err := message.Pack()
				if err != nil {
					t.Fatal(err)
				}
				switch tc.name {
				case "malformed":
					wire = wire[:len(wire)-1]
				case "oversized":
					wire = append(wire, make([]byte, 513-len(wire))...)
				}
				if _, err := server.WriteToUDPAddrPort(wire, client); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case got := <-done:
				if got != tc.want {
					t.Fatalf("probeDNS returned %v, want %v", got, tc.want)
				}
			case <-time.After(time.Second):
				t.Fatal("probeDNS did not finish promptly")
			}
		})
	}
}

func TestProbeDNSRejectsUnboundOrWrongFamily(t *testing.T) {
	server, index := probeResolver(t)
	resolver := server.LocalAddr().(*net.UDPAddr).AddrPort()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	ip := resolver.Addr()
	v6 := netip.AddrPortFrom(netip.IPv6Loopback(), resolver.Port())
	if probeDNS(ctx, 0, ip, resolver) || probeDNS(ctx, index, netip.IPv6Loopback(), resolver) ||
		probeDNS(ctx, index, ip, v6) || probeDNS(ctx, index, netip.IPv4Unspecified(), resolver) ||
		probeDNS(ctx, index, ip, netip.AddrPortFrom(resolver.Addr(), 0)) || ctx.Err() != nil {
		t.Fatal("expected invalid bindings to be rejected before the DNS exchange")
	}
}

func TestSolicitationQueryIsTheFixedQuestion(t *testing.T) {
	var message dnsmessage.Message
	if message.Unpack(solicitationQuery) != nil || message.ID != 0x4655 || message.Response ||
		!message.RecursionDesired || message.OpCode != 0 || len(message.Answers) != 0 ||
		len(message.Questions) != 1 || message.Questions[0] != (dnsmessage.Question{
		Name: dnsmessage.MustNewName("api.fuzevpn.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
	}) {
		t.Fatal("unexpected solicitation query")
	}
}

func TestSolicitationUsesTheResolverFamily(t *testing.T) {
	addresses := []netip.Prefix{netip.MustParsePrefix("10.66.0.2/32"), netip.MustParsePrefix("fd66::2/128")}
	if source, ok := firstAddressOfFamily(addresses, false); !ok || source != netip.MustParseAddr("10.66.0.2") {
		t.Fatal("wrong IPv4 source")
	}
	if source, ok := firstAddressOfFamily(addresses, true); !ok || source != netip.MustParseAddr("fd66::2") {
		t.Fatal("wrong IPv6 source")
	}
	if _, ok := firstAddressOfFamily(addresses[:1], true); ok {
		t.Fatal("an IPv6 resolver needs an IPv6 tunnel address")
	}
}

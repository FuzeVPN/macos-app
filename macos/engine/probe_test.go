// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// fakeExchanger answers through a function of the question.
type fakeExchanger func(ctx context.Context, source, resolver netip.Addr, query []byte) ([]byte, error)

func (f fakeExchanger) exchange(ctx context.Context, source, resolver netip.Addr, query []byte) ([]byte, error) {
	return f(ctx, source, resolver, query)
}

var (
	probeLocal    = netip.MustParseAddr("10.66.0.2")
	probeResolver = netip.MustParseAddr("10.64.0.1")
)

func TestProbeDNSThroughTheTap(t *testing.T) {
	question := probeQuestion
	mixedCase := dnsmessage.MustNewName("FuzeVPN.COM.")
	otherName := dnsmessage.MustNewName("FuzeVPN.NET.")
	for _, tc := range []struct {
		name string
		want bool
		edit func(*dnsmessage.Message)
	}{
		{"A", true, nil},
		{"A with mixed case question", true, func(m *dnsmessage.Message) { m.Questions[0].Name = mixedCase }},
		{"A with mixed case owner", true, func(m *dnsmessage.Message) { m.Answers[0].Header.Name = mixedCase }},
		{"A with different capitalization", true, func(m *dnsmessage.Message) {
			m.Questions[0].Name = mixedCase
			m.Answers[0].Header.Name = dnsmessage.MustNewName("FUZEvpn.com.")
		}},
		{"NXDOMAIN", true, func(m *dnsmessage.Message) { m.RCode, m.Answers = dnsmessage.RCodeNameError, nil }},
		{"NXDOMAIN with mixed case question", true, func(m *dnsmessage.Message) {
			m.Questions[0].Name = mixedCase
			m.RCode, m.Answers = dnsmessage.RCodeNameError, nil
		}},
		{"mismatched ID", false, func(m *dnsmessage.Message) { m.ID++ }},
		{"wrong opcode", false, func(m *dnsmessage.Message) { m.OpCode = 1 }},
		{"missing question", false, func(m *dnsmessage.Message) { m.Questions = nil }},
		{"wrong class", false, func(m *dnsmessage.Message) { m.Questions[0].Class = dnsmessage.ClassCHAOS }},
		{"wrong type", false, func(m *dnsmessage.Message) { m.Questions[0].Type = dnsmessage.TypeAAAA }},
		{"wrong name", false, func(m *dnsmessage.Message) { m.Questions[0].Name = dnsmessage.MustNewName("example.test.") }},
		{"wrong name of same length", false, func(m *dnsmessage.Message) { m.Questions[0].Name = otherName }},
		{"extra question", false, func(m *dnsmessage.Message) { m.Questions = append(m.Questions, question) }},
		{"missing answer", false, func(m *dnsmessage.Message) { m.Answers = nil }},
		{"wrong answer class", false, func(m *dnsmessage.Message) { m.Answers[0].Header.Class = dnsmessage.ClassCHAOS }},
		{"unrelated answer", false, func(m *dnsmessage.Message) { m.Answers[0].Header.Name = dnsmessage.MustNewName("example.test.") }},
		{"wrong owner of same length", false, func(m *dnsmessage.Message) { m.Answers[0].Header.Name = otherName }},
		{"NXDOMAIN with answer", false, func(m *dnsmessage.Message) { m.RCode = dnsmessage.RCodeNameError }},
		{"not a reply", false, func(m *dnsmessage.Message) { m.Response = false }},
		{"truncated", false, func(m *dnsmessage.Message) { m.Truncated = true }},
		{"server failure", false, func(m *dnsmessage.Message) { m.RCode = dnsmessage.RCodeServerFailure }},
		{"malformed", false, nil},
		{"oversized", false, nil},
		{"canceled while waiting", false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			tap := fakeExchanger(func(waiting context.Context, source, server netip.Addr, query []byte) ([]byte, error) {
				var message dnsmessage.Message
				if source != probeLocal || server != probeResolver || message.Unpack(query) != nil || message.Response ||
					!message.RecursionDesired || len(message.Questions) != 1 || message.Questions[0] != question {
					t.Error("expected a single fuzevpn.com. IN A query from the tunnel address")
					return nil, errors.New("unexpected question")
				}
				if tc.name == "canceled while waiting" {
					cancel()
					<-waiting.Done()
					return nil, waiting.Err()
				}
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
					return nil, err
				}
				switch tc.name {
				case "malformed":
					wire = wire[:len(wire)-1]
				case "oversized":
					wire = append(wire, make([]byte, 513-len(wire))...)
				}
				return wire, nil
			})
			done := make(chan bool, 1)
			go func() { done <- probeDNS(ctx, tap, probeLocal, probeResolver) }()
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

// Each question is bounded (2 s); invalid questions never reach the tap.
func TestProbeDNSGivesUpWithoutReply(t *testing.T) {
	silent := fakeExchanger(func(ctx context.Context, _, _ netip.Addr, _ []byte) ([]byte, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	started := time.Now()
	if probeDNS(t.Context(), silent, probeLocal, probeResolver) {
		t.Fatal("a question without reply passed")
	}
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("the question was not bounded: %v", elapsed)
	}
	stopped := fakeExchanger(func(context.Context, netip.Addr, netip.Addr, []byte) ([]byte, error) {
		return nil, errTapClosed
	})
	if probeDNS(t.Context(), stopped, probeLocal, probeResolver) {
		t.Fatal("a stopped tunnel passed")
	}
	asked := false
	recorder := fakeExchanger(func(context.Context, netip.Addr, netip.Addr, []byte) ([]byte, error) {
		asked = true
		return nil, errors.New("unexpected question")
	})
	v6 := netip.MustParseAddr("fd66::2")
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if probeDNS(t.Context(), nil, probeLocal, probeResolver) ||
		probeDNS(t.Context(), recorder, v6, probeResolver) || probeDNS(t.Context(), recorder, probeLocal, v6) ||
		probeDNS(t.Context(), recorder, netip.IPv4Unspecified(), probeResolver) ||
		probeDNS(t.Context(), recorder, probeLocal, netip.IPv4Unspecified()) ||
		probeDNS(canceled, recorder, probeLocal, probeResolver) || asked {
		t.Fatal("expected invalid questions to be rejected before the exchange")
	}
}

// The check rotates over the resolvers until one answers or it is cancelled.
func TestProbeTunnelRotatesOverTheResolvers(t *testing.T) {
	second := netip.MustParseAddr("10.64.0.2")
	var mu sync.Mutex
	var asked []netip.Addr
	tap := fakeExchanger(func(_ context.Context, source, resolver netip.Addr, query []byte) ([]byte, error) {
		mu.Lock()
		asked = append(asked, resolver)
		mu.Unlock()
		if source != probeLocal || resolver != second {
			return nil, errors.New("no reply")
		}
		var message dnsmessage.Message
		if message.Unpack(query) != nil {
			return nil, errors.New("bad question")
		}
		message.Response, message.RCode = true, dnsmessage.RCodeNameError
		return message.Pack()
	})
	servers := []netip.Addr{probeResolver, second}
	if probeTunnel(t.Context(), nil, []netip.Addr{probeLocal}, servers) ||
		probeTunnel(t.Context(), tap, nil, servers) || probeTunnel(t.Context(), tap, []netip.Addr{probeLocal}, nil) {
		t.Fatal("a check without tap, address or resolver passed")
	}
	if !probeTunnel(t.Context(), tap, []netip.Addr{probeLocal}, servers) {
		t.Fatal("the second resolver's answer did not pass the check")
	}
	mu.Lock()
	order := append([]netip.Addr(nil), asked...)
	mu.Unlock()
	if len(order) != 2 || order[0] != probeResolver || order[1] != second {
		t.Fatalf("unexpected resolver order %v", order)
	}
	ctx, cancel := context.WithCancel(t.Context())
	silent := fakeExchanger(func(context.Context, netip.Addr, netip.Addr, []byte) ([]byte, error) {
		cancel()
		return nil, errors.New("no reply")
	})
	if probeTunnel(ctx, silent, []netip.Addr{probeLocal}, servers) {
		t.Fatal("a cancelled check passed")
	}
}

func TestProbeTunnelReachesLastResolverAndCancelsOthers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		servers := make([]netip.Addr, maxAmneziaWGResolver)
		for i := range servers {
			servers[i] = netip.AddrFrom4([4]byte{10, 64, 0, byte(i + 1)})
		}
		var mu sync.Mutex
		active, peak, cancelled := 0, 0, 0
		asked := make(map[netip.Addr]int)
		tap := fakeExchanger(func(ctx context.Context, _, resolver netip.Addr, query []byte) ([]byte, error) {
			mu.Lock()
			asked[resolver]++
			active++
			peak = max(peak, active)
			mu.Unlock()
			defer func() {
				mu.Lock()
				active--
				if ctx.Err() == context.Canceled {
					cancelled++
				}
				mu.Unlock()
			}()
			if resolver != servers[len(servers)-1] {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			var reply dnsmessage.Message
			if err := reply.Unpack(query); err != nil {
				return nil, err
			}
			reply.Response, reply.RCode = true, dnsmessage.RCodeNameError
			return reply.Pack()
		})
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		if !probeTunnel(ctx, tap, []netip.Addr{probeLocal}, servers) || ctx.Err() != nil {
			t.Fatal("the last resolver was not reached within the startup window")
		}
		mu.Lock()
		defer mu.Unlock()
		if len(asked) != len(servers) || active != 0 || peak != 2 || cancelled != 1 {
			t.Fatalf("resolvers %v, active %d, peak %d, cancelled %d", asked, active, peak, cancelled)
		}
	})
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

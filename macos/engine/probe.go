// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// The AmneziaWG tunnel check: ask a fixed DNS question through the tunnel
// itself (dnstap.go) until one resolver answers. The Windows helper (probe_windows.go)
// also accepts an HTTPS request to the API; on macOS that request would need
// a provider socket inside the provider's own tunnel, which macOS is expected
// to refuse, so only the DNS question remains. Every application resolves through these
// resolvers, so a tunnel that cannot reach them is not usable anyway.

var probeDNSLog rateLimit

// exchanger asks one DNS question through the tunnel (dnsTap).
type exchanger interface {
	exchange(ctx context.Context, source, resolver netip.Addr, query []byte) ([]byte, error)
}

func probeTunnel(ctx context.Context, tap exchanger, addresses, servers []netip.Addr) bool {
	if tap == nil || len(addresses) == 0 || len(servers) == 0 {
		return false
	}
	// Stagger questions by one second, without making each resolver wait
	// for its predecessor's two-second timeout. Even eight resolvers must
	// get a turn within the 15 s after a handshake. Two can be outstanding.
	ctx, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	defer workers.Wait()
	defer cancel()
	results := make(chan bool, min(2, len(servers)))
	timer := time.NewTimer(0)
	defer timer.Stop()
	attempt, pending := 0, 0
	due := false
	for {
		select {
		case <-ctx.Done():
			return false
		case passed := <-results:
			pending--
			if passed {
				return ctx.Err() == nil
			}
			if ctx.Err() == nil && probeDNSLog.allow(time.Second) {
				logCode(logDebug, logProbeDNSFailed)
			}
		case <-timer.C:
			due = true
		}
		if !due || pending == cap(results) {
			continue
		}
		address := addresses[(attempt/len(servers))%len(addresses)]
		server := servers[attempt%len(servers)]
		if !usableIPv4(address) || !usableIPv4(server) {
			return false
		}
		attempt++
		pending++
		due = false
		timer.Reset(time.Second)
		// A slot stays occupied until the result is consumed, so every
		// worker can finish even if another answer cancelled the round.
		workers.Go(func() { results <- probeDNS(ctx, tap, address, server) })
	}
}

// The single question of the DNS check.
var probeQuestion = dnsmessage.Question{
	Name: dnsmessage.MustNewName("fuzevpn.com."), Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA,
}

// probeDNS asks the question from the tunnel address. The tap returns only
// a reply from that resolver to the question's source port with its ID; no
// returned address is used. A matching negative answer also proves that the
// authenticated tunnel carried data in both directions.
func probeDNS(ctx context.Context, tap exchanger, localIP, resolver netip.Addr) bool {
	if ctx.Err() != nil || tap == nil || !localIP.Is4() || localIP.IsUnspecified() ||
		!resolver.Is4() || resolver.IsUnspecified() {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var id [2]byte
	rand.Read(id[:])
	query := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true},
		Questions: []dnsmessage.Question{probeQuestion},
	}
	request, err := query.Pack()
	if err != nil {
		return false
	}
	reply, err := tap.exchange(ctx, localIP, resolver, request)
	return err == nil && ctx.Err() == nil && acceptProbeReply(query.ID, reply)
}

// The probe name is lowercase. A resolver can change the case of ASCII
// letters independently in the echoed question and the owner of the answer.
func matchesProbeName(name dnsmessage.Name) bool {
	if name.Length != probeQuestion.Name.Length {
		return false
	}
	for i, c := range name.Data[:name.Length] {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != probeQuestion.Name.Data[i] {
			return false
		}
	}
	return true
}

// acceptProbeReply accepts only a reply of at most 512 bytes with the
// query's ID, QR set, not truncated, opcode 0, the same single
// question, and either NXDOMAIN without answers or NOERROR with an A/IN
// answer for the asked name.
func acceptProbeReply(id uint16, packet []byte) bool {
	var reply dnsmessage.Message
	if len(packet) > 512 || reply.Unpack(packet) != nil ||
		reply.ID != id || !reply.Response || reply.Truncated || reply.OpCode != 0 ||
		len(reply.Questions) != 1 {
		return false
	}
	question := reply.Questions[0]
	if question.Type != probeQuestion.Type || question.Class != probeQuestion.Class || !matchesProbeName(question.Name) {
		return false
	}
	if reply.RCode == dnsmessage.RCodeNameError {
		return len(reply.Answers) == 0
	}
	if reply.RCode == dnsmessage.RCodeSuccess {
		for _, answer := range reply.Answers {
			if answer.Header.Type == probeQuestion.Type && answer.Header.Class == probeQuestion.Class &&
				matchesProbeName(answer.Header.Name) {
				return true
			}
		}
	}
	return false
}

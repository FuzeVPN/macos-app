// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"net/netip"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// The AmneziaWG tunnel check: one DNS question to a tunnel resolver, asked
// through the tunnel itself (dnstap.go). The Windows helper (probe_windows.go)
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
	for attempt := 0; ctx.Err() == nil; attempt++ {
		address := addresses[(attempt/len(servers))%len(addresses)]
		server := servers[attempt%len(servers)]
		if !usableIPv4(address) || !usableIPv4(server) {
			return false
		}
		if probeDNS(ctx, tap, address, server) {
			return true
		}
		if ctx.Err() == nil && probeDNSLog.allow(time.Second) {
			logCode(logDebug, logProbeDNSFailed)
		}
		timer := time.NewTimer(time.Second)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return false
		}
	}
	return false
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

// acceptProbeReply accepts only a reply of at most 512 bytes with the
// query's ID, QR set, not truncated, opcode 0, exactly the same single
// question, and either NXDOMAIN without answers or NOERROR with an A/IN
// answer for the asked name.
func acceptProbeReply(id uint16, packet []byte) bool {
	var reply dnsmessage.Message
	if len(packet) > 512 || reply.Unpack(packet) != nil ||
		reply.ID != id || !reply.Response || reply.Truncated || reply.OpCode != 0 ||
		len(reply.Questions) != 1 || reply.Questions[0] != probeQuestion {
		return false
	}
	if reply.RCode == dnsmessage.RCodeNameError {
		return len(reply.Answers) == 0
	}
	if reply.RCode == dnsmessage.RCodeSuccess {
		for _, answer := range reply.Answers {
			if answer.Header.Type == probeQuestion.Type && answer.Header.Class == probeQuestion.Class &&
				answer.Header.Name == probeQuestion.Name {
				return true
			}
		}
	}
	return false
}

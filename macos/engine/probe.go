// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/http"
	"net/netip"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// The AmneziaWG tunnel check of the Windows helper (probe_windows.go): an
// HTTPS request to the API, or one DNS question to a tunnel resolver,
// through the tunnel interface only. Only the interface pinning differs
// (IP_BOUND_IF instead of IP_UNICAST_IF, see bindif_darwin.go).

const probeURL = "https://api.fuzevpn.com/healthz"

var (
	probeHTTPLog rateLimit
	probeDNSLog  rateLimit
)

func probeTunnel(ctx context.Context, index uint32, addresses, servers []netip.Addr) bool {
	if index == 0 || len(addresses) == 0 || len(servers) == 0 {
		return false
	}
	for attempt := 0; ctx.Err() == nil; attempt++ {
		address := addresses[(attempt/len(servers))%len(addresses)]
		server := servers[attempt%len(servers)]
		if !usableIPv4(address) || !usableIPv4(server) {
			return false
		}
		// The control plane can be unreachable on a working tunnel. Use
		// one independent question only when the HTTPS check did not pass.
		if attemptProbe(ctx, index, address, server) {
			return true
		}
		if ctx.Err() == nil && probeHTTPLog.allow(time.Second) {
			logCode(logDebug, logProbeHTTPFailed)
		}
		if probeDNS(ctx, index, address, netip.AddrPortFrom(server, 53)) {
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

// A connected UDP socket pins the source address and accepts packets from
// the configured tunnel resolver only. This check bypasses the system DNS
// cache. No returned address is used. A matching negative answer also
// proves that the authenticated tunnel carried data in both directions.
func probeDNS(ctx context.Context, index uint32, localIP netip.Addr, resolver netip.AddrPort) bool {
	if ctx.Err() != nil || index == 0 || !localIP.Is4() || localIP.IsUnspecified() ||
		!resolver.Addr().Is4() || resolver.Addr().IsUnspecified() || resolver.Port() == 0 {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	dialer := net.Dialer{LocalAddr: net.UDPAddrFromAddrPort(netip.AddrPortFrom(localIP, 0)),
		Control: bindToInterface(index)}
	conn, err := dialer.DialContext(ctx, "udp4", resolver.String())
	if err != nil {
		return false
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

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
	if _, err := conn.Write(request); err != nil {
		return false
	}
	var packet [513]byte // No EDNS: reject truncated or oversized responses.
	n, err := conn.Read(packet[:])
	return err == nil && ctx.Err() == nil && acceptProbeReply(query.ID, packet[:n])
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

func attemptProbe(ctx context.Context, index uint32, localIP, server netip.Addr) bool {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	bindInterface := bindToInterface(index)
	resolverAddress := netip.AddrPortFrom(server, 53).String()
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			dialer := net.Dialer{Control: bindInterface}
			if network == "tcp" || network == "tcp4" {
				dialer.LocalAddr = net.TCPAddrFromAddrPort(netip.AddrPortFrom(localIP, 0))
				network = "tcp4"
			} else {
				dialer.LocalAddr = net.UDPAddrFromAddrPort(netip.AddrPortFrom(localIP, 0))
				network = "udp4"
			}
			return dialer.DialContext(ctx, network, resolverAddress)
		},
	}
	dialer := net.Dialer{LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(localIP, 0)),
		Resolver: resolver, Control: bindInterface}
	transport := &http.Transport{
		// The transport detaches connection setup from request cancellation.
		// Use the original four-second budget for this one-request probe.
		DialContext: func(_ context.Context, _, address string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", address)
		},
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 16 * 1024,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
	if err != nil {
		return false
	}
	response, err := client.Do(request)
	if err != nil {
		return false
	}
	defer response.Body.Close()
	return response.StatusCode >= 200 && response.StatusCode < 300
}

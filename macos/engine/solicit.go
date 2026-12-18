// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"net"
	"net/netip"
	"time"
)

// solicitationQuery is the fixed DNS question of SolicitTunnelTraffic
// (Windows wireguard_tunnel.cpp): ID 0x4655, RD, one question
// "api.fuzevpn.com" IN A. It merely creates tunneled traffic; no answer is
// read or trusted. Only the peer counters can qualify the data path.
var solicitationQuery = []byte{
	0x46, 0x55, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	3, 'a', 'p', 'i', 7, 'f', 'u', 'z', 'e', 'v', 'p', 'n', 3, 'c', 'o', 'm', 0,
	0x00, 0x01, 0x00, 0x01,
}

// solicit sends the query once to port 53 of each resolver whose family has
// a tunnel address, from that address, through the tunnel interface only.
// An unavailable family or address is skipped: it never falls back to
// another interface.
func solicit(index uint32, addresses []netip.Prefix, resolvers []netip.Addr) {
	if index == 0 {
		return
	}
	for _, resolver := range resolvers {
		source, ok := firstAddressOfFamily(addresses, resolver.Is6())
		if !ok {
			continue
		}
		network, local := "udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(source, 0))
		if resolver.Is6() {
			network = "udp6"
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		dialer := net.Dialer{LocalAddr: local, Control: bindToInterface(index)}
		conn, err := dialer.DialContext(ctx, network, netip.AddrPortFrom(resolver, 53).String())
		cancel()
		if err != nil {
			continue
		}
		_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
		_, _ = conn.Write(solicitationQuery)
		conn.Close()
	}
}

func firstAddressOfFamily(addresses []netip.Prefix, ipv6 bool) (netip.Addr, bool) {
	for _, prefix := range addresses {
		if addr := prefix.Addr(); addr.Is6() == ipv6 {
			return addr, true
		}
	}
	return netip.Addr{}, false
}

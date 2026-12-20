// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"net/netip"
	"time"
)

// solicitationQuery is the fixed DNS question of SolicitTunnelTraffic
// (Windows wireguard_tunnel.cpp): ID 0x4655, RD, one question
// "api.fuzevpn.com" IN A. It merely creates tunneled traffic (and, before
// the first handshake, starts one); the reply is taken out of the tunnel and
// dropped. Only the peer counters can qualify the data path.
var solicitationQuery = []byte{
	0x46, 0x55, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	3, 'a', 'p', 'i', 7, 'f', 'u', 'z', 'e', 'v', 'p', 'n', 3, 'c', 'o', 'm', 0,
	0x00, 0x01, 0x00, 0x01,
}

// How long a solicitation's reply is awaited (and kept from the utun).
const solicitReplyWindow = 2 * time.Second

// solicit asks the question once of each resolver whose family has a
// tunnel address, through the tunnel itself, without waiting. An unavailable
// family is skipped.
func solicit(tap *dnsTap, addresses []netip.Prefix, resolvers []netip.Addr) {
	for _, resolver := range resolvers {
		source, ok := firstAddressOfFamily(addresses, resolver.Is6())
		if !ok {
			continue
		}
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), solicitReplyWindow)
			defer cancel()
			_, _ = tap.exchange(ctx, source, resolver, solicitationQuery)
		}()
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

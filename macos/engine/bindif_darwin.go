// SPDX-License-Identifier: MPL-2.0

package main

import "golang.org/x/sys/unix"

// IP_BOUND_IF and IPV6_BOUND_IF take the interface index in host order.
// Scoped routing then sends the socket's packets through that interface
// only, as Xray's sockopt_darwin.go does.
func setBoundInterface(fd uintptr, ipv6 bool, index uint32) error {
	if ipv6 {
		return unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, int(index))
	}
	return unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, int(index))
}

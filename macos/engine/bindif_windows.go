// SPDX-License-Identifier: MPL-2.0

package main

import (
	"math/bits"

	"golang.org/x/sys/windows"
)

// The engine ships for darwin only. This Windows implementation lets the
// unit tests exercise real interface pinning on a Windows development host,
// with the options of the Windows helper (probe_windows.go): option 31 is
// IP_UNICAST_IF (network order) or IPV6_UNICAST_IF (host order).
func setBoundInterface(fd uintptr, ipv6 bool, index uint32) error {
	const unicastIf = 31
	if ipv6 {
		return windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, unicastIf, int(index))
	}
	return windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, unicastIf,
		int(bits.ReverseBytes32(index)))
}

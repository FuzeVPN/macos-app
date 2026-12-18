// SPDX-License-Identifier: MPL-2.0

package main

import (
	"strings"
	"syscall"
)

// bindToInterface returns a socket Control function that pins every socket
// it sees to one interface. The family comes from the network ("tcp4",
// "udp6", ...), which net.Dialer always passes in its resolved form.
func bindToInterface(index uint32) func(network, address string, c syscall.RawConn) error {
	return func(network, _ string, c syscall.RawConn) error {
		ipv6 := strings.HasSuffix(network, "6")
		var bindErr error
		if err := c.Control(func(fd uintptr) { bindErr = setBoundInterface(fd, ipv6, index) }); err != nil {
			return err
		}
		return bindErr
	}
}

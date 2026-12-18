// SPDX-License-Identifier: MPL-2.0

package main

import (
	"errors"
	"net"
	"os"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"golang.org/x/sys/unix"
)

// openUtun wraps a duplicate of the provider's utun control socket. The
// original descriptor stays owned by NEPacketTunnelFlow; the device owns
// the duplicate and closes it. The MTU is left to the tunnel network
// settings (0: no SIOCSIFMTU). Note that O_NONBLOCK applies to the shared
// open file description, as with WireGuardKit.
func openUtun(fd int32) (tun.Device, uint32, error) {
	if fd < 0 {
		return nil, 0, errors.New("invalid descriptor")
	}
	dup, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, 0, err
	}
	if err := unix.SetNonblock(dup, true); err != nil {
		unix.Close(dup)
		return nil, 0, err
	}
	file := os.NewFile(uintptr(dup), "/dev/tun")
	// CreateTUNFromFile reads the interface name with UTUN_OPT_IFNAME, which
	// fails unless the descriptor is a utun control socket. It closes the
	// file itself when it fails; closing an os.File twice is harmless.
	device, err := tun.CreateTUNFromFile(file, 0)
	if err != nil {
		file.Close()
		return nil, 0, err
	}
	name, err := device.Name()
	if err != nil {
		device.Close()
		return nil, 0, err
	}
	iface, err := net.InterfaceByName(name)
	if err != nil || iface.Index <= 0 {
		device.Close()
		return nil, 0, errors.New("utun interface not found")
	}
	return device, uint32(iface.Index), nil
}

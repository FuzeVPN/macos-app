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
// open file description, as with WireGuardKit. The duplicate must be
// non-blocking before os.NewFile: the file is then pollable (and its Fd
// method leaves it non-blocking), and the poller's read deadline wakes an
// idle read for the engine's own DNS questions (dnstap.go). The interface
// lookup below also supplies the initial link state of the existing utun.
func openUtun(fd int32) (tun.Device, error) {
	if fd < 0 {
		return nil, errors.New("invalid descriptor")
	}
	dup, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if err := unix.SetNonblock(dup, true); err != nil {
		unix.Close(dup)
		return nil, err
	}
	file := os.NewFile(uintptr(dup), "/dev/tun")
	// CreateTUNFromFile reads the interface name with UTUN_OPT_IFNAME, which
	// fails unless the descriptor is a utun control socket. It closes the
	// file itself when it fails; closing an os.File twice is harmless.
	device, err := tun.CreateTUNFromFile(file, 0)
	if err != nil {
		file.Close()
		return nil, err
	}
	name, err := device.Name()
	if err != nil {
		device.Close()
		return nil, err
	}
	iface, err := net.InterfaceByName(name)
	if err != nil || iface.Index <= 0 {
		device.Close()
		return nil, errors.New("utun interface not found")
	}
	return &attachedUtun{Device: device, up: iface.Flags&net.FlagUp != 0}, nil
}

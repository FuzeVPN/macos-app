// SPDX-License-Identifier: MPL-2.0

//go:build !darwin

package main

import (
	"errors"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

// The engine drives a macOS utun only. Other hosts build the package for
// its unit tests, which supply in-memory devices instead.
func openUtun(int32) (tun.Device, uint32, error) {
	return nil, 0, errors.ErrUnsupported
}

// SPDX-License-Identifier: MPL-2.0

//go:build !darwin && !windows

package main

import "errors"

// Interface pinning is implemented for darwin (and Windows test hosts)
// only. Refuse instead of sending through an unpinned socket.
func setBoundInterface(uintptr, bool, uint32) error {
	return errors.ErrUnsupported
}

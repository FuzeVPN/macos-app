// SPDX-License-Identifier: MPL-2.0

//go:build !fuzevpn_xray_patched

package main

// Built against the pristine Xray-core module (host unit tests, go vet).
// The relay then refuses to start, exactly as with a missing version stamp:
// only tools/build-engine.sh produces a Stealth-capable engine.
const xrayPatchApplied = false

func newDialerScope() dialerScope { return nil }

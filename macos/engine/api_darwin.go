// SPDX-License-Identifier: MPL-2.0

//go:build darwin && cgo

package main

// The cgo preamble takes the types and constants from the committed header;
// the prototypes come from the //export functions below (header_test.go
// checks them against include/fuzeengine.h). cgo copies this preamble into
// its export header, so it holds declarations only: the log trampoline is
// defined in logsink_darwin.go.

/*
#cgo CFLAGS: -I${SRCDIR}/include
#define FUZEENGINE_CGO_PREAMBLE 1
#include <stdlib.h>
#include "fuzeengine.h"
*/
import "C"

import "unsafe"

// copyProfile copies the caller's buffer into Go memory; the engine clears
// the copy once decoded. A NULL, empty or oversized buffer gives nil, which
// every start rejects as FUZE_E_INVALID_CONFIG.
func copyProfile(profile *C.uint8_t, length C.size_t) []byte {
	if profile == nil || length == 0 || length > maxProfileSize {
		return nil
	}
	return C.GoBytes(unsafe.Pointer(profile), C.int(length))
}

//export fuze_set_logger
func fuze_set_logger(context unsafe.Pointer, fn C.fuze_log_fn) {
	setLogSink(cLogSink(context, fn))
}

//export fuze_engine_info
func fuze_engine_info() *C.char {
	return C.CString(engineInfo())
}

//export fuze_free
func fuze_free(p unsafe.Pointer) {
	C.free(p)
}

//export fuze_awg_start
func fuze_awg_start(tunFD C.int32_t, profile *C.uint8_t, length C.size_t) C.int32_t {
	return C.int32_t(tunnelStart(kindAmneziaWG, int32(tunFD), copyProfile(profile, length)))
}

//export fuze_wg_start
func fuze_wg_start(tunFD C.int32_t, profile *C.uint8_t, length C.size_t) C.int32_t {
	return C.int32_t(tunnelStart(kindWireGuard, int32(tunFD), copyProfile(profile, length)))
}

//export fuze_tunnel_status_get
func fuze_tunnel_status_get(handle C.int32_t, out *C.fuze_tunnel_status) C.int32_t {
	status, code := tunnelStatusGet(int32(handle))
	if code != codeOK {
		return C.int32_t(code)
	}
	if out == nil {
		return C.int32_t(codeInvalidConfig)
	}
	out.last_handshake_unix_sec = C.int64_t(status.lastHandshake)
	out.rx_bytes = C.uint64_t(status.received)
	out.tx_bytes = C.uint64_t(status.sent)
	out.probe_passed = C.int32_t(status.probePassed)
	out.stopped_code = C.int32_t(status.stoppedCode)
	return C.int32_t(codeOK)
}

//export fuze_tunnel_solicit
func fuze_tunnel_solicit(handle C.int32_t) C.int32_t {
	return C.int32_t(tunnelSolicit(int32(handle)))
}

//export fuze_tunnel_path_changed
func fuze_tunnel_path_changed(handle C.int32_t) C.int32_t {
	return C.int32_t(tunnelPathChanged(int32(handle)))
}

//export fuze_tunnel_stop
func fuze_tunnel_stop(handle C.int32_t) {
	tunnelStop(int32(handle))
}

//export fuze_stealth_start
func fuze_stealth_start(profile *C.uint8_t, length C.size_t, boundIfIndex C.uint32_t, outPort *C.uint16_t) C.int32_t {
	data := copyProfile(profile, length)
	if outPort == nil {
		clear(data)
		return C.int32_t(codeInvalidConfig)
	}
	handle, port := stealthStart(data, uint32(boundIfIndex))
	if handle >= 0 {
		*outPort = C.uint16_t(port)
	}
	return C.int32_t(handle)
}

//export fuze_stealth_alive
func fuze_stealth_alive(handle C.int32_t) C.int32_t {
	return C.int32_t(stealthAlive(int32(handle)))
}

//export fuze_stealth_stop
func fuze_stealth_stop(handle C.int32_t) {
	stealthStop(int32(handle))
}

//export fuze_stop_all
func fuze_stop_all() {
	stopAll()
}

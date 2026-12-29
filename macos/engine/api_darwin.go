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
#include <string.h>
#include "fuzeengine.h"
*/
import "C"

import (
	"time"
	"unsafe"
)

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
func fuze_awg_start(tunFD C.int32_t, profile *C.uint8_t, length C.size_t, boundIfIndex C.uint32_t) C.int32_t {
	return C.int32_t(tunnelStart(kindAmneziaWG, int32(tunFD), copyProfile(profile, length), uint32(boundIfIndex)))
}

//export fuze_wg_start
func fuze_wg_start(tunFD C.int32_t, profile *C.uint8_t, length C.size_t, boundIfIndex C.uint32_t) C.int32_t {
	return C.int32_t(tunnelStart(kindWireGuard, int32(tunFD), copyProfile(profile, length), uint32(boundIfIndex)))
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
	out.refused_sends = C.uint64_t(status.refused)
	out.last_handshake_nsec = C.uint32_t(status.lastHandshakeNsec)
	out.received_ip_packets = C.uint64_t(status.receivedIP)
	return C.int32_t(codeOK)
}

//export fuze_tunnel_solicit
func fuze_tunnel_solicit(handle C.int32_t) C.int32_t {
	return C.int32_t(tunnelSolicit(int32(handle)))
}

//export fuze_tunnel_path_changed
func fuze_tunnel_path_changed(handle C.int32_t, boundIfIndex C.uint32_t) C.int32_t {
	return C.int32_t(tunnelPathChanged(int32(handle), uint32(boundIfIndex), false))
}

//export fuze_tunnel_woke
func fuze_tunnel_woke(handle C.int32_t, boundIfIndex C.uint32_t) C.int32_t {
	return C.int32_t(tunnelPathChanged(int32(handle), uint32(boundIfIndex), true))
}

// cText reads a numeric address argument (at most 64 bytes are read).
func cText(text *C.char) string {
	return C.GoStringN(text, C.int(C.strnlen(text, 64)))
}

// copyOut copies data to the caller's buffer of capacity bytes; false when
// it does not fit.
func copyOut(target *C.uint8_t, capacity C.size_t, data []byte) bool {
	if C.size_t(len(data)) > capacity {
		return false
	}
	copy(unsafe.Slice((*byte)(unsafe.Pointer(target)), len(data)), data)
	return true
}

//export fuze_tunnel_dns_exchange
func fuze_tunnel_dns_exchange(handle C.int32_t, resolver *C.char, query *C.uint8_t, queryLength C.size_t,
	reply *C.uint8_t, capacity C.size_t, timeoutMs C.uint32_t) C.int32_t {
	if resolver == nil || query == nil || reply == nil || queryLength == 0 || queryLength > tapMaxQuery ||
		capacity == 0 {
		return C.int32_t(codeInvalidConfig)
	}
	message := C.GoBytes(unsafe.Pointer(query), C.int(queryLength))
	answer, code := tunnelDNSExchange(int32(handle), cText(resolver), message,
		time.Duration(timeoutMs)*time.Millisecond)
	if code != codeOK {
		return C.int32_t(code)
	}
	if !copyOut(reply, capacity, answer) {
		return C.int32_t(codeInvalidConfig)
	}
	return C.int32_t(len(answer))
}

//export fuze_dns_packet_build
func fuze_dns_packet_build(source, resolver *C.char, query *C.uint8_t, queryLength C.size_t,
	packet *C.uint8_t, capacity C.size_t) C.int32_t {
	if source == nil || resolver == nil || query == nil || packet == nil || queryLength == 0 ||
		queryLength > tapMaxQuery {
		return C.int32_t(codeInvalidConfig)
	}
	built, code := dnsQueryPacket(cText(source), cText(resolver), C.GoBytes(unsafe.Pointer(query), C.int(queryLength)))
	if code != codeOK || !copyOut(packet, capacity, built) {
		return C.int32_t(codeInvalidConfig)
	}
	return C.int32_t(len(built))
}

//export fuze_dns_packet_reply
func fuze_dns_packet_reply(question *C.uint8_t, questionLength C.size_t, packet *C.uint8_t, length C.size_t,
	reply *C.uint8_t, capacity C.size_t) C.int32_t {
	if question == nil || packet == nil || reply == nil || questionLength == 0 || length == 0 ||
		questionLength > 0xffff || length > 0xffff {
		return C.int32_t(codeInvalidConfig)
	}
	// Views of the caller's buffers, never retained: only a match is copied.
	payload, ok := dnsReplyPayload(unsafe.Slice((*byte)(unsafe.Pointer(question)), int(questionLength)),
		unsafe.Slice((*byte)(unsafe.Pointer(packet)), int(length)))
	if !ok || !copyOut(reply, capacity, payload) {
		return 0
	}
	return C.int32_t(len(payload))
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

//export fuze_stealth_path_changed
func fuze_stealth_path_changed(handle C.int32_t, boundIfIndex C.uint32_t) C.int32_t {
	return C.int32_t(stealthPathChanged(int32(handle), uint32(boundIfIndex)))
}

//export fuze_stealth_stop
func fuze_stealth_stop(handle C.int32_t) {
	stealthStop(int32(handle))
}

//export fuze_split_open
func fuze_split_open(config *C.uint8_t, length C.size_t) C.int32_t {
	return C.int32_t(splitOpen(copyProfile(config, length)))
}

//export fuze_split_route
func fuze_split_route(handle C.int32_t, address *C.char) C.int32_t {
	if address == nil {
		return C.int32_t(codeInvalidConfig)
	}
	return C.int32_t(splitRoute(int32(handle), cText(address)))
}

// packetView is the caller's packet, rewritten in place and never retained.
func packetView(packet *C.uint8_t, length C.size_t) []byte {
	if packet == nil || length == 0 || length > 0xffff {
		return nil
	}
	return unsafe.Slice((*byte)(unsafe.Pointer(packet)), int(length))
}

//export fuze_split_inbound
func fuze_split_inbound(handle C.int32_t, packet *C.uint8_t, length C.size_t) C.int32_t {
	view := packetView(packet, length)
	if view == nil {
		return C.int32_t(codeInvalidConfig)
	}
	return C.int32_t(splitInbound(int32(handle), view))
}

//export fuze_split_outbound
func fuze_split_outbound(handle C.int32_t, packet *C.uint8_t, length C.size_t) C.int32_t {
	view := packetView(packet, length)
	if view == nil {
		return C.int32_t(codeInvalidConfig)
	}
	return C.int32_t(splitOutbound(int32(handle), view))
}

//export fuze_split_next
func fuze_split_next(handle C.int32_t, out *C.uint8_t, capacity C.size_t, timeoutMs C.uint32_t) C.int32_t {
	if out == nil || capacity < splitBatchCapacity {
		return C.int32_t(codeInvalidConfig)
	}
	text, code := splitNext(int32(handle), time.Duration(timeoutMs)*time.Millisecond)
	if code != codeOK {
		return C.int32_t(code)
	}
	copyOut(out, capacity, []byte(text))
	return C.int32_t(len(text))
}

//export fuze_split_done
func fuze_split_done(handle, result C.int32_t) C.int32_t {
	return C.int32_t(splitDone(int32(handle), int32(result)))
}

//export fuze_split_take
func fuze_split_take(handle C.int32_t, packet *C.uint8_t, capacity C.size_t) C.int32_t {
	if packet == nil || capacity < 0xffff {
		return C.int32_t(codeInvalidConfig)
	}
	taken, code := splitTake(int32(handle))
	if code != codeOK {
		return C.int32_t(code)
	}
	copyOut(packet, capacity, taken)
	return C.int32_t(len(taken))
}

//export fuze_split_close
func fuze_split_close(handle C.int32_t) {
	splitClose(int32(handle))
}

//export fuze_stop_all
func fuze_stop_all() {
	stopAll()
}

// SPDX-License-Identifier: MPL-2.0

package main

import "errors"

// Return codes of the C API. They mirror the FUZE_* macros of
// include/fuzeengine.h; header_test.go keeps both in step.
const (
	codeOK            int32 = 0
	codeInvalidConfig int32 = -1  // "invalid_config": JSON, validation or version stamp
	codeEngineConfig  int32 = -2  // "engine_config": the engine rejected the UAPI
	codeTun           int32 = -3  // "adapter_create": bad descriptor, not a utun, dup failed
	codeEngineStart   int32 = -4  // "engine_start": the device did not come up
	codeEngineStopped int32 = -5  // "engine_stopped": the device closed itself
	codeEngineStats   int32 = -6  // "engine_stats": no complete statistics for the peer
	codeNetwork       int32 = -7  // stealth "network": port, dialer or Xray start
	codeBusy          int32 = -8  // a tunnel (or a stealth relay) already exists
	codeUnknownHandle int32 = -9  // no live object has this handle
	codeExhausted     int32 = -10 // the handle counter reached INT32_MAX
)

// Diagnostic names of the return codes (the Windows helper strings).
var codeNames = map[int32]string{
	codeInvalidConfig: "invalid_config",
	codeEngineConfig:  "engine_config",
	codeTun:           "adapter_create",
	codeEngineStart:   "engine_start",
	codeEngineStopped: "engine_stopped",
	codeEngineStats:   "engine_stats",
	codeNetwork:       "network",
	codeBusy:          "busy",
	codeUnknownHandle: "unknown_handle",
	codeExhausted:     "exhausted",
}

// Log levels passed to the log sink (FUZE_LOG_* in the header).
const (
	logDebug int32 = 0
	logInfo  int32 = 1
	logWarn  int32 = 2
	logError int32 = 3
)

// Largest profile accepted at the C boundary, as the Windows helper frame.
const maxProfileSize = 64 * 1024

var errInvalidConfig = errors.New("invalid tunnel configuration")

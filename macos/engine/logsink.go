// SPDX-License-Identifier: MPL-2.0

package main

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
)

// Fixed log codes. The sink only ever receives one of these constants:
// never a peer, an endpoint, a key, profile text or a system error string.
const (
	// Device (amneziawg-go Errorf formats, see deviceLogCode).
	logWGTunIO       = "wg_tun_io"
	logWGConfig      = "wg_config"
	logWGStart       = "wg_start"
	logWGBind        = "wg_bind"
	logWGSend        = "wg_send"
	logWGHandshake   = "wg_handshake"
	logWGLoop        = "wg_loop"
	logWGEngineError = "wg_engine_error"

	// Engine.
	logAWGInvalidConfig = "awg_invalid_config"
	logWGInvalidConfig  = "wg_invalid_config"
	logTunOpenFailed    = "tun_open_failed"
	logProbePassed      = "probe_passed"
	logProbeDNSFailed   = "probe_dns_failed"
	logTapWakeFailed    = "tap_wake_failed"
	logSplitTableFull   = "split_table_full"
	logSplitPanic       = "split_panic"

	// Stealth relay.
	logXrayError           = "xray_error"
	logXrayWarning         = "xray_warning"
	logXrayDialRefused     = "xray_dial_refused"
	logXrayBindFailed      = "xray_bind_failed"
	logXrayStopTimeout     = "xray_stop_timeout"
	logXrayVersionMismatch = "xray_version_mismatch"
)

// allLogCodes lists every code the engine can emit (tests check the shape).
var allLogCodes = []string{
	logWGTunIO, logWGConfig, logWGStart, logWGBind, logWGSend, logWGHandshake, logWGLoop, logWGEngineError,
	logAWGInvalidConfig, logWGInvalidConfig, logTunOpenFailed, logProbePassed, logProbeDNSFailed,
	logTapWakeFailed, logSplitTableFull, logSplitPanic, logXrayError, logXrayWarning, logXrayDialRefused,
	logXrayBindFailed, logXrayStopTimeout, logXrayVersionMismatch,
}

type logFunc func(level int32, code string)

// The sink installed by fuze_set_logger (or by tests). Called from any
// goroutine, possibly concurrently.
var logSink atomic.Pointer[logFunc]

func setLogSink(fn logFunc) {
	if fn == nil {
		logSink.Store(nil)
		return
	}
	logSink.Store(&fn)
}

func logCode(level int32, code string) {
	if sink := logSink.Load(); sink != nil {
		(*sink)(level, code)
	}
}

// rateLimit lets one event through per window.
type rateLimit struct{ last atomic.Int64 }

func (r *rateLimit) allow(window time.Duration) bool {
	now := time.Now().UnixNano()
	last := r.last.Load()
	return now-last >= int64(window) && r.last.CompareAndSwap(last, now)
}

// deviceLogCode maps an amneziawg-go Errorf format string to a fixed code.
// The arguments are never formatted. Re-derive this table on every engine
// bump: the pinned engine's formats are listed in logsink_test.go.
func deviceLogCode(format string) string {
	switch format {
	case "Failed to read packet from TUN device: %v", "Failed to write packets to TUN device: %v":
		return logWGTunIO
	case "IpcSet: %v", "%v":
		// The engine logs every failed UAPI set operation as "%v".
		return logWGConfig
	case "Unable to bring up device: %v":
		return logWGStart
	case "Unable to update bind: %v", "Bind close failed: %v":
		return logWGBind
	case "%v - Failed to send data packets: %v":
		return logWGSend
	case "%v - Failed to send handshake initiation: %v", "%v - Failed to send handshake response: %v",
		"%v - Failed to derive keypair: %v", "%v - Failed to create initiation message: %v",
		"%v - Failed to create response message: %v":
		return logWGHandshake
	}
	return logWGEngineError
}

// newDeviceLogger reports each fixed category at most once for the device,
// including unknown upstream formats. Verbose output is discarded.
func newDeviceLogger() *device.Logger {
	var seen sync.Map
	return &device.Logger{
		Verbosef: device.DiscardLogf,
		Errorf: func(format string, _ ...any) {
			code := deviceLogCode(format)
			if _, duplicate := seen.LoadOrStore(code, true); !duplicate {
				logCode(logError, code)
			}
		},
	}
}

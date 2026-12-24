// SPDX-License-Identifier: MPL-2.0

package main

import (
	"regexp"
	"slices"
	"testing"
)

// Every Errorf format of amneziawg-go v3.1.20261116 (device package), with
// its expected code. Re-derive on every engine bump:
// grep -rn 'log.Errorf(' device/
var pinnedDeviceFormats = map[string]string{
	"Unable to update bind: %v":                           logWGBind,
	"Bind close failed: %v":                               logWGBind,
	"Trouble determining MTU, assuming default: %v":       logWGEngineError,
	"Failed to initialize header cipher":                  logWGEngineError,
	"Invalid packet ended up in the handshake queue":      logWGEngineError,
	"Failed to decode initiation message":                 logWGEngineError,
	"Failed to decode response message":                   logWGEngineError,
	"%v - Failed to derive keypair: %v":                   logWGHandshake,
	"Failed to write packets to TUN device: %v":           logWGTunIO,
	"%v - Failed to create initiation message: %v":        logWGHandshake,
	"%v - Failed to send handshake initiation: %v":        logWGHandshake,
	"%v - Failed to create response message: %v":          logWGHandshake,
	"%v - Failed to send handshake response: %v":          logWGHandshake,
	"Failed to create cookie reply: %v":                   logWGEngineError,
	"Failed to read packet from TUN device: %v":           logWGTunIO,
	"Routing: header obfuscation failed - packet dropped": logWGEngineError,
	"%v - Failed to send data packets: %v":                logWGSend,
	"Failed to load updated MTU of device: %v":            logWGEngineError,
	"MTU not updated to negative value: %v":               logWGEngineError,
	"%v":                                                  logWGConfig,
	"invalid UAPI operation: %v":                          logWGEngineError,
}

var (
	logAddress = regexp.MustCompile(`[0-9]\.[0-9]|:[0-9]|[0-9a-fA-F]{17,}|=`)
	logShape   = regexp.MustCompile(`^[a-z][a-z0-9_]{2,31}$`)
)

func TestLogCodesAreFixedIdentifiers(t *testing.T) {
	for _, code := range allLogCodes {
		if !logShape.MatchString(code) || logAddress.MatchString(code) {
			t.Errorf("log code %q is not a fixed identifier", code)
		}
	}
	if len(slices.Compact(slices.Sorted(slices.Values(allLogCodes)))) != len(allLogCodes) {
		t.Fatal("duplicate log code")
	}
}

func TestDeviceLoggerReportsFixedCodesOnce(t *testing.T) {
	for format, want := range pinnedDeviceFormats {
		if got := deviceLogCode(format); got != want {
			t.Errorf("format %q mapped to %s, want %s", format, got, want)
		}
	}
	logs := recordLogs(t)
	logger := newDeviceLogger()
	peerArg := "peer(3p7b...IK08)"
	for range 3 {
		for format := range pinnedDeviceFormats {
			logger.Errorf(format, peerArg, "write udp 10.240.0.2:51821->192.0.2.10:51821: sendto: refused")
		}
		logger.Verbosef("%v - Sending handshake initiation to %v", peerArg, "192.0.2.10:51821")
	}
	codes := logs.all()
	seen := map[string]bool{}
	for _, code := range codes {
		if !slices.Contains(allLogCodes, code) || logAddress.MatchString(code) {
			t.Fatalf("the sink received %q", code)
		}
		if seen[code] {
			t.Fatalf("code %s reported twice for one device", code)
		}
		seen[code] = true
	}
	if len(seen) != 6 {
		t.Fatalf("expected the six device categories, got %v", codes)
	}
}

func FuzzDeviceLogCode(f *testing.F) {
	for format := range pinnedDeviceFormats {
		f.Add(format)
	}
	f.Add("%v - Received handshake response from 192.0.2.10:51821 (key 8f3a9c0d1e2f3a4b5c6d)")
	f.Fuzz(func(t *testing.T, format string) {
		code := deviceLogCode(format)
		if !slices.Contains(allLogCodes, code) || logAddress.MatchString(code) {
			t.Fatalf("format %q produced %q", format, code)
		}
	})
}

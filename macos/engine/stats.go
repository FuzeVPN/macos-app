// SPDX-License-Identifier: MPL-2.0 AND MIT
//
// The statistics filter (peerStats) is adapted from the Windows helper of
// FuzeVPN for Windows (windows/amneziawg/tunnel_windows.go, MIT), itself
// adapted from amneziawg-windows/v3 v3.1.20260814. The adapted parts remain
// available under the MIT licence below. FuzeVPN's macOS changes are under
// MPL-2.0.
//
// Copyright (C) 2019-2021 WireGuard LLC. All Rights Reserved.
//
// Permission is hereby granted, free of charge, to any person obtaining a copy of
// this software and associated documentation files (the "Software"), to deal in
// the Software without restriction, including without limitation the rights to
// use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies
// of the Software, and to permit persons to whom the Software is furnished to do
// so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

package main

import (
	"bytes"
	"strconv"
)

// The engine's Get operation serializes its whole state, private key
// included, in memory. Keep only the timestamp and counters of the configured
// server key; the state text never leaves this writer.
type peerStats struct {
	key                       string
	handshake, received, sent uint64
	handshakeNsec             uint64
	fields                    uint8
}

// The pinned engine writes its entire UAPI response in one call.
func (stats *peerStats) Write(data []byte) (int, error) {
	matched := false
	for line := range bytes.Lines(data) {
		key, value, ok := bytes.Cut(bytes.TrimSuffix(line, []byte("\n")), []byte("="))
		if !ok {
			continue
		}
		if string(key) == "public_key" {
			matched = string(value) == stats.key
		}
		if !matched {
			continue
		}
		switch string(key) {
		case "last_handshake_time_sec":
			stats.read(value, &stats.handshake, 1)
		case "last_handshake_time_nsec":
			stats.read(value, &stats.handshakeNsec, 8)
		case "rx_bytes":
			stats.read(value, &stats.received, 2)
		case "tx_bytes":
			stats.read(value, &stats.sent, 4)
		}
	}
	return len(data), nil
}

func (stats *peerStats) read(value []byte, target *uint64, field uint8) {
	if number, err := strconv.ParseUint(string(value), 10, 64); err == nil {
		*target = number
		stats.fields |= field
	}
}

func (stats *peerStats) complete() bool {
	return stats.fields == 15 && stats.handshakeNsec < 1_000_000_000
}

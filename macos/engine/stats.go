// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"strconv"
)

// The engine's Get operation serializes its whole state, private key
// included, in memory. Keep only the three counters of the configured
// server key; the state text never leaves this writer.
type peerStats struct {
	key                       string
	handshake, received, sent uint64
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
	return stats.fields == 7
}

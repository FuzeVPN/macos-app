// SPDX-License-Identifier: MPL-2.0

package main

import (
	"encoding/json/v2"
	"math"
	"net/netip"
	"runtime"
	"sync"
	"time"
)

// Process-wide engine state behind the C API (api_darwin.go). Handles are
// never recycled: one counter for tunnels and relays, starting at 0. At
// most one tunnel and one relay exist at a time (one utun per provider,
// one process-wide Xray dialer).
var engine struct {
	sync.Mutex
	nextHandle int32
	// fuze_stop_all increments epoch: a start it overtook does not
	// register its object but stops it.
	epoch uint64

	tunnel         *tunnel
	tunnelHandle   int32
	tunnelStarting bool

	stealth         *stealthInstance
	stealthHandle   int32
	stealthStarting bool
}

// Versions reported by fuze_engine_info. go.mod pins the same modules
// (engine_test.go checks it).
const (
	engineName        = "fuzeengine"
	amneziaWGVersion  = "3.1.20260814"
	amneziaWGProtocol = "3.1"
)

// A start reserves its kind (tunnelStarting, stealthStarting) and takes a
// handle only once its object runs: a failed start consumes no handle.
func exhaustedLocked() bool { return engine.nextHandle == math.MaxInt32 }

// registerLocked returns the next handle, or codeExhausted (the caller
// then stops the object it opened).
func registerLocked() int32 {
	if exhaustedLocked() {
		return codeExhausted
	}
	handle := engine.nextHandle
	engine.nextHandle++
	return handle
}

// tunnelStart validates the profile, then opens the utun and starts the
// device. It clears data before returning.
func tunnelStart(kind tunnelKind, fd int32, data []byte) int32 {
	defer clear(data)
	invalidLog := logWGInvalidConfig
	if kind == kindAmneziaWG {
		invalidLog = logAWGInvalidConfig
	}
	var config *tunnelConfig
	err := errInvalidConfig
	if len(data) != 0 && len(data) <= maxProfileSize {
		if kind == kindAmneziaWG {
			config, err = decodeAmneziaWG(data)
		} else {
			config, err = decodeWireGuard(data)
		}
	}
	if err != nil {
		logCode(logWarn, invalidLog)
		return codeInvalidConfig
	}
	defer config.wipe()

	engine.Lock()
	if engine.tunnel != nil || engine.tunnelStarting {
		engine.Unlock()
		return codeBusy
	}
	// Only the live Stealth relay produces a loopback endpoint.
	if config.endpoint.Addr() == stealthRelayAddress {
		relay := engine.stealth
		if relay == nil || relay.port != config.endpoint.Port() || !relay.alive() {
			engine.Unlock()
			logCode(logWarn, invalidLog)
			return codeInvalidConfig
		}
	}
	if exhaustedLocked() {
		engine.Unlock()
		return codeExhausted
	}
	engine.tunnelStarting = true
	epoch := engine.epoch
	engine.Unlock()

	t, code := openTunnel(config, fd)

	engine.Lock()
	engine.tunnelStarting = false
	if code != codeOK {
		engine.Unlock()
		return code
	}
	handle := codeEngineStopped
	if epoch == engine.epoch {
		handle = registerLocked()
	}
	if handle >= 0 {
		engine.tunnel, engine.tunnelHandle = t, handle
	}
	engine.Unlock()
	if handle < 0 {
		t.stop()
	}
	return handle
}

func lookupTunnel(handle int32) *tunnel {
	engine.Lock()
	defer engine.Unlock()
	if engine.tunnel != nil && engine.tunnelHandle == handle {
		return engine.tunnel
	}
	return nil
}

func tunnelStatusGet(handle int32) (tunnelStatus, int32) {
	t := lookupTunnel(handle)
	if t == nil {
		return tunnelStatus{}, codeUnknownHandle
	}
	return t.status()
}

func tunnelSolicit(handle int32) int32 {
	t := lookupTunnel(handle)
	if t == nil {
		return codeUnknownHandle
	}
	t.solicit()
	return codeOK
}

// Longest wait of fuze_tunnel_dns_exchange.
const maxDNSExchangeTimeout = 5 * time.Second

// tunnelDNSExchange is fuze_tunnel_dns_exchange: the reply, or a code. The
// engine lock is not held while the question waits.
func tunnelDNSExchange(handle int32, resolverText string, query []byte, timeout time.Duration) ([]byte, int32) {
	resolver, err := netip.ParseAddr(resolverText)
	if err != nil || resolver.Zone() != "" || resolver.Is4In6() || len(query) < 12 || len(query) > tapMaxQuery ||
		timeout <= 0 || timeout > maxDNSExchangeTimeout {
		return nil, codeInvalidConfig
	}
	t := lookupTunnel(handle)
	if t == nil {
		return nil, codeUnknownHandle
	}
	return t.dnsExchange(resolver, query, timeout)
}

func tunnelPathChanged(handle int32) int32 {
	t := lookupTunnel(handle)
	if t == nil {
		return codeUnknownHandle
	}
	t.pathChanged()
	return codeOK
}

func tunnelStop(handle int32) {
	engine.Lock()
	t := engine.tunnel
	if t == nil || engine.tunnelHandle != handle {
		engine.Unlock()
		return
	}
	engine.tunnel = nil
	engine.Unlock()
	t.stop()
}

// stealthStart returns the relay handle and its loopback UDP port. It
// clears data before returning.
func stealthStart(data []byte, boundIf uint32) (int32, uint16) {
	defer clear(data)
	engine.Lock()
	if engine.stealth != nil || engine.stealthStarting {
		engine.Unlock()
		return codeBusy, 0
	}
	if exhaustedLocked() {
		engine.Unlock()
		return codeExhausted, 0
	}
	engine.stealthStarting = true
	epoch := engine.epoch
	engine.Unlock()

	instance, code := openStealth(data, boundIf)

	engine.Lock()
	engine.stealthStarting = false
	if code != codeOK {
		engine.Unlock()
		return code, 0
	}
	handle := codeEngineStopped
	if epoch == engine.epoch {
		handle = registerLocked()
	}
	if handle >= 0 {
		engine.stealth, engine.stealthHandle = instance, handle
	}
	engine.Unlock()
	if handle < 0 {
		instance.stop()
		return handle, 0
	}
	return handle, instance.port
}

func lookupStealth(handle int32) *stealthInstance {
	engine.Lock()
	defer engine.Unlock()
	if engine.stealth != nil && engine.stealthHandle == handle {
		return engine.stealth
	}
	return nil
}

// stealthPathChanged pins the relay's next entry connections to boundIf
// (0: not pinned) and closes the open ones, after a path change or a wake.
// It runs outside the engine lock: a concurrent stop is caught by the
// relay's stopped flag and the target's lock.
func stealthPathChanged(handle int32, boundIf uint32) int32 {
	relay := lookupStealth(handle)
	if relay == nil {
		return codeUnknownHandle
	}
	relay.repath(boundIf)
	return codeOK
}

func stealthStop(handle int32) {
	engine.Lock()
	instance := engine.stealth
	if instance == nil || engine.stealthHandle != handle {
		engine.Unlock()
		return
	}
	engine.stealth = nil
	engine.Unlock()
	instance.stop()
}

// stopAll stops the tunnel, then the relay, and makes any start in
// progress stop what it opens.
func stopAll() {
	engine.Lock()
	engine.epoch++
	t, instance := engine.tunnel, engine.stealth
	engine.tunnel, engine.stealth = nil, nil
	engine.Unlock()
	if t != nil {
		t.stop()
	}
	if instance != nil {
		instance.stop()
	}
}

// engineInfo is the JSON of fuze_engine_info. "xray" is null unless this
// build carries the verified, stamped Xray.
func engineInfo() string {
	info := struct {
		Engine       string   `json:"engine"`
		Go           string   `json:"go"`
		AmneziaWG    string   `json:"amneziawg"`
		AWGProtocols []string `json:"awgProtocols"`
		Xray         *string  `json:"xray"`
	}{Engine: engineName, Go: runtime.Version(), AmneziaWG: amneziaWGVersion,
		AWGProtocols: []string{amneziaWGProtocol}}
	if stealthStamped() {
		version := stealthBuild
		info.Xray = &version
	}
	data, err := json.Marshal(info)
	if err != nil {
		return `{"engine":"fuzeengine"}`
	}
	return string(data)
}

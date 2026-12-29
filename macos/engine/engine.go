// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"encoding/json/v2"
	"math"
	"net/netip"
	"runtime"
	"sync"
	"time"
)

// Process-wide engine state behind the C API (api_darwin.go). Handles are
// never recycled: one counter for tunnels, relays and split-tunnel gates,
// starting at 0. At most one of each exists at a time (one utun per
// provider, one process-wide Xray dialer, one session).
var engine struct {
	sync.Mutex
	nextHandle int32
	// fuze_stop_all increments epoch: a start it overtook does not
	// register its object but stops it.
	epoch uint64

	tunnel         *tunnel
	tunnelHandle   int32
	tunnelStarting bool
	tunnelStopping bool // the handle is gone but the device still owns its utun

	stealth         *stealthInstance
	stealthHandle   int32
	stealthStarting bool

	split       splitGate
	splitHandle int32
	// The last include gate and its configuration: opened again with the
	// same one, it keeps its substitutes. fuze_stop_all forgets it.
	splitMap       *splitMap
	splitMapConfig []byte
}

// Versions reported by fuze_engine_info. go.mod pins the same modules
// (engine_test.go checks it).
const (
	engineName        = "fuzeengine"
	amneziaWGVersion  = "3.1.20261116"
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
// device. boundIf is the physical interface, 0 when none is known. It clears
// data before returning.
func tunnelStart(kind tunnelKind, fd int32, data []byte, boundIf uint32) int32 {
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
	if engine.tunnel != nil || engine.tunnelStarting || engine.tunnelStopping {
		engine.Unlock()
		return codeBusy
	}
	// Only the live Stealth relay produces a loopback endpoint.
	var relay *stealthInstance
	if config.endpoint.Addr() == stealthRelayAddress {
		if relay = engine.stealth; relay == nil || relay.port != config.endpoint.Port() || !relay.alive() {
			engine.Unlock()
			logCode(logWarn, invalidLog)
			return codeInvalidConfig
		}
	}
	// A tunnel with split-tunnel domains never starts without its gate.
	var gate splitGate
	if config.split != nil {
		if gate = engine.split; gate == nil || engine.splitHandle != *config.split {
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

	t, code := openTunnel(config, fd, gate, relay, boundIf)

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
	} else {
		engine.tunnelStopping = true
	}
	engine.Unlock()
	if handle < 0 {
		finishTunnelStop(t)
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

// tunnelPathChanged is fuze_tunnel_path_changed, and fuze_tunnel_woke when
// woke is set.
func tunnelPathChanged(handle int32, boundIf uint32, woke bool) int32 {
	t := lookupTunnel(handle)
	if t == nil {
		return codeUnknownHandle
	}
	t.pathChanged(boundIf, woke)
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
	engine.tunnelStopping = true
	engine.Unlock()
	finishTunnelStop(t)
}

// Keep the tunnel slot reserved until the duplicate descriptor is closed.
// Neither the device nor its pending questions need the registry lock.
func finishTunnelStop(t *tunnel) {
	t.stop()
	engine.Lock()
	engine.tunnelStopping = false
	engine.Unlock()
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

// splitOpen opens the gate of the split-tunnel domains (splitdns.go) in the
// place of the previous one. A WireGuard tunnel whose profile names it keeps
// it after its close.
func splitOpen(data []byte) int32 {
	gate, err := newSplitGate(data)
	if err != nil {
		return codeInvalidConfig
	}
	engine.Lock()
	handle, previous := registerLocked(), engine.split
	if handle >= 0 {
		include, _ := gate.(*splitMap)
		if include != nil && engine.splitMap != nil && bytes.Equal(data, engine.splitMapConfig) {
			// A tunnel built again (wake, reconnection): connections still
			// open and caches use the substitutes of the previous one.
			include = engine.splitMap
			include.reopen()
			gate = include
		}
		engine.splitMap, engine.splitMapConfig = include, bytes.Clone(data)
		engine.split, engine.splitHandle = gate, handle
	}
	engine.Unlock()
	if handle >= 0 && previous != nil {
		previous.close()
	}
	return handle
}

func lookupSplit(handle int32) splitGate {
	engine.Lock()
	defer engine.Unlock()
	if engine.split != nil && engine.splitHandle == handle {
		return engine.split
	}
	return nil
}

func splitRoute(handle int32, text string) int32 {
	address, err := netip.ParseAddr(text)
	if err != nil || address.Zone() != "" {
		return codeInvalidConfig
	}
	// An include map can be reopened under a different handle. Check and
	// reserve together so a late call cannot touch the new settings.
	engine.Lock()
	defer engine.Unlock()
	if engine.split == nil || engine.splitHandle != handle {
		return codeUnknownHandle
	}
	if !engine.split.route(address) {
		return codeExhausted
	}
	return codeOK
}

// splitInbound is fuze_split_inbound. The packets an exclude gate hands over
// later come out of splitTake.
func splitInbound(handle int32, packet []byte) int32 {
	gate := lookupSplit(handle)
	if gate == nil {
		return codeUnknownHandle
	}
	var later func(packet []byte)
	if hold, ok := gate.(*splitHold); ok {
		later = hold.release
	}
	return int32(gateInbound(gate, packet, later))
}

func splitOutbound(handle int32, packet []byte) int32 {
	gate := lookupSplit(handle)
	if gate == nil {
		return codeUnknownHandle
	}
	return int32(gateOutbound(gate, packet))
}

func splitNext(handle int32, timeout time.Duration) (string, int32) {
	gate := lookupSplit(handle)
	if gate == nil {
		return "", codeUnknownHandle
	}
	return gate.next(min(timeout, splitMaxNext))
}

func splitDone(handle, result int32) int32 {
	engine.Lock()
	gate := engine.split
	if gate == nil || engine.splitHandle != handle {
		engine.Unlock()
		return codeUnknownHandle
	}
	if _, include := gate.(*splitMap); include {
		defer engine.Unlock() // as for splitRoute, serialize with reopen
	} else {
		engine.Unlock() // an exclude gate can block while delivering answers
	}
	gate.done(result)
	return codeOK
}

func splitTake(handle int32) ([]byte, int32) {
	gate := lookupSplit(handle)
	if gate == nil {
		return nil, codeUnknownHandle
	}
	return gate.take(), codeOK
}

func splitClose(handle int32) {
	engine.Lock()
	gate := engine.split
	if gate == nil || engine.splitHandle != handle {
		engine.Unlock()
		return
	}
	engine.split = nil
	engine.Unlock()
	gate.close()
}

// stopAll stops the tunnel, then the relay, closes the split-tunnel gate,
// forgets its substitutes, and makes any start in progress stop what it
// opens.
func stopAll() {
	engine.Lock()
	engine.epoch++
	t, instance, gate := engine.tunnel, engine.stealth, engine.split
	engine.tunnel, engine.stealth, engine.split = nil, nil, nil
	if t != nil {
		engine.tunnelStopping = true
	}
	engine.splitMap, engine.splitMapConfig = nil, nil
	engine.Unlock()
	if gate != nil {
		gate.close()
	}
	if t != nil {
		finishTunnelStop(t)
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

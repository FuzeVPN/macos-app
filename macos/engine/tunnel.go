// SPDX-License-Identifier: MPL-2.0 AND MIT
//
// Device setup and the startup gate are adapted from the Windows helper of
// FuzeVPN for Windows (windows/amneziawg/tunnel_windows.go, MIT), itself
// adapted from amneziawg-windows/v3 v3.1.20260814; the statistics filter in
// stats.go comes from the same file. The adapted parts remain available under
// the MIT licence below. FuzeVPN's macOS changes and the rest of this file
// are under MPL-2.0.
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
	"context"
	"errors"
	"math"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

// openTunnelDevice wraps the provider's utun descriptor (utun_darwin.go).
// Tests replace it.
var openTunnelDevice = openUtun

// runProbe is the AmneziaWG tunnel check. Tests replace it.
var runProbe = probeTunnel

// newTunnelBind opens the device's UDP sockets. Tests replace it so that no
// handshake leaves the machine.
var newTunnelBind = conn.NewStdNetBind

// tunnelStatus is the Go side of fuze_tunnel_status.
type tunnelStatus struct {
	lastHandshake int64  // Unix seconds, 0 before the first handshake
	received      uint64 // bytes received from the configured peer
	sent          uint64 // bytes sent to the configured peer
	probePassed   int32  // AmneziaWG: 1 once the tunnel check passed (sticky)
	stoppedCode   int32  // 0 while running, else codeEngineStopped
}

type tunnel struct {
	kind      tunnelKind
	dev       *device.Device
	tap       *dnsTap
	peerKey   string // hex, to filter the statistics
	addresses []netip.Prefix
	resolvers []netip.Addr

	probeCancel context.CancelFunc
	probeDone   chan struct{}
	probePassed atomic.Bool

	stopping    atomic.Bool // fuze_tunnel_stop or fuze_stop_all took it
	selfStopped atomic.Bool // the device closed without being asked to

	lastMu sync.Mutex
	last   tunnelStatus // last complete statistics

	pathPending atomic.Bool
	pathMu      sync.Mutex
}

// openTunnel runs steps 2 to 7 of the start sequence for a validated
// profile: utun, bind, configured device, Up, AmneziaWG probe, watcher.
// gate, when not nil, is the gate of the split-tunnel domains.
func openTunnel(config *tunnelConfig, fd int32, gate splitGate) (*tunnel, int32) {
	adapter, err := openTunnelDevice(fd)
	if err != nil {
		logCode(logError, logTunOpenFailed)
		return nil, codeTun
	}
	tapped := newTapTUN(adapter)
	tapped.gate = gate
	bind := &endpointBind{Bind: newTunnelBind(), endpoint: config.endpoint.String()}
	uapi := config.uapi()
	dev, err := newConfiguredDevice(tapped, bind, uapi, newDeviceLogger())
	clear(uapi)
	if err != nil {
		dev.Close()
		return nil, codeEngineConfig
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, codeEngineStart
	}
	t := &tunnel{
		kind: config.kind, dev: dev, tap: tapped.tap, peerKey: config.peerHex(),
		addresses: config.addresses, resolvers: config.resolvers,
	}
	if config.kind == kindAmneziaWG {
		// The tunnel's IPv4 host and resolvers: a profile always carries
		// that family, and the resolvers are IPv4 in both shapes.
		ctx, cancel := context.WithCancel(context.Background())
		t.probeCancel, t.probeDone = cancel, make(chan struct{})
		addresses, resolvers := config.ipv4Addresses(), config.ipv4Resolvers()
		go func() {
			defer close(t.probeDone)
			if runProbe(ctx, t.tap, addresses, resolvers) {
				t.probePassed.Store(true)
				logCode(logInfo, logProbePassed)
			}
		}()
	}
	go func() {
		<-dev.Wait()
		t.tap.close()
		if !t.stopping.Load() {
			// The device closes itself when its utun fails.
			t.selfStopped.Store(true)
			if t.probeCancel != nil {
				t.probeCancel()
			}
		}
	}()
	return t, codeOK
}

func newConfiguredDevice(adapter tun.Device, bind conn.Bind, uapi []byte, logger *device.Logger) (*device.Device, error) {
	configured := make(chan struct{})
	engine := device.NewDevice(&startupTUN{Device: adapter, configured: configured}, bind, logger)
	// The endpoint is fixed by the profile: never adopt the source of an
	// incoming packet (endpointBind would refuse to send there anyway).
	engine.DisableSomeRoamingForBrokenMobileSemantics()
	err := engine.IpcSetOperation(bytes.NewReader(uapi))
	// Always release the reader, also on error, so that Close can return.
	close(configured)
	return engine, err
}

// The pinned engine starts RoutineReadFromTUN inside NewDevice and computes
// the read offset (MessageTransportHeaderSize + S4) before its first Read,
// that is before IpcSet sets S4. Block that first Read until the profile is
// applied, then return an empty batch so that the reader computes the
// offset again. On darwin a wrong offset would also misplace the 4-byte
// address family header of the utun.
type startupTUN struct {
	tun.Device
	configured <-chan struct{}
}

func (adapter *startupTUN) Read(buffers [][]byte, sizes []int, offset int) (int, error) {
	if adapter.configured != nil {
		// Only RoutineReadFromTUN reads, from a single goroutine.
		<-adapter.configured
		adapter.configured = nil
		return 0, nil
	}
	return adapter.Device.Read(buffers, sizes, offset)
}

var errEndpointNotAuthorized = errors.New("endpoint not authorized")

// endpointBind sends only to the profile's endpoint. On macOS the
// provider's own sockets do not enter its tunnel, so the Windows outer
// route pinning (outboundBind) is not needed; the bind may be reopened by
// BindUpdate after a path change. For the same reason, a socket bound to
// the utun would not enter the tunnel either: the engine's own DNS
// questions are handed to the device itself (dnstap.go).
type endpointBind struct {
	conn.Bind
	mu       sync.RWMutex
	endpoint string
	opened   bool
}

func (bind *endpointBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	bind.mu.Lock()
	defer bind.mu.Unlock()
	receive, actual, err := bind.Bind.Open(port)
	if err != nil {
		return nil, 0, err
	}
	bind.opened = true
	return receive, actual, nil
}

func (bind *endpointBind) Close() error {
	bind.mu.Lock()
	defer bind.mu.Unlock()
	bind.opened = false
	return bind.Bind.Close()
}

func (bind *endpointBind) Send(buffers [][]byte, endpoint conn.Endpoint) error {
	bind.mu.RLock()
	defer bind.mu.RUnlock()
	if !bind.opened {
		return net.ErrClosed
	}
	if endpoint == nil || endpoint.DstToString() != bind.endpoint {
		return errEndpointNotAuthorized
	}
	return bind.Bind.Send(buffers, endpoint)
}

// status reads the configured peer's counters (one UAPI get, filtered).
func (t *tunnel) status() (tunnelStatus, int32) {
	if !t.selfStopped.Load() {
		stats := peerStats{key: t.peerKey}
		if t.dev.IpcGetOperation(&stats) == nil && stats.complete() {
			current := tunnelStatus{
				lastHandshake: int64(min(stats.handshake, math.MaxInt64)),
				received:      stats.received,
				sent:          stats.sent,
			}
			if t.probePassed.Load() {
				current.probePassed = 1
			}
			t.lastMu.Lock()
			t.last = current
			t.lastMu.Unlock()
			return current, codeOK
		}
		if !t.selfStopped.Load() {
			return tunnelStatus{}, codeEngineStats
		}
	}
	// A device that closed itself has no peer left: report its last
	// counters with the stop code, the equivalent of "ERROR engine_stopped".
	t.lastMu.Lock()
	stopped := t.last
	t.lastMu.Unlock()
	if t.probePassed.Load() {
		stopped.probePassed = 1
	}
	stopped.stoppedCode = codeEngineStopped
	return stopped, codeOK
}

func (t *tunnel) solicit() {
	if !t.stopping.Load() && !t.selfStopped.Load() {
		solicit(t.tap, t.addresses, t.resolvers)
	}
}

// dnsExchange asks one of the profile's resolvers through the tunnel, from
// the tunnel address of its family (fuze_tunnel_dns_exchange). Nothing is
// logged per question.
func (t *tunnel) dnsExchange(resolver netip.Addr, query []byte, timeout time.Duration) ([]byte, int32) {
	source, ok := firstAddressOfFamily(t.addresses, resolver.Is6())
	if !ok || !slices.Contains(t.resolvers, resolver) {
		return nil, codeInvalidConfig
	}
	if t.stopping.Load() || t.selfStopped.Load() {
		return nil, codeEngineStopped
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	reply, err := t.tap.exchange(ctx, source, resolver, query)
	switch {
	case err == nil:
		return reply, codeOK
	case errors.Is(err, errTapClosed):
		return nil, codeEngineStopped
	case errors.Is(err, errTapBusy):
		return nil, codeBusy
	case errors.Is(err, errTapInvalid):
		return nil, codeInvalidConfig
	}
	return nil, codeNetwork // no reply in time
}

// pathChanged rebinds the UDP sockets and sends keepalives with the current
// keypair (wgBumpSockets of WireGuardKit), in the background. A burst of
// changes collapses into one pending update.
func (t *tunnel) pathChanged() {
	if t.pathPending.Swap(true) {
		return
	}
	go func() {
		t.pathMu.Lock()
		defer t.pathMu.Unlock()
		t.pathPending.Store(false)
		for attempt := 0; attempt < 10; attempt++ {
			if t.stopping.Load() || t.selfStopped.Load() {
				return
			}
			if t.dev.BindUpdate() == nil {
				t.dev.SendKeepalivesToPeersWithCurrentKeypair()
				return
			}
			if attempt == 0 {
				logCode(logWarn, logWGBind)
			}
			time.Sleep(500 * time.Millisecond)
		}
	}()
}

// stop is idempotent: cancel the probe, fail the pending questions, close
// the device (which closes the duplicated utun descriptor), then wait
// briefly for the probe to return.
func (t *tunnel) stop() {
	if !t.stopping.CompareAndSwap(false, true) {
		return
	}
	if t.probeCancel != nil {
		t.probeCancel()
	}
	t.tap.close()
	t.dev.Close()
	if t.probeDone != nil {
		timer := time.NewTimer(2 * time.Second)
		select {
		case <-t.probeDone:
		case <-timer.C:
		}
		timer.Stop()
	}
}

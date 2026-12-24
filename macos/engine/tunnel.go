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
	refused       uint64 // sends the system refused, which sent does not count
}

type tunnel struct {
	kind      tunnelKind
	dev       *device.Device
	bind      *endpointBind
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

	path chan struct{} // the sockets are to be opened again (followPath)
	woke atomic.Bool   // the Mac woke since they were
}

// openTunnel runs steps 2 to 7 of the start sequence for a validated
// profile: utun, bind, configured device, Up, AmneziaWG probe, watcher.
// gate, when not nil, is the gate of the split-tunnel domains; relay is the
// Stealth relay behind a loopback endpoint; boundIf is the physical interface,
// 0 when none is known.
func openTunnel(config *tunnelConfig, fd int32, gate splitGate, relay *stealthInstance, boundIf uint32) (*tunnel, int32) {
	adapter, err := openTunnelDevice(fd)
	if err != nil {
		logCode(logError, logTunOpenFailed)
		return nil, codeTun
	}
	bind := &endpointBind{Bind: newTunnelBind(), endpoint: config.endpoint.String(), address: config.endpoint}
	if relay != nil {
		bind.relay = relay.guard
	}
	bind.boundIf.Store(boundIf)
	path := make(chan struct{}, 1)
	tapped := newTapTUN(adapter)
	tapped.gate = gate
	tapped.own = func(packet []byte) bool {
		if !bind.owns(packet) {
			return false
		}
		if !bind.looped.Swap(true) {
			logCode(logWarn, logWGLoop)
			if bind.boundIf.Load() != 0 {
				signal(path)
			}
		}
		return true
	}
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
		kind: config.kind, dev: dev, bind: bind, tap: tapped.tap, peerKey: config.peerHex(),
		addresses: config.addresses, resolvers: config.resolvers, path: path,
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
	go t.followPath()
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

// endpointBind sends only to the profile's endpoint; BindUpdate opens it
// again after a path change. macOS keeps the provider's sockets out of its
// tunnel while a physical route leads to the endpoint, so they are not pinned
// to an interface as the Windows ones are (outboundBind). Without such a
// route, other clients saw it send their datagrams into the tunnel, whose
// device encrypted and sent them again without end. tapTUN.Read drops what
// comes back (owns), and the sockets are then opened again pinned to the
// interface the provider reported, until the next path change: a server
// reached through another one (PPPoE, another VPN) needs them unpinned.
type endpointBind struct {
	conn.Bind
	endpoint string
	address  netip.AddrPort // the same endpoint
	relay    *stealthGuard  // the relay behind the endpoint, or nil
	mu       sync.RWMutex
	opened   bool

	port    atomic.Uint32 // of the last sockets opened
	boundIf atomic.Uint32 // physical interface since the start or the last path change, 0 without one
	looped  atomic.Bool   // the tunnel received a datagram of its own device since then
	refused atomic.Uint64 // sends that failed
}

// pinDeviceSocket pins a socket to an interface. Tests replace it.
var pinDeviceSocket = setBoundInterface

func (bind *endpointBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	bind.mu.Lock()
	defer bind.mu.Unlock()
	receive, actual, err := bind.Bind.Open(port)
	if err != nil {
		return nil, 0, err
	}
	bind.opened = true
	bind.port.Store(uint32(actual))
	if bind.relay != nil {
		bind.relay.admit(actual)
	} else if index := bind.boundIf.Load(); index != 0 && bind.looped.Load() && !bind.pin(index) {
		logCode(logWarn, logWGBind)
	}
	return receive, actual, nil
}

// pin binds the open socket of the endpoint's family to an interface.
func (bind *endpointBind) pin(index uint32) bool {
	sockets, ok := bind.Bind.(interface {
		PeekLookAtSocketFd4() (int, error)
		PeekLookAtSocketFd6() (int, error)
	})
	if !ok {
		return false
	}
	ipv6, socket := bind.address.Addr().Is6(), sockets.PeekLookAtSocketFd4
	if ipv6 {
		socket = sockets.PeekLookAtSocketFd6
	}
	fd, err := socket()
	return err == nil && pinDeviceSocket(uintptr(fd), ipv6, index) == nil
}

// owns tells whether a packet read from the utun is a datagram of these
// sockets, or its first fragment. The other fragments carry no port: they
// pass, and what the device then sends for them is recognized in its turn.
func (bind *endpointBind) owns(packet []byte) bool {
	source, destination, ok := udpFlow(packet)
	return ok && uint32(source) == bind.port.Load() && destination == bind.address
}

func (bind *endpointBind) Close() error {
	bind.mu.Lock()
	defer bind.mu.Unlock()
	// Before the port is free for another process.
	if bind.opened && bind.relay != nil {
		bind.relay.expel(uint16(bind.port.Load()))
	}
	bind.opened = false
	return bind.Bind.Close()
}

func (bind *endpointBind) Send(buffers [][]byte, endpoint conn.Endpoint) error {
	err := bind.send(buffers, endpoint)
	if err != nil {
		bind.refused.Add(1)
	}
	return err
}

func (bind *endpointBind) send(buffers [][]byte, endpoint conn.Endpoint) error {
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
				refused:       t.bind.refused.Load(),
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

// Delays between two attempts to open the sockets again. Tests shorten them.
var pathRetryFirst, pathRetryLongest = 500 * time.Millisecond, time.Minute

// signal asks for work without waiting: a burst collapses into one request.
func signal(request chan<- struct{}) {
	select {
	case request <- struct{}{}:
	default:
	}
}

// pathChanged opens the UDP sockets again and lets the peer hear of the new
// path, in the background (wgBumpSockets of WireGuardKit). boundIf is the
// physical interface, 0 when none is known; woke tells that the Mac slept.
func (t *tunnel) pathChanged(boundIf uint32, woke bool) {
	t.bind.boundIf.Store(boundIf)
	t.bind.looped.Store(false)
	if woke {
		t.woke.Store(true)
	}
	signal(t.path)
}

// followPath serves pathChanged until the device closes. A device without
// sockets carries nothing and does not stop by itself, so this never gives up.
func (t *tunnel) followPath() {
	closed := t.dev.Wait()
	for {
		select {
		case <-closed:
			return
		case <-t.path:
		}
		delay := pathRetryFirst
		for t.dev.BindUpdate() != nil {
			logCode(logWarn, logWGBind)
			select {
			case <-closed:
				return
			case <-t.path:
				delay = pathRetryFirst
			case <-time.After(delay):
				delay = min(2*delay, pathRetryLongest)
			}
		}
		t.resume(t.woke.Swap(false))
	}
}

// wallClock is the time the session's age is counted with. Tests advance it.
var wallClock = time.Now

// resume lets the peer hear of the new sockets at once. The device renews its
// session after 120 s and drops it after 180 s, as the peer does, but by a
// clock that stops while the Mac sleeps: it would go on with a session the
// peer dropped until 15 s pass without an answer. The wall clock decides
// here: a session the peer dropped is abandoned for a new handshake, and one
// due for renewal, or that lived through a sleep, is renewed while it still
// serves.
func (t *tunnel) resume(woke bool) {
	var key device.NoisePublicKey
	if key.FromHex(t.peerKey) != nil {
		return
	}
	peer := t.dev.LookupPeer(key)
	if peer == nil {
		return
	}
	var age time.Duration
	if status, code := t.status(); code == codeOK && status.lastHandshake != 0 {
		age = wallClock().Sub(time.Unix(status.lastHandshake, 0))
	}
	if age >= device.RejectAfterTime {
		peer.ExpireCurrentKeypairs() // the next initiation is then not held back
	} else {
		t.dev.SendKeepalivesToPeersWithCurrentKeypair()
	}
	if woke || age >= device.RekeyAfterTime {
		_ = peer.SendHandshakeInitiation(false)
	}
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

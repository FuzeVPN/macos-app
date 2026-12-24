// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	xlog "github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport"
)

// The Stealth relay runs Xray in the extension: one instance at a time
// (the dialer hook is process-wide), a local UDP entry on 127.0.0.1:<port>
// and a single VLESS/REALITY outbound to the profile's entry. The plain
// WireGuard device then uses 127.0.0.1:<port> as its endpoint.

const (
	stealthStopTimeout  = 2 * time.Second
	stealthPortAttempts = 3
	stealthOutboundTag  = "entry"
)

// The only loopback address a WireGuard profile may use as its endpoint.
var stealthRelayAddress = netip.AddrFrom4([4]byte{127, 0, 0, 1})

var errNoOutbound = errors.New("stealth outbound missing")

// stealthStamped reports whether this build carries the verified Xray: the
// patched module and the version stamp of the build script.
func stealthStamped() bool {
	return xrayPatchApplied && stealthBuild != "" && core.Version() == stealthBuild
}

// Xray's default logger writes addresses to stdout. Nothing of its text
// leaves the process: errors and warnings become fixed codes, at most one
// per second; anything below Warning is never formatted.
type quietXray struct{}

var (
	xrayLogLimit rateLimit
	// xrayStarting is set while the relay starts Xray.
	xrayStarting atomic.Bool
)

func (quietXray) Handle(message xlog.Message) {
	general, ok := message.(*xlog.GeneralMessage)
	if !ok {
		return // access and DNS records carry addresses
	}
	level, code := logError, logXrayError
	switch general.Severity {
	case xlog.Severity_Error:
	case xlog.Severity_Warning:
		if xrayStarting.Load() {
			return // Xray announces a normal start as a warning
		}
		level, code = logWarn, logXrayWarning
	default:
		return
	}
	if xrayLogLimit.allow(time.Second) {
		logCode(level, code)
	}
}

// Severity makes Xray skip building any record below Warning.
func (quietXray) Severity() xlog.Severity { return xlog.Severity_Warning }

func init() { xlog.RegisterHandler(quietXray{}) }

// dialerScope is the per-relay XHTTP client pool (splithttp.DialerCache of
// xray-macos.patch, see xray_patched.go).
type dialerScope interface {
	WithContext(context.Context) context.Context
	Len() int
	Close()
}

// stealthGuard replaces the entry outbound in the manager. It serves the
// WireGuard device behind the relay only. Every session dispatches with the
// relay's own XHTTP pool, a newer session cancels the previous one, and
// retiring the guard cancels the session in progress.
type stealthGuard struct {
	outbound.Handler
	scope dialerScope // nil only in builds without the patch (tests)

	mu sync.Mutex
	// The UDP ports of the devices behind the relay, while they are open
	// (endpointBind): one, or two for a moment when a tunnel replaces another.
	clients map[uint16]bool
	closed  bool
	session uint64
	cancel  context.CancelFunc
}

func (g *stealthGuard) admit(port uint16) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.clients == nil {
		g.clients = make(map[uint16]bool)
	}
	g.clients[port] = true
}

// expel ends no session: a device that opens its port again goes on with it.
func (g *stealthGuard) expel(port uint16) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.clients, port)
}

// servesLocked reports whether a session comes from a device behind the
// relay. Any process of the Mac can send to the relay's port, but not from the
// port that the device holds.
func (g *stealthGuard) servesLocked(inbound *session.Inbound) bool {
	return inbound != nil && inbound.Source.Network == xnet.Network_UDP && inbound.Source.Address != nil &&
		inbound.Source.Address.Family().IsIPv4() &&
		inbound.Source.Address.IP().Equal(stealthRelayAddress.AsSlice()) && g.clients[uint16(inbound.Source.Port)]
}

func dropLink(link *transport.Link) {
	common.Interrupt(link.Writer)
	common.Interrupt(link.Reader)
}

func (g *stealthGuard) Dispatch(ctx context.Context, link *transport.Link) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	g.mu.Lock()
	if g.closed || !g.servesLocked(session.InboundFromContext(ctx)) {
		g.mu.Unlock()
		dropLink(link)
		return
	}
	if g.cancel != nil {
		g.cancel()
	}
	g.session++
	current := g.session
	g.cancel = cancel
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		if g.session == current {
			g.cancel = nil
		}
		g.mu.Unlock()
	}()
	if g.scope != nil {
		ctx = g.scope.WithContext(ctx)
	}
	g.Handler.Dispatch(ctx, link)
}

// retire cancels the session in progress and releases the XHTTP pool.
func (g *stealthGuard) retire() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return
	}
	g.closed = true
	if g.cancel != nil {
		g.cancel()
		g.cancel = nil
	}
	if g.scope != nil {
		g.scope.Close()
	}
}

func (g *stealthGuard) Close() error {
	g.retire()
	return g.Handler.Close()
}

func installGuard(ctx context.Context, instance *core.Instance, scope dialerScope) (*stealthGuard, error) {
	manager, _ := instance.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if manager == nil {
		return nil, errNoOutbound
	}
	handler := manager.GetHandler(stealthOutboundTag)
	if handler == nil {
		return nil, errNoOutbound
	}
	guard := &stealthGuard{Handler: handler, scope: scope}
	if err := manager.RemoveHandler(ctx, stealthOutboundTag); err != nil {
		return nil, err
	}
	// The manager's default handler is the first one added after the
	// removal: the guard. Without routing every session goes through it.
	if err := manager.AddHandler(ctx, guard); err != nil {
		guard.retire()
		handler.Close()
		return nil, err
	}
	return guard, nil
}

// startXray starts the relay on a free loopback port. Xray's inbound needs
// a concrete port: announce only a successfully bound socket and retry if
// another process claimed the temporary port (startStealth of Windows).
func startXray(ctx context.Context, cfg *stealthConfig) (*core.Instance, *stealthGuard, uint16, error) {
	for range stealthPortAttempts {
		probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return nil, nil, 0, err
		}
		port := probe.LocalAddr().(*net.UDPAddr).AddrPort().Port()
		instance, err := core.NewWithContext(ctx, cfg.xray(port))
		probe.Close()
		if err != nil {
			return nil, nil, 0, err
		}
		guard, err := installGuard(ctx, instance, newDialerScope())
		if err != nil {
			instance.Close()
			return nil, nil, 0, err
		}
		xrayStarting.Store(true)
		err = instance.Start()
		xrayStarting.Store(false)
		if err == nil {
			return instance, guard, port, nil
		}
		instance.Close()
	}
	return nil, nil, 0, net.ErrClosed
}

type stealthInstance struct {
	port    uint16
	cancel  context.CancelFunc
	xray    *core.Instance
	guard   *stealthGuard
	target  *stealthTarget
	stopped atomic.Bool
}

// openStealth runs steps 2 to 4 of fuze_stealth_start: validation and
// version stamp, dialer target and its route, Xray start.
func openStealth(data []byte, boundIf uint32) (*stealthInstance, int32) {
	if len(data) == 0 || len(data) > maxProfileSize {
		return nil, codeInvalidConfig
	}
	cfg, err := decodeStealth(data)
	if err != nil {
		return nil, codeInvalidConfig
	}
	if !stealthStamped() {
		logCode(logError, logXrayVersionMismatch)
		return nil, codeInvalidConfig
	}
	target, err := newStealthTarget(netip.AddrPortFrom(cfg.Address, cfg.Port), cfg.MaxParallelConnections, boundIf)
	if err != nil || !target.reachable() {
		return nil, codeNetwork
	}
	return runStealth(cfg, target)
}

// runStealth points the process-wide dialer at the target and starts Xray.
func runStealth(cfg *stealthConfig, target *stealthTarget) (*stealthInstance, int32) {
	useStealthDialer()
	globalStealthDialer.target.Store(target)
	ctx, cancel := context.WithCancel(context.Background())
	instance, guard, port, err := startXray(ctx, cfg)
	if err != nil {
		cancel()
		globalStealthDialer.target.CompareAndSwap(target, nil)
		target.close()
		return nil, codeNetwork
	}
	return &stealthInstance{port: port, cancel: cancel, xray: instance, guard: guard, target: target}, codeOK
}

// alive is true until the relay is stopped or Xray stops running. Only
// stop closes Xray: a registered relay is always alive, and its failures
// show as missing WireGuard traffic (peer health), as for plain WireGuard.
func (s *stealthInstance) alive() bool {
	return !s.stopped.Load() && s.xray.IsRunning()
}

// repath moves the entry connections to the extension's new physical
// interface (stealthTarget.repath). The loopback port, the XHTTP pool and
// the WireGuard session behind the relay are kept. No-op once stopped.
func (s *stealthInstance) repath(boundIf uint32) {
	if s.stopped.Load() {
		return
	}
	s.target.repath(boundIf)
}

// stop refuses new dials, cancels the sessions, closes their connections
// (pooled ones included) and the XHTTP pool, then closes Xray within
// stealthStopTimeout. Idempotent.
func (s *stealthInstance) stop() {
	if !s.stopped.CompareAndSwap(false, true) {
		return
	}
	globalStealthDialer.target.CompareAndSwap(s.target, nil)
	s.cancel()
	s.guard.retire()
	s.target.close()
	done := make(chan struct{})
	go func() {
		s.xray.Close()
		close(done)
	}()
	timer := time.NewTimer(stealthStopTimeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		logCode(logWarn, logXrayStopTimeout)
	}
}

// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport"
)

// blockingOutbound stands in for the VLESS outbound: each session runs
// until its context ends.
type blockingOutbound struct {
	outbound.Handler
	started chan context.Context
	scoped  atomic.Int32
}

type scopeKey struct{}

func (o *blockingOutbound) Dispatch(ctx context.Context, _ *transport.Link) {
	if ctx.Value(scopeKey{}) != nil {
		o.scoped.Add(1)
	}
	o.started <- ctx
	<-ctx.Done()
}

type recordingScope struct{ closed atomic.Bool }

func (s *recordingScope) WithContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, scopeKey{}, s)
}
func (s *recordingScope) Len() int { return 0 }
func (s *recordingScope) Close()   { s.closed.Store(true) }

func inboundFrom(source xnet.Destination) context.Context {
	return session.ContextWithInbound(context.Background(), &session.Inbound{Source: source})
}

func TestStealthGuardKeepsOneScopedSession(t *testing.T) {
	inner := &blockingOutbound{started: make(chan context.Context, 4)}
	scope := &recordingScope{}
	guard := &stealthGuard{Handler: inner, scope: scope}
	loopback := xnet.UDPDestination(xnet.LocalHostIP, 51821)
	refuse := func(source context.Context) {
		t.Helper()
		ctx, cancel := context.WithTimeout(source, time.Second)
		defer cancel()
		guard.Dispatch(ctx, &transport.Link{})
		if len(inner.started) != 0 {
			t.Fatal("a session that did not come from the WireGuard device was dispatched")
		}
	}
	// Other processes of the Mac, and what the loopback entry never sees.
	refuseOthers := func() {
		t.Helper()
		for _, source := range []xnet.Destination{
			xnet.UDPDestination(xnet.LocalHostIP, 51822),
			xnet.UDPDestination(xnet.LocalHostIP, 0),
			xnet.UDPDestination(xnet.ParseAddress("127.0.0.2"), 51821),
			xnet.UDPDestination(xnet.LocalHostIPv6, 51821),
			xnet.UDPDestination(xnet.ParseAddress("192.0.2.1"), 51821),
			xnet.TCPDestination(xnet.LocalHostIP, 51821),
			xnet.UDPDestination(xnet.DomainAddress("localhost"), 51821),
		} {
			refuse(inboundFrom(source))
		}
		refuse(context.Background())
	}
	refuse(inboundFrom(loopback)) // no tunnel uses the relay yet
	guard.admit(51821)
	refuseOthers()

	firstDone := make(chan struct{})
	go func() { guard.Dispatch(inboundFrom(loopback), &transport.Link{}); close(firstDone) }()
	first := <-inner.started
	refuseOthers()
	if first.Err() != nil {
		t.Fatal("another process ended the session of the WireGuard device")
	}
	secondDone := make(chan struct{})
	go func() { guard.Dispatch(inboundFrom(loopback), &transport.Link{}); close(secondDone) }()
	second := <-inner.started
	select {
	case <-firstDone:
	case <-time.After(5 * time.Second):
		t.Fatal("a newer session did not cancel the previous one")
	}
	if first.Err() == nil || second.Err() != nil || inner.scoped.Load() != 2 {
		t.Fatal("sessions must use the relay's pool, and only the newest may run")
	}
	guard.expel(51821) // the device opens its sockets again
	if second.Err() != nil {
		t.Fatal("a device that opens its port again lost its session")
	}
	guard.admit(51821)
	guard.retire()
	select {
	case <-secondDone:
	case <-time.After(5 * time.Second):
		t.Fatal("retiring the guard did not cancel the session")
	}
	if !scope.closed.Load() {
		t.Fatal("retiring the guard kept the pool")
	}
	guard.Dispatch(inboundFrom(loopback), &transport.Link{})
	if len(inner.started) != 0 {
		t.Fatal("a retired guard dispatched a session")
	}
}

// briefOutbound stands in for an entry that ends every session after a few
// datagrams.
type briefOutbound struct {
	outbound.Handler
	completed, running, overlaps atomic.Int32
	progress                     chan struct{}
}

func (o *briefOutbound) Dispatch(ctx context.Context, link *transport.Link) {
	if o.running.Add(1) > 1 {
		o.overlaps.Add(1)
	}
	defer func() {
		o.running.Add(-1)
		o.completed.Add(1)
		select {
		case o.progress <- struct{}{}:
		default:
		}
	}()
	read := make(chan struct{})
	go func() {
		defer close(read)
		// A read may return a batch of datagrams. Count packets, not reads.
		for received := 0; received < 3; {
			datagrams, err := link.Reader.ReadMultiBuffer()
			received += len(datagrams)
			buf.ReleaseMulti(datagrams)
			if err != nil {
				return
			}
		}
	}()
	select {
	case <-read:
	case <-ctx.Done():
	}
}

// The datagrams that arrive while a session ends open one session, which
// keeps those that follow: a session opened while another one runs would
// cancel it, and be cancelled by the next datagram in its turn.
func TestStealthSessionsFollowEachOther(t *testing.T) {
	if !xrayPatchApplied {
		t.Skip("needs xray-macos.patch: tools/build-engine.sh --test runs this")
	}
	cfg, err := decodeStealth([]byte(stealthFixture))
	if err != nil {
		t.Fatal(err)
	}
	instance, guard, port, err := startXray(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer stopTestRelay(t, instance, guard, port)
	// Xray already runs: change its outbound only while the manager has none.
	manager := instance.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if err := manager.RemoveHandler(t.Context(), stealthOutboundTag); err != nil {
		t.Fatal(err)
	}
	brief := &briefOutbound{Handler: guard.Handler, progress: make(chan struct{}, 1)}
	guard.Handler = brief
	if err := manager.AddHandler(t.Context(), guard); err != nil {
		t.Fatal(err)
	}
	device := dialRelay(t, guard, port)
	// The UDP queue can drop a burst before a busy receiver is scheduled.
	// Pace short bursts by completions until the minimum has been exercised,
	// then continue at full rate. Never block if a partial session needs more
	// packets, or wait indefinitely when the relay is broken.
	const minimum = 100
	var packet [148]byte
	for sent := 1; sent <= 200_000 && brief.overlaps.Load() == 0; sent++ {
		if _, err := device.Write(packet[:]); err != nil {
			t.Fatal(err)
		}
		if sent%64 == 0 && brief.completed.Load() < minimum {
			select {
			case <-brief.progress:
			case <-time.After(5 * time.Millisecond):
			}
		}
	}
	sessions := brief.completed.Load()
	if brief.overlaps.Load() != 0 {
		t.Fatalf("one of %d sessions opened while the previous one ran", sessions)
	}
	if sessions < minimum {
		t.Fatalf("only %d sessions ended under load", sessions)
	}
}

// dialRelay opens a socket that the relay serves as its WireGuard device.
func dialRelay(t *testing.T, guard *stealthGuard, port uint16) *net.UDPConn {
	t.Helper()
	device, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(stealthRelayAddress, port)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { device.Close() })
	guard.admit(device.LocalAddr().(*net.UDPAddr).AddrPort().Port())
	return device
}

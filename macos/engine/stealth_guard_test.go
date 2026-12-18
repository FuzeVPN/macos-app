// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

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

	for _, source := range []xnet.Destination{
		xnet.UDPDestination(xnet.ParseAddress("192.0.2.1"), 51821),
		xnet.TCPDestination(xnet.LocalHostIP, 51821),
		xnet.UDPDestination(xnet.DomainAddress("localhost"), 51821),
	} {
		guard.Dispatch(inboundFrom(source), &transport.Link{})
	}
	guard.Dispatch(context.Background(), &transport.Link{})
	if len(inner.started) != 0 {
		t.Fatal("a session that did not come from the loopback entry was dispatched")
	}

	firstDone := make(chan struct{})
	go func() { guard.Dispatch(inboundFrom(loopback), &transport.Link{}); close(firstDone) }()
	first := <-inner.started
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

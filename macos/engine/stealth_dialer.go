// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

// Xray's system dialer is process-wide. The extension is long-lived, so
// one dialer is installed once and holds the target of the live relay;
// without a relay every dial is refused. Only the exact numeric TCP entry
// of the relay's profile can be reached (port of stealth_dialer_windows.go).

var (
	errDialRefused        = errors.New("no stealth entry")
	errInvalidDestination = errors.New("invalid entry destination")
	errConnectionLimit    = errors.New("entry connection limit")
	errEntryClosed        = errors.New("entry closed")
)

type stealthDialer struct {
	target atomic.Pointer[stealthTarget]
}

var (
	globalStealthDialer  stealthDialer
	installStealthDialer sync.Once
	dialRefusedLog       rateLimit
	bindFailedLog        rateLimit
)

// useStealthDialer installs the dialer before the first Xray instance
// exists: Xray reads the global without synchronization.
func useStealthDialer() {
	installStealthDialer.Do(func() { internet.UseAlternativeSystemDialer(&globalStealthDialer) })
}

func (*stealthDialer) DestIpAddress() net.IP { return nil }

func (d *stealthDialer) Dial(ctx context.Context, _ xnet.Address, dest xnet.Destination,
	_ *internet.SocketConfig) (net.Conn, error) {
	target := d.target.Load()
	if target == nil {
		refusedDial()
		return nil, errDialRefused
	}
	return target.dial(ctx, dest)
}

func refusedDial() {
	if dialRefusedLog.allow(time.Second) {
		logCode(logWarn, logXrayDialRefused)
	}
}

// stealthTarget is the entry of one relay: its address, its connection
// slots, its interface pinning and the connections it opened.
type stealthTarget struct {
	remote  netip.AddrPort
	boundIf uint32
	control func(network, address string, c syscall.RawConn) error
	slots   chan struct{}

	mu     sync.Mutex
	closed bool
	nextID uint64
	conns  map[uint64]func() error
}

func newStealthTarget(remote netip.AddrPort, max int, boundIf uint32) (*stealthTarget, error) {
	if !validStealthIP(remote.Addr()) || remote.Port() == 0 || max < 1 || max > 3 {
		return nil, errInvalidConfig
	}
	return newTarget(remote, max, boundIf), nil
}

func newTarget(remote netip.AddrPort, max int, boundIf uint32) *stealthTarget {
	target := &stealthTarget{remote: remote, boundIf: boundIf, slots: make(chan struct{}, max),
		conns: make(map[uint64]func() error)}
	if boundIf != 0 {
		target.control = bindToInterface(boundIf)
	}
	return target
}

// bind pins the entry socket to the physical interface chosen by the
// extension (IP_BOUND_IF / IPV6_BOUND_IF). Without one (index 0) the
// provider's own sockets already stay outside its tunnel.
func (t *stealthTarget) bind(network, address string, c syscall.RawConn) error {
	if t.control == nil {
		return nil
	}
	if err := t.control(network, address, c); err != nil {
		if bindFailedLog.allow(time.Second) {
			logCode(logWarn, logXrayBindFailed)
		}
		return err
	}
	return nil
}

func (t *stealthTarget) dial(ctx context.Context, dest xnet.Destination) (net.Conn, error) {
	// Ignore proxy-supplied socket options. Only the exact numeric TCP
	// destination of the profile can leave the machine.
	if dest.Network != xnet.Network_TCP || dest.Address == nil || !dest.Address.Family().IsIP() ||
		!dest.Address.IP().Equal(t.remote.Addr().AsSlice()) || uint16(dest.Port) != t.remote.Port() {
		refusedDial()
		return nil, errInvalidDestination
	}
	select {
	case t.slots <- struct{}{}:
	default:
		return nil, errConnectionLimit
	}
	network := "tcp4"
	if t.remote.Addr().Is6() {
		network = "tcp6"
	}
	dialer := net.Dialer{Control: t.bind, Timeout: 4 * time.Second,
		KeepAliveConfig: net.KeepAliveConfig{Enable: true, Idle: 45 * time.Second, Interval: 45 * time.Second}}
	conn, err := dialer.DialContext(ctx, network, t.remote.String())
	if err != nil {
		<-t.slots
		return nil, err
	}
	closeOnce := t.track(conn)
	if closeOnce == nil {
		return nil, errEntryClosed
	}
	// Xray can abandon a failed REALITY handshake without closing it.
	// Count pending and open sockets until Close, including a GC close.
	bounded := &stealthConn{conn, closeOnce}
	runtime.AddCleanup(bounded, func(release func() error) { _ = release() }, closeOnce)
	return bounded, nil
}

// track records conn until it is closed, or closes it at once when the
// relay stopped while it was being dialled. The returned function closes
// the socket and returns its slot exactly once. It must not reference the
// wrapper handed to Xray, so that a cleanup can still collect that one.
func (t *stealthTarget) track(conn net.Conn) func() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		conn.Close()
		<-t.slots
		return nil
	}
	id := t.nextID
	t.nextID++
	closeOnce := sync.OnceValue(func() error {
		err := conn.Close()
		<-t.slots
		t.mu.Lock()
		delete(t.conns, id)
		t.mu.Unlock()
		return err
	})
	t.conns[id] = closeOnce
	return closeOnce
}

// close refuses later connections and closes every open one, pooled XHTTP
// connections included. Call it after the relay's sessions are cancelled.
func (t *stealthTarget) close() {
	t.mu.Lock()
	t.closed = true
	closers := make([]func() error, 0, len(t.conns))
	for _, closer := range t.conns {
		closers = append(closers, closer)
	}
	t.mu.Unlock()
	for _, closer := range closers {
		_ = closer()
	}
}

func (t *stealthTarget) openConnections() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.conns)
}

type stealthConn struct {
	net.Conn
	closeOnce func() error
}

func (c *stealthConn) Close() error { return c.closeOnce() }

// Keep the wrapper (and its cleanup) alive while the underlying socket is
// still serving a blocking operation, even if it is the last one.
func (c *stealthConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	runtime.KeepAlive(c)
	return n, err
}

func (c *stealthConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	runtime.KeepAlive(c)
	return n, err
}

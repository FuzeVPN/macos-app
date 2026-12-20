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
	errEntryRepathed      = errors.New("entry path changed")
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
// slots, the interface of its next connections and the connections it
// opened.
type stealthTarget struct {
	remote netip.AddrPort
	slots  chan struct{}
	// path is the interface the extension reported last. Every dial reads
	// it once; a path change stores a new value, even for the same index.
	path atomic.Pointer[entryPath]
	// pin applies the interface to one socket: pinSocket, or a test double.
	pin func(index uint32, network string, c syscall.RawConn) error

	mu     sync.Mutex
	closed bool
	nextID uint64
	conns  map[uint64]func() error
}

// entryPath is one interface choice of the extension: 0 leaves the socket
// unpinned (the provider's own sockets never enter its tunnel). A dial
// compares pointers to learn whether the path changed while it connected.
type entryPath struct{ index uint32 }

func newStealthTarget(remote netip.AddrPort, max int, boundIf uint32) (*stealthTarget, error) {
	if !validStealthIP(remote.Addr()) || remote.Port() == 0 || max < 1 || max > 3 {
		return nil, errInvalidConfig
	}
	return newTarget(remote, max, boundIf), nil
}

func newTarget(remote netip.AddrPort, max int, boundIf uint32) *stealthTarget {
	target := &stealthTarget{remote: remote, slots: make(chan struct{}, max), pin: pinSocket,
		conns: make(map[uint64]func() error)}
	target.path.Store(&entryPath{index: boundIf})
	return target
}

// pinSocket pins one socket to an interface (IP_BOUND_IF / IPV6_BOUND_IF).
func pinSocket(index uint32, network string, c syscall.RawConn) error {
	return bindToInterface(index)(network, "", c)
}

// bind pins the entry socket to the physical interface of its path, chosen
// by the extension. Without one (index 0) the provider's own sockets
// already stay outside its tunnel.
func (t *stealthTarget) bind(path *entryPath, network string, c syscall.RawConn) error {
	if path.index == 0 {
		return nil
	}
	if err := t.pin(path.index, network, c); err != nil {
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
	// One reading of the path per dial: the socket is pinned to it, and
	// track refuses the connection if the path changed in the meantime.
	path := t.path.Load()
	dialer := net.Dialer{
		Control:         func(network, _ string, c syscall.RawConn) error { return t.bind(path, network, c) },
		Timeout:         4 * time.Second,
		KeepAliveConfig: net.KeepAliveConfig{Enable: true, Idle: 45 * time.Second, Interval: 45 * time.Second},
	}
	conn, err := dialer.DialContext(ctx, network, t.remote.String())
	if err != nil {
		<-t.slots
		return nil, err
	}
	closeOnce, err := t.track(conn, path)
	if err != nil {
		return nil, err
	}
	// Xray can abandon a failed REALITY handshake without closing it.
	// Count pending and open sockets until Close, including a GC close.
	bounded := &stealthConn{conn, closeOnce}
	runtime.AddCleanup(bounded, func(release func() error) { _ = release() }, closeOnce)
	return bounded, nil
}

// track records conn until it is closed, or closes it at once when the
// relay stopped or the path changed while it was being dialled. The
// returned function closes the socket and returns its slot exactly once. It
// must not reference the wrapper handed to Xray, so that a cleanup can
// still collect that one.
func (t *stealthTarget) track(conn net.Conn, path *entryPath) (func() error, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || t.path.Load() != path {
		conn.Close()
		<-t.slots
		if t.closed {
			return nil, errEntryClosed
		}
		return nil, errEntryRepathed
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
	return closeOnce, nil
}

// closersLocked returns the closers of the open connections.
func (t *stealthTarget) closersLocked() []func() error {
	closers := make([]func() error, 0, len(t.conns))
	for _, closer := range t.conns {
		closers = append(closers, closer)
	}
	return closers
}

// close refuses later connections and closes every open one, pooled XHTTP
// connections included. Call it after the relay's sessions are cancelled.
func (t *stealthTarget) close() {
	t.mu.Lock()
	t.closed = true
	closers := t.closersLocked()
	t.mu.Unlock()
	for _, closer := range closers {
		_ = closer()
	}
}

// repath pins the next connections to index (0: not pinned) and closes
// every open one, pooled XHTTP connections included: an established TCP
// connection never moves to another interface. The relay then redials its
// entry over the new path. A raw session ends with its connection and the
// next WireGuard datagram opens another. The XHTTP (HTTP/2) transport drops
// the dead connection and redials through this target on its next request;
// a refused dial fails that request, which marks its XMUX client closed so
// that the pool replaces it. A dial in progress is refused when it
// completes. The target stays open; a closed target is left as it is.
func (t *stealthTarget) repath(index uint32) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	t.path.Store(&entryPath{index: index})
	closers := t.closersLocked()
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

// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"slices"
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

// Both waits end below the 5 s between two handshake attempts of WireGuard,
// so that a second connection fits in the 8 s a tunnel start waits.
const (
	entryConnectTimeout = 4 * time.Second
	entryAnswerTimeout  = 4 * time.Second // for the first bytes of the entry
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
	// connect opens a TCP connection: net.Dialer, or a test double.
	connect func(dialer *net.Dialer, ctx context.Context, network, address string) (net.Conn, error)
	answer  time.Duration // entryAnswerTimeout, or less in a test

	mu     sync.Mutex
	closed bool
	nextID uint64
	conns  map[uint64]func() error
}

// entryPath is one interface choice of the extension: 0 leaves the socket
// unpinned (macOS is expected to keep it out of the tunnel). A dial
// compares pointers to learn whether the path changed while it connected.
// left ends when the path is replaced or the target closed.
type entryPath struct {
	index uint32
	left  context.Context
	leave context.CancelFunc
}

func newEntryPath(index uint32) *entryPath {
	left, leave := context.WithCancel(context.Background())
	return &entryPath{index: index, left: left, leave: leave}
}

func newStealthTarget(remote netip.AddrPort, max int, boundIf uint32) (*stealthTarget, error) {
	if !validStealthIP(remote.Addr()) || remote.Port() == 0 || max < 1 || max > 3 {
		return nil, errInvalidConfig
	}
	return newTarget(remote, max, boundIf), nil
}

func newTarget(remote netip.AddrPort, max int, boundIf uint32) *stealthTarget {
	target := &stealthTarget{remote: remote, slots: make(chan struct{}, max), pin: pinSocket,
		connect: (*net.Dialer).DialContext, answer: entryAnswerTimeout, conns: make(map[uint64]func() error)}
	target.path.Store(newEntryPath(boundIf))
	return target
}

// pinSocket pins one socket to an interface (IP_BOUND_IF / IPV6_BOUND_IF).
func pinSocket(index uint32, network string, c syscall.RawConn) error {
	return bindToInterface(index)(network, "", c)
}

// bind pins the entry socket to the physical interface of its path, chosen
// by the extension. Without one (index 0) there is nothing to pin it to.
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

// reachable reports whether the interface can carry the first connections to
// an IPv6 entry. On a network without IPv6 every dial would fail inside the
// relay, and the start would wait 8 s for a handshake that cannot come. No
// packet is sent: connecting a UDP socket only looks for its route, which a
// local prefix without a router (a home hub) does not give. An IPv4 entry is
// not judged, as the address can come from DHCP a moment later, nor is an
// unknown interface.
func (t *stealthTarget) reachable() bool {
	return t.reachableVia(interfaceAddresses, t.hasIPv6Route)
}

func interfaceAddresses(index int) ([]net.Addr, error) {
	link, err := net.InterfaceByIndex(index)
	if err != nil {
		return nil, err
	}
	return link.Addrs()
}

func (t *stealthTarget) reachableVia(addresses func(int) ([]net.Addr, error), route func(*entryPath) bool) bool {
	path := t.path.Load()
	if path.index == 0 || !t.remote.Addr().Is6() {
		return true
	}
	if local, err := addresses(int(path.index)); err == nil && !slices.ContainsFunc(local, carriesIPv6) {
		return false
	}
	return route(path)
}

func (t *stealthTarget) hasIPv6Route(path *entryPath) bool {
	dialer := net.Dialer{Control: func(network, _ string, c syscall.RawConn) error { return t.bind(path, network, c) }}
	conn, err := dialer.Dial("udp6", t.remote.String())
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// carriesIPv6 reports whether an address of an interface can be the source of
// a connection to an IPv6 server: a link-local one cannot.
func carriesIPv6(address net.Addr) bool {
	prefix, ok := address.(*net.IPNet)
	return ok && prefix.IP.To4() == nil && prefix.IP.IsGlobalUnicast()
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
	// One reading of the path per dial: the socket is pinned to it, the dial
	// ends with it, and track refuses the connection if the path changed in
	// the meantime.
	path := t.path.Load()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(path.left, cancel)
	defer stop()
	dialer := net.Dialer{
		Control: func(network, _ string, c syscall.RawConn) error { return t.bind(path, network, c) },
		Timeout: entryConnectTimeout,
		// A device on the path can freeze the connection later, without a FIN
		// or a reset. The system closes it once nothing has come for 75 s
		// (Idle + Count x Interval), and the next datagram opens another.
		KeepAliveConfig: net.KeepAliveConfig{Enable: true, Idle: 45 * time.Second, Interval: 10 * time.Second, Count: 3},
	}
	conn, err := t.connect(&dialer, ctx, network, t.remote.String())
	if err != nil {
		<-t.slots
		if path.left.Err() != nil {
			t.mu.Lock()
			defer t.mu.Unlock()
			return nil, t.leftLocked()
		}
		return nil, err
	}
	closeOnce, err := t.track(conn, path)
	if err != nil {
		return nil, err
	}
	// The entry, or a device in front of it, can accept a connection and stay
	// silent. Nothing in Xray bounds the REALITY handshake, and the session
	// would wait for this connection only. Read lifts the limit.
	_ = conn.SetReadDeadline(time.Now().Add(t.answer))
	// Xray can abandon a failed REALITY handshake without closing it.
	// Count pending and open sockets until Close, including a GC close.
	bounded := &stealthConn{Conn: conn, closeOnce: closeOnce}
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
		return nil, t.leftLocked()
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

// leftLocked tells why a dial ended with its path.
func (t *stealthTarget) leftLocked() error {
	if t.closed {
		return errEntryClosed
	}
	return errEntryRepathed
}

// closersLocked returns the closers of the open connections.
func (t *stealthTarget) closersLocked() []func() error {
	closers := make([]func() error, 0, len(t.conns))
	for _, closer := range t.conns {
		closers = append(closers, closer)
	}
	return closers
}

// close refuses later connections, ends the dials in progress and closes
// every open connection, pooled XHTTP ones included. Call it after the relay's
// sessions are cancelled.
func (t *stealthTarget) close() {
	t.mu.Lock()
	t.closed = true
	t.path.Load().leave()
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
// that the pool replaces it. A dial in progress ends at once: the session
// waits for it before it dials over the new path. The target stays open; a
// closed target is left as it is.
func (t *stealthTarget) repath(index uint32) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	t.path.Swap(newEntryPath(index)).leave()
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
	answered  atomic.Bool
}

func (c *stealthConn) Close() error { return c.closeOnce() }

// Keep the wrapper (and its cleanup) alive while the underlying socket is
// still serving a blocking operation, even if it is the last one.
func (c *stealthConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && c.answered.CompareAndSwap(false, true) {
		_ = c.Conn.SetReadDeadline(time.Time{}) // set by dial
	}
	runtime.KeepAlive(c)
	return n, err
}

func (c *stealthConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	runtime.KeepAlive(c)
	return n, err
}

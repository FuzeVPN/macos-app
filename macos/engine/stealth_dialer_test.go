// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
)

func TestStealthDialerRejectsInvalidTargetsAndLimits(t *testing.T) {
	for _, target := range []string{
		"0.0.0.0:443", "127.0.0.1:443", "224.0.0.1:443", "[::1]:443", "[::]:443",
		"[fe80::1]:443", "[2001:db8::1%12]:443", "[::ffff:192.0.2.1]:443", "192.0.2.1:0",
	} {
		if _, err := newStealthTarget(netip.MustParseAddrPort(target), 1, 0); !errors.Is(err, errInvalidConfig) {
			t.Errorf("accepted invalid entry %s", target)
		}
	}
	for _, limit := range []int{0, 4} {
		if _, err := newStealthTarget(netip.MustParseAddrPort("192.0.2.1:443"), limit, 0); !errors.Is(err, errInvalidConfig) {
			t.Errorf("accepted invalid limit %d", limit)
		}
	}
}

// An IPv6 entry needs an interface with a route to it. Nothing is sent to
// these documentation addresses.
func TestStealthTargetNeedsAnIPv6Route(t *testing.T) {
	ipv4, ipv6 := netip.MustParseAddrPort("192.0.2.1:443"), netip.MustParseAddrPort("[2001:db8::1]:443")
	synctest.Test(t, func(t *testing.T) {
		for _, tc := range []struct {
			remote     netip.AddrPort
			index      uint32
			ip         string
			checkRoute bool
			hasRoute   bool
			want       bool
		}{
			{ipv6, 5, "::1", false, true, false},
			{ipv6, 5, "fe80::1", false, true, false},
			{ipv6, 5, "2001:db8::2", true, true, true},
			{ipv6, 5, "fd12:3456::2", true, false, false},
			{ipv6, 5, "unavailable", true, true, true},
			{ipv6, 0, "", false, false, true},
			{ipv4, 5, "", false, false, true},
		} {
			lookedUp, checkedRoute := false, false
			target := newTarget(tc.remote, 1, tc.index)
			started := time.Now()
			got := target.reachableVia(func(index int) ([]net.Addr, error) {
				lookedUp = true
				if index != int(tc.index) {
					t.Fatalf("unexpected interface %d", index)
				}
				if tc.ip == "unavailable" {
					return nil, syscall.ENXIO
				}
				return []net.Addr{&net.IPNet{IP: net.ParseIP(tc.ip)}}, nil
			}, func(path *entryPath) bool {
				checkedRoute = true
				return path.index == tc.index && tc.hasRoute
			})
			if got != tc.want || lookedUp != (tc.ip != "") || checkedRoute != tc.checkRoute {
				t.Errorf("%+v: reachable %v, lookup %v, route check %v", tc, got, lookedUp, checkedRoute)
			}
			if took := time.Since(started); !got && took > time.Second {
				t.Fatalf("the refusal took %v", took)
			}
		}
	})
	for text, want := range map[string]bool{
		"2001:db8::2/64": true, "fd12:3456::2/64": true, "fe80::1/64": false, "::1/128": false,
		"192.168.1.2/24": false, "169.254.7.7/16": false,
	} {
		ip, prefix, err := net.ParseCIDR(text)
		if err != nil {
			t.Fatal(err)
		}
		if carriesIPv6(&net.IPNet{IP: ip, Mask: prefix.Mask}) != want {
			t.Errorf("wrong answer for an interface with %s", text)
		}
	}
}

// Exercise the real interface separately: OS enumeration latency varies with
// the host. A verbose run with -count=N records each observation.
func TestStealthLoopbackRejectsIPv6Entry(t *testing.T) {
	target := newTarget(netip.MustParseAddrPort("[2001:db8::1]:443"), 1, loopbackIndex(t))
	started := time.Now()
	if target.reachable() {
		t.Fatal("the loopback interface reaches an IPv6 entry")
	}
	t.Logf("loopback IPv6 route check: %v", time.Since(started))
}

func TestStealthDialerWithoutRelayRefuses(t *testing.T) {
	var dialer stealthDialer
	dest := xnet.TCPDestination(xnet.ParseAddress("192.0.2.1"), 443)
	if _, err := dialer.Dial(t.Context(), nil, dest, nil); !errors.Is(err, errDialRefused) {
		t.Fatal("dialled without a relay")
	}
	if dialer.DestIpAddress() != nil {
		t.Fatal("the dialer must not resolve")
	}
}

// listenEntry stands in for the entry. Only these fixtures deliberately
// permit loopback, to exercise the pinning and the cap without a public
// connection.
func listenEntry(t *testing.T, network string) (net.Listener, netip.AddrPort) {
	t.Helper()
	address := "127.0.0.1:0"
	if network == "tcp6" {
		address = "[::1]:0"
	}
	listener, err := net.Listen(network, address)
	if err != nil {
		if network == "tcp6" {
			t.Skip("IPv6 disabled")
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	return listener, listener.Addr().(*net.TCPAddr).AddrPort()
}

func entryDestination(remote netip.AddrPort) xnet.Destination {
	return xnet.TCPDestination(xnet.IPAddress(remote.Addr().AsSlice()), xnet.Port(remote.Port()))
}

func TestStealthDialerPinnedSocket(t *testing.T) {
	for _, network := range []string{"tcp4", "tcp6"} {
		t.Run(network, func(t *testing.T) {
			_, remote := listenEntry(t, network)
			d := newTarget(remote, 1, loopbackIndex(t))
			addr, port := xnet.IPAddress(remote.Addr().AsSlice()), xnet.Port(remote.Port())
			dest := entryDestination(remote)
			for _, other := range []xnet.Destination{
				{}, xnet.UDPDestination(addr, port), xnet.TCPDestination(addr, 0),
				xnet.TCPDestination(xnet.DomainAddress("localhost"), port),
				xnet.TCPDestination(xnet.AnyIP, port),
			} {
				if _, err := d.dial(t.Context(), other); !errors.Is(err, errInvalidDestination) {
					t.Fatalf("unexpected result for a different destination: %v", err)
				}
			}
			canceled, cancel := context.WithCancel(t.Context())
			cancel()
			if _, err := d.dial(canceled, dest); err == nil || len(d.slots) != 0 {
				t.Fatal("canceled dial succeeded or kept its slot")
			}
			for range 2 {
				c, err := d.dial(t.Context(), dest)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := d.dial(t.Context(), dest); !errors.Is(err, errConnectionLimit) {
					t.Fatal("exceeded simultaneous connection limit")
				}
				if c.Close() != nil || c.Close() != nil || len(d.slots) != 0 || d.openConnections() != 0 {
					t.Fatal("failed to release exactly one connection")
				}
			}
		})
	}
}

func TestStealthDialerBindFailureReleasesTheSlot(t *testing.T) {
	logs := recordLogs(t)
	bindFailedLog.last.Store(0)
	_, remote := listenEntry(t, "tcp4")
	d := newTarget(remote, 1, 7)
	d.pin = func(uint32, string, syscall.RawConn) error { return errors.New("no interface") }
	for range 2 {
		if _, err := d.dial(t.Context(), entryDestination(remote)); err == nil {
			t.Fatal("dialled although the socket could not be pinned")
		}
	}
	if len(d.slots) != 0 || !logs.has(logXrayBindFailed) {
		t.Fatal("a failed pin kept its slot or was not reported")
	}
	if codes := logs.all(); len(codes) != 1 {
		t.Fatalf("bind failures must be rate limited, got %v", codes)
	}
}

// Xray can drop a connection without closing it: the slot must come back
// once the wrapper is collected.
func TestStealthDialerReleasesAbandonedConnections(t *testing.T) {
	_, remote := listenEntry(t, "tcp4")
	d := newTarget(remote, 1, 0)
	func() {
		if _, err := d.dial(t.Context(), entryDestination(remote)); err != nil {
			t.Fatal(err)
		}
	}()
	deadline := time.Now().Add(5 * time.Second)
	for len(d.slots) != 0 || d.openConnections() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("an abandoned connection kept its slot")
		}
		runtime.GC()
		time.Sleep(10 * time.Millisecond)
	}
}

func TestStealthTargetCloseClosesEveryConnection(t *testing.T) {
	listener, remote := listenEntry(t, "tcp4")
	d := newTarget(remote, 3, 0)
	var held []net.Conn
	for range 2 {
		c, err := d.dial(t.Context(), entryDestination(remote))
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
	}
	accepted := make([]net.Conn, 0, 2)
	for range 2 {
		c, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		accepted = append(accepted, c)
	}
	d.close()
	if d.openConnections() != 0 || len(d.slots) != 0 {
		t.Fatal("close left connections open")
	}
	for _, c := range accepted {
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("the entry did not see the connection close: %v", err)
		}
	}
	for _, c := range held {
		if c.Close() != nil {
			t.Fatal("a second close reported an error")
		}
	}
	if _, err := d.dial(t.Context(), entryDestination(remote)); !errors.Is(err, errEntryClosed) || len(d.slots) != 0 {
		t.Fatal("a closed relay opened a connection")
	}
}

// pinRecorder stands in for IP_BOUND_IF: it records the index of each
// pinned socket, so that the swap is checked the same way on every host.
// With apply set (pinSocket) it also pins the socket for real.
type pinRecorder struct {
	mu      sync.Mutex
	indexes []uint32
	apply   func(index uint32, network string, c syscall.RawConn) error
}

func (r *pinRecorder) pin(index uint32, network string, c syscall.RawConn) error {
	r.mu.Lock()
	r.indexes = append(r.indexes, index)
	r.mu.Unlock()
	if r.apply != nil {
		return r.apply(index, network, c)
	}
	return nil
}

func (r *pinRecorder) all() []uint32 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.indexes)
}

func expectEOF(t *testing.T, c net.Conn) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("the entry did not see the connection close: %v", err)
	}
}

// expectClosed is expectEOF for a connection whose dial may have ended before
// it was complete: the entry can also see a reset.
func expectClosed(t *testing.T, c net.Conn) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the entry did not see the connection close: %v", err)
	}
}

// A path change pins the next dials to the new interface (0: unpinned) and
// closes the open connections, pooled ones included, without closing the
// relay's entry.
func TestStealthTargetRepathMovesTheConnections(t *testing.T) {
	listener, remote := listenEntry(t, "tcp4")
	pins := &pinRecorder{}
	d := newTarget(remote, 2, 6)
	d.pin = pins.pin
	var held []net.Conn
	for range 2 {
		c, err := d.dial(t.Context(), entryDestination(remote))
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
	}
	var accepted []net.Conn
	for range 2 {
		c, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		accepted = append(accepted, c)
	}
	d.repath(9)
	if d.openConnections() != 0 || len(d.slots) != 0 {
		t.Fatal("a path change left connections open")
	}
	for _, c := range accepted {
		expectEOF(t, c)
	}
	for _, c := range held {
		if c.Close() != nil {
			t.Fatal("closing a moved connection again reported an error")
		}
	}
	c, err := d.dial(t.Context(), entryDestination(remote))
	if err != nil {
		t.Fatalf("the target refused to dial after a path change: %v", err)
	}
	d.repath(0)
	last, err := d.dial(t.Context(), entryDestination(remote))
	if err != nil {
		t.Fatalf("an unpinned path refused to dial: %v", err)
	}
	if got := pins.all(); !slices.Equal(got, []uint32{6, 6, 9}) {
		t.Fatalf("pinned to %v, want [6 6 9] and nothing for index 0", got)
	}
	if c.Close() != nil || d.openConnections() != 1 {
		t.Fatal("a connection of the previous path survived, or the current one was lost")
	}
	// A collected wrapper closes its connection: keep the current one.
	runtime.KeepAlive(last)
	d.close()
	d.repath(9)
	if _, err := d.dial(t.Context(), entryDestination(remote)); !errors.Is(err, errEntryClosed) ||
		d.path.Load().index != 0 || len(d.slots) != 0 {
		t.Fatal("a path change reopened a stopped relay")
	}
}

// A dial still connecting when the path changes is refused, even if it
// connects, and gives its slot back: it was pinned to the previous interface.
func TestStealthTargetRepathRefusesADialInProgress(t *testing.T) {
	listener, remote := listenEntry(t, "tcp4")
	d := newTarget(remote, 1, 6)
	entered, release := make(chan struct{}), make(chan struct{})
	d.pin = func(uint32, string, syscall.RawConn) error {
		close(entered)
		<-release
		return nil
	}
	result := make(chan error, 1)
	go func() {
		_, err := d.dial(t.Context(), entryDestination(remote))
		result <- err
	}()
	<-entered
	d.repath(9)
	close(release)
	if err := <-result; !errors.Is(err, errEntryRepathed) {
		t.Fatalf("a dial of the previous path returned %v", err)
	}
	if d.openConnections() != 0 || len(d.slots) != 0 {
		t.Fatal("the refused dial kept its slot")
	}
	listener.(*net.TCPListener).SetDeadline(time.Now().Add(200 * time.Millisecond))
	if c, err := listener.Accept(); err == nil {
		defer c.Close()
		expectClosed(t, c)
	}
	listener.(*net.TCPListener).SetDeadline(time.Time{})
	d.pin = func(index uint32, _ string, _ syscall.RawConn) error {
		if index != 9 {
			return errors.New("previous interface")
		}
		return nil
	}
	c, err := d.dial(t.Context(), entryDestination(remote))
	if err != nil {
		t.Fatalf("the next dial did not use the new path: %v", err)
	}
	c.Close()
}

// A dial without an answer on the previous interface ends with the path, not
// at the end of its own limit, and so does one that the stop of the relay
// overtakes.
func TestStealthTargetPathChangeEndsADial(t *testing.T) {
	_, remote := listenEntry(t, "tcp4")
	for name, step := range map[string]struct {
		end  func(*stealthTarget)
		want error
	}{
		"path change": {func(d *stealthTarget) { d.repath(0) }, errEntryRepathed},
		"stop":        {(*stealthTarget).close, errEntryClosed},
	} {
		d := newTarget(remote, 1, 0)
		dialling := make(chan struct{})
		d.connect = func(_ *net.Dialer, ctx context.Context, _, _ string) (net.Conn, error) {
			close(dialling)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		result := make(chan error, 1)
		go func() {
			_, err := d.dial(t.Context(), entryDestination(remote))
			result <- err
		}()
		<-dialling
		step.end(d)
		select {
		case err := <-result:
			if !errors.Is(err, step.want) || len(d.slots) != 0 {
				t.Fatalf("%s: the dial returned %v and left %d slots taken", name, err, len(d.slots))
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: the dial goes on", name)
		}
	}
}

// An entry that accepts a connection and stays silent loses it after the
// limit; the first bytes lift the limit.
func TestStealthDialerBoundsTheFirstAnswer(t *testing.T) {
	listener, remote := listenEntry(t, "tcp4")
	d := newTarget(remote, 2, 0)
	d.answer = 300 * time.Millisecond
	open := func() (client, entry net.Conn) {
		client, err := d.dial(t.Context(), entryDestination(remote))
		if err != nil {
			t.Fatal(err)
		}
		if entry, err = listener.Accept(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { client.Close(); entry.Close() })
		return client, entry
	}
	silent, _ := open()
	defer time.AfterFunc(5*time.Second, func() { silent.Close() }).Stop() // ends a Read without limit
	if _, err := silent.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("waiting for a silent entry returned %v", err)
	}
	client, entry := open()
	if _, err := entry.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(2*d.answer, func() { entry.Write([]byte{2}) })
	if _, err := client.Read(make([]byte, 1)); err != nil {
		t.Fatalf("an entry that answered was given up: %v", err)
	}
}

// A device on the path can freeze a connection that was working, without a FIN
// or a reset. Only the keep-alive probes end it then, and the relay opens
// another one. This checks the limit given to the system, not its effect.
func TestStealthDialerBoundsAFrozenConnection(t *testing.T) {
	_, remote := listenEntry(t, "tcp4")
	d := newTarget(remote, 1, 0)
	var probes net.KeepAliveConfig
	d.connect = func(dialer *net.Dialer, ctx context.Context, network, address string) (net.Conn, error) {
		probes = dialer.KeepAliveConfig
		return dialer.DialContext(ctx, network, address)
	}
	c, err := d.dial(t.Context(), entryDestination(remote))
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if probes.Count == 0 {
		probes.Count = 9 // the default of net
	}
	limit := probes.Idle + time.Duration(probes.Count)*probes.Interval
	if !probes.Enable || probes.Idle != 45*time.Second || limit != 75*time.Second {
		t.Fatalf("a frozen connection is kept %v, with %+v", limit, probes)
	}
}

// The real pinning applies to the interface set by a path change.
func TestStealthTargetRepathPinsRealSockets(t *testing.T) {
	_, remote := listenEntry(t, "tcp4")
	d := newTarget(remote, 1, 0)
	d.repath(loopbackIndex(t))
	c, err := d.dial(t.Context(), entryDestination(remote))
	if err != nil {
		t.Fatalf("a socket pinned after a path change did not connect: %v", err)
	}
	c.Close()
}

// Dials, path changes and the final close race (go test -race checks the
// locking): every dial connects or is refused, index 0 is never pinned, and
// nothing survives the close. TestStealthTargetRepathRefusesADialInProgress
// covers the refusal of a dial of a previous path.
func TestStealthTargetRepathRacesWithDialsAndClose(t *testing.T) {
	listener, remote := listenEntry(t, "tcp4")
	var acceptedMu sync.Mutex
	var accepted []net.Conn
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			acceptedMu.Lock()
			accepted = append(accepted, c)
			acceptedMu.Unlock()
		}
	}()
	pins := &pinRecorder{}
	d := newTarget(remote, 3, 1)
	d.pin = pins.pin
	var attempts, connected atomic.Int32
	var dials, others sync.WaitGroup
	for worker := range 4 {
		dials.Go(func() {
			for i := 0; i < 25; {
				c, err := d.dial(t.Context(), entryDestination(remote))
				switch {
				case errors.Is(err, errConnectionLimit):
					// A path change or the close frees the slots.
					time.Sleep(time.Millisecond)
					continue
				case err == nil:
					connected.Add(1)
					// Some connections are left to the path changes and
					// the close.
					if (worker+i)%3 != 0 {
						c.Close()
					}
				case errors.Is(err, errEntryRepathed), errors.Is(err, errEntryClosed):
				default:
					t.Errorf("unexpected dial result: %v", err)
					return
				}
				i++
				attempts.Add(1)
			}
		})
	}
	done := make(chan struct{})
	for changer := range 2 {
		others.Go(func() {
			for i := 0; ; i++ {
				d.repath(uint32((changer + i) % 4))
				select {
				case <-done:
					return
				case <-time.After(time.Millisecond):
				}
			}
		})
	}
	// The close lands while the dials and the path changes go on.
	others.Go(func() {
		defer d.close()
		for attempts.Load() < 60 {
			select {
			case <-done:
				return
			case <-time.After(time.Millisecond):
			}
		}
	})
	dials.Wait()
	close(done)
	others.Wait()
	if d.openConnections() != 0 || len(d.slots) != 0 {
		t.Fatal("a connection survived the close")
	}
	if _, err := d.dial(t.Context(), entryDestination(remote)); !errors.Is(err, errEntryClosed) {
		t.Fatalf("a closed target dialled: %v", err)
	}
	for _, index := range pins.all() {
		if index < 1 || index > 3 {
			t.Fatalf("a socket was pinned to %d", index)
		}
	}
	eventually(t, "the entry to accept every connection", func() bool {
		acceptedMu.Lock()
		defer acceptedMu.Unlock()
		return len(accepted) >= int(connected.Load())
	})
	listener.Close()
	<-acceptDone
	for _, c := range accepted {
		expectClosed(t, c)
		c.Close()
	}
}

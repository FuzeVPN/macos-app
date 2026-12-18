// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"syscall"
	"testing"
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
	d := newTarget(remote, 1, 0)
	d.control = func(string, string, syscall.RawConn) error { return errors.New("no interface") }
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

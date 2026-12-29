// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
)

// loopbackIndex returns the index of the host's loopback interface, used
// where the engine pins sockets to an interface (the Stealth relay's entry
// connections).
func loopbackIndex(t *testing.T) uint32 {
	t.Helper()
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 && iface.Flags&net.FlagUp != 0 && iface.Index > 0 {
			return uint32(iface.Index)
		}
	}
	t.Skip("no loopback interface")
	return 0
}

// logRecorder captures the codes sent to the log sink during a test.
type logRecorder struct {
	mu    sync.Mutex
	codes []string
}

func recordLogs(t *testing.T) *logRecorder {
	t.Helper()
	recorder := &logRecorder{}
	setLogSink(func(_ int32, code string) {
		recorder.mu.Lock()
		recorder.codes = append(recorder.codes, code)
		recorder.mu.Unlock()
	})
	t.Cleanup(func() { setLogSink(nil) })
	return recorder
}

func (r *logRecorder) all() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.codes)
}

func (r *logRecorder) has(code string) bool {
	return slices.Contains(r.all(), code)
}

func (r *logRecorder) reset() {
	r.mu.Lock()
	r.codes = nil
	r.mu.Unlock()
}

// testTUN is an in-memory utun whose reads can be made to fail, as when
// the system removes the interface under a running device.
type testTUN struct {
	tun.Device
	channel   *tuntest.ChannelTUN
	events    chan tun.Event
	mtuReads  atomic.Int32
	fail      chan struct{}
	closed    chan struct{}
	wake      chan struct{} // readInterrupter: one pending interruption
	failOnce  sync.Once
	closeOnce sync.Once
}

func newTestTUN() *testTUN {
	channel := tuntest.NewChannelTUN()
	adapter := channel.TUN()
	<-adapter.Events() // the device is brought up explicitly, after IpcSet
	return &testTUN{Device: adapter, channel: channel, events: make(chan tun.Event),
		fail: make(chan struct{}), closed: make(chan struct{}), wake: make(chan struct{}, 1)}
}

func (t *testTUN) Events() <-chan tun.Event { return t.events }

func (t *testTUN) MTU() (int, error) {
	t.mtuReads.Add(1)
	return t.Device.MTU()
}

var (
	errTestTUNGone = errors.New("test utun removed")
	errTestWake    = errors.New("test read interrupted")
)

func (t *testTUN) interruptRead() error {
	select {
	case t.wake <- struct{}{}:
	default:
	}
	return nil
}

func (t *testTUN) resumeRead() error              { return nil }
func (t *testTUN) readInterrupted(err error) bool { return errors.Is(err, errTestWake) }

func (t *testTUN) Read(buffers [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-t.fail:
		return 0, errTestTUNGone
	case <-t.closed:
		return 0, os.ErrClosed
	case <-t.wake:
		return 0, errTestWake
	case packet := <-t.channel.Outbound:
		sizes[0] = copy(buffers[0][offset:], packet)
		return 1, nil
	}
}

func (t *testTUN) breakDevice() { t.failOnce.Do(func() { close(t.fail) }) }

func (t *testTUN) Close() error {
	t.closeOnce.Do(func() {
		close(t.closed)
		close(t.events)
		t.Device.Close()
	})
	return nil
}

// discardBind opens no socket and drops every datagram: the devices of the
// engine tests never send a handshake to their documentation endpoints.
type discardBind struct{ conn.Bind }

func newDiscardBind() conn.Bind { return discardBind{conn.NewStdNetBind()} }

func (discardBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	if port == 0 {
		port = 51999
	}
	return nil, port, nil
}

func (discardBind) Close() error                       { return nil }
func (discardBind) Send([][]byte, conn.Endpoint) error { return nil }

// useTestDevices replaces the utun, the UDP bind and the AmneziaWG probe for
// one test. Every opened device is reported on the returned channel.
func useTestDevices(t *testing.T, probe func(context.Context) bool) <-chan *testTUN {
	t.Helper()
	opened := make(chan *testTUN, 16)
	previousOpen, previousProbe, previousBind := openTunnelDevice, runProbe, newTunnelBind
	newTunnelBind = newDiscardBind
	openTunnelDevice = func(fd int32) (tun.Device, error) {
		if fd < 0 {
			return nil, errors.New("invalid descriptor")
		}
		device := newTestTUN()
		opened <- device
		return device, nil
	}
	runProbe = func(ctx context.Context, tap exchanger, addresses, servers []netip.Addr) bool {
		if tap == nil || len(addresses) == 0 || len(servers) == 0 {
			return false
		}
		return probe(ctx)
	}
	t.Cleanup(func() {
		stopAll()
		openTunnelDevice, runProbe, newTunnelBind = previousOpen, previousProbe, previousBind
	})
	return opened
}

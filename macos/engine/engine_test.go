// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"encoding/json/v2"
	"maps"
	"math"
	"net/netip"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
)

func eventually(t *testing.T, what string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestTunnelLifecycleAndHandles(t *testing.T) {
	opened := useTestDevices(t, func(context.Context) bool { return true })
	logs := recordLogs(t)

	profile := []byte(awgFixture)
	first := tunnelStart(kindAmneziaWG, 7, profile, 0)
	if first < 0 {
		t.Fatalf("start failed: %d", first)
	}
	device := <-opened
	if strings.Trim(string(profile), "\x00") != "" {
		t.Fatal("the profile buffer was not cleared")
	}
	if code := tunnelStart(kindWireGuard, 7, []byte(wgFixture), 0); code != codeBusy {
		t.Fatalf("a second tunnel started: %d", code)
	}
	eventually(t, "the tunnel check", func() bool {
		status, code := tunnelStatusGet(first)
		return code == codeOK && status.probePassed == 1 && status.stoppedCode == 0
	})
	if !logs.has(logProbePassed) {
		t.Fatal("probe_passed was not logged")
	}
	if tunnelSolicit(first) != codeOK || tunnelPathChanged(first, 0, false) != codeOK {
		t.Fatal("live handle refused")
	}
	tunnelStop(first)
	tunnelStop(first)
	select {
	case <-device.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("stop did not close the utun")
	}
	if _, code := tunnelStatusGet(first); code != codeUnknownHandle {
		t.Fatal("a stopped handle is still known")
	}
	if tunnelSolicit(first) != codeUnknownHandle || tunnelPathChanged(first, 0, false) != codeUnknownHandle {
		t.Fatal("a stopped handle is still known")
	}

	second := tunnelStart(kindWireGuard, 7, []byte(wgFixture), 0)
	if second <= first {
		t.Fatalf("handle recycled: %d after %d", second, first)
	}
	<-opened
	status, code := tunnelStatusGet(second)
	if code != codeOK || status.probePassed != 0 || status.lastHandshake != 0 {
		t.Fatalf("unexpected WireGuard status %+v (%d)", status, code)
	}
	stopAll()
	if _, code := tunnelStatusGet(second); code != codeUnknownHandle {
		t.Fatal("stop_all left the tunnel")
	}
}

func TestTunnelStartFailures(t *testing.T) {
	opened := useTestDevices(t, func(context.Context) bool { return false })
	logs := recordLogs(t)
	for _, tc := range []struct {
		kind    tunnelKind
		profile string
		code    string
	}{
		{kindAmneziaWG, wgFixture, logAWGInvalidConfig},
		{kindWireGuard, awgFixture, logWGInvalidConfig},
		{kindWireGuard, "", logWGInvalidConfig},
		{kindWireGuard, wgFixture + strings.Repeat(" ", maxProfileSize), logWGInvalidConfig},
	} {
		logs.reset()
		if code := tunnelStart(tc.kind, 7, []byte(tc.profile), 0); code != codeInvalidConfig {
			t.Fatalf("invalid profile returned %d", code)
		}
		if codes := logs.all(); len(codes) != 1 || codes[0] != tc.code {
			t.Fatalf("invalid profile logged %v", codes)
		}
	}
	logs.reset()
	if code := tunnelStart(kindWireGuard, -1, []byte(wgFixture), 0); code != codeTun || !logs.has(logTunOpenFailed) {
		t.Fatalf("a bad descriptor returned %d", code)
	}
	if len(opened) != 0 {
		t.Fatal("a device was opened for an invalid start")
	}
	// A failed start does not consume a handle.
	engine.Lock()
	next := engine.nextHandle
	engine.Unlock()
	handle := tunnelStart(kindWireGuard, 7, []byte(wgFixture), 0)
	if handle != next {
		t.Fatalf("expected handle %d, got %d", next, handle)
	}
}

// The utun fails under a running device: the device closes itself and the
// status reports engine_stopped with the last counters.
func TestTunnelReportsSelfStop(t *testing.T) {
	opened := useTestDevices(t, func(ctx context.Context) bool {
		<-ctx.Done()
		return false
	})
	logs := recordLogs(t)
	handle := tunnelStart(kindAmneziaWG, 7, []byte(awgFixture), 0)
	if handle < 0 {
		t.Fatal(handle)
	}
	if _, code := tunnelStatusGet(handle); code != codeOK {
		t.Fatal("no status before the failure")
	}
	(<-opened).breakDevice()
	eventually(t, "engine_stopped", func() bool {
		status, code := tunnelStatusGet(handle)
		return code == codeOK && status.stoppedCode == codeEngineStopped && status.probePassed == 0
	})
	if !logs.has(logWGTunIO) {
		t.Fatal("the utun failure was not reported")
	}
	if tunnelSolicit(handle) != codeOK || tunnelPathChanged(handle, 0, false) != codeOK {
		t.Fatal("a stopped tunnel must keep its handle until fuze_tunnel_stop")
	}
	if code := tunnelStart(kindAmneziaWG, 7, []byte(awgFixture), 0); code != codeBusy {
		t.Fatal("a self-stopped tunnel must still be stopped by the caller")
	}
	tunnelStop(handle)
}

// fuze_stop_all overtakes a start in progress: the start stops what it
// opened and reports engine_stopped. A concurrent start is busy meanwhile.
func TestStopAllOvertakesAStart(t *testing.T) {
	opened := useTestDevices(t, func(context.Context) bool { return false })
	inner := openTunnelDevice
	entered, release := make(chan struct{}), make(chan struct{})
	openTunnelDevice = func(fd int32) (tun.Device, error) {
		close(entered)
		<-release
		return inner(fd)
	}
	result := make(chan int32, 1)
	go func() { result <- tunnelStart(kindWireGuard, 7, []byte(wgFixture), 0) }()
	<-entered
	if code := tunnelStart(kindAmneziaWG, 7, []byte(awgFixture), 0); code != codeBusy {
		t.Fatalf("a start during a start returned %d", code)
	}
	stopAll()
	close(release)
	if code := <-result; code != codeEngineStopped {
		t.Fatalf("an overtaken start returned %d", code)
	}
	select {
	case <-(<-opened).closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the overtaken device was not closed")
	}
	engine.Lock()
	registered := engine.tunnel != nil
	engine.Unlock()
	if registered {
		t.Fatal("an overtaken tunnel was registered")
	}
}

type pausedCloseTUN struct {
	tun.Device
	closing chan struct{}
	release chan struct{}
}

func (d *pausedCloseTUN) Close() error {
	close(d.closing)
	<-d.release
	return d.Device.Close()
}

func TestTunnelSlotReservedUntilClose(t *testing.T) {
	for _, mode := range []string{"stop", "stop all", "overtaken start"} {
		t.Run(mode, func(t *testing.T) {
			useTestDevices(t, func(context.Context) bool { return false })
			original := openTunnelDevice
			paused := &pausedCloseTUN{closing: make(chan struct{}), release: make(chan struct{})}
			unblock := sync.OnceFunc(func() { close(paused.release) })
			defer unblock()
			var first sync.Once
			openTunnelDevice = func(fd int32) (tun.Device, error) {
				adapter, err := original(fd)
				first.Do(func() {
					paused.Device = adapter
					adapter = paused
					if mode == "overtaken start" {
						stopAll()
					}
				})
				return adapter, err
			}
			start := func() int32 { return tunnelStart(kindWireGuard, 7, []byte(wgFixture), 0) }
			done := make(chan int32, 1)
			go func() {
				handle := start()
				if mode == "stop" {
					tunnelStop(handle)
				} else if mode == "stop all" {
					stopAll()
				}
				done <- handle
			}()
			select {
			case <-paused.closing:
			case <-time.After(5 * time.Second):
				t.Fatal("the first device did not reach Close")
			}
			stopAll() // another stop must not release the reserved slot
			during := start()
			unblock()
			result := <-done
			if mode == "overtaken start" && result != codeEngineStopped || mode != "overtaken start" && result < 0 {
				t.Fatalf("unexpected start result %d", result)
			}
			if during != codeBusy {
				t.Fatalf("a start during Close gave %d", during)
			}
			if next := start(); next < 0 {
				t.Fatalf("a start after Close gave %d", next)
			}
		})
	}
}

// fuze_tunnel_dns_exchange: arguments, profile resolvers, the reply taken
// out of the tunnel, no reply in time, and a stop while a question waits.
func TestTunnelDNSExchangeCodes(t *testing.T) {
	opened := useTestDevices(t, func(context.Context) bool { return false })
	logs := recordLogs(t)
	handle := tunnelStart(kindWireGuard, 7, []byte(wgFixture), 0)
	if handle < 0 {
		t.Fatal(handle)
	}
	<-opened
	query := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x01, 0x00, 0x01}
	for _, tc := range []struct {
		name, resolver string
		query          []byte
		timeout        time.Duration
	}{
		{"unknown resolver", "10.66.0.9", query, time.Second},
		{"not an address", "resolver", query, time.Second},
		{"zone", "fd66::1%lo0", query, time.Second},
		{"mapped", "::ffff:10.66.0.1", query, time.Second},
		{"short query", "10.66.0.1", query[:11], time.Second},
		{"long query", "10.66.0.1", make([]byte, tapMaxQuery+1), time.Second},
		{"no timeout", "10.66.0.1", query, 0},
		{"long timeout", "10.66.0.1", query, 6 * time.Second},
	} {
		if _, code := tunnelDNSExchange(handle, tc.resolver, tc.query, tc.timeout); code != codeInvalidConfig {
			t.Fatalf("%s: %d", tc.name, code)
		}
	}
	if _, code := tunnelDNSExchange(handle+1, "10.66.0.1", query, time.Second); code != codeUnknownHandle {
		t.Fatalf("unknown handle: %d", code)
	}
	started := time.Now()
	if _, code := tunnelDNSExchange(handle, "10.66.0.1", query, 100*time.Millisecond); code != codeNetwork {
		t.Fatalf("no reply: %d", code)
	}
	if time.Since(started) > 2*time.Second {
		t.Fatal("the timeout was not kept")
	}

	// The documentation endpoint never answers: hand the reply to the tap
	// as the device's write path would.
	live := lookupTunnel(handle)
	for _, resolver := range []string{"10.66.0.1", "fd66::1"} {
		type result struct {
			reply []byte
			code  int32
		}
		done := make(chan result, 1)
		go func() {
			reply, code := tunnelDNSExchange(handle, resolver, query, 5*time.Second)
			done <- result{reply, code}
		}()
		var key tapKey
		eventually(t, "a pending question", func() bool {
			live.tap.mu.Lock()
			defer live.tap.mu.Unlock()
			for pending := range live.tap.waiters {
				key = pending
				return true
			}
			return false
		})
		want := netip.MustParseAddr(map[string]string{"10.66.0.1": "10.66.0.2", "fd66::1": "fd66::2"}[resolver])
		if key.local.Addr() != want || key.resolver.String() != resolver || key.id != 0x1234 {
			t.Fatalf("unexpected question %+v", key)
		}
		answer := append([]byte(nil), query...)
		answer[2] |= 0x80
		packet, _ := buildUDPPacket(netip.AddrPortFrom(key.resolver, dnsPort), key.local, answer)
		if !live.tap.offer(packet) {
			t.Fatal("the reply was not taken")
		}
		select {
		case got := <-done:
			if got.code != codeOK || string(got.reply) != string(answer) {
				t.Fatalf("unexpected result %+v", got)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("the reply was not returned")
		}
	}

	// A stop releases a waiting question at once.
	done := make(chan int32, 1)
	go func() {
		_, code := tunnelDNSExchange(handle, "10.66.0.1", query, 5*time.Second)
		done <- code
	}()
	eventually(t, "a pending question", func() bool { return live.tap.pending.Load() == 1 })
	tunnelStop(handle)
	select {
	case code := <-done:
		if code != codeEngineStopped {
			t.Fatalf("a stop gave %d", code)
		}
	case <-time.After(time.Second):
		t.Fatal("the stop did not release the question")
	}
	if _, code := tunnelDNSExchange(handle, "10.66.0.1", query, time.Second); code != codeUnknownHandle {
		t.Fatalf("a stopped handle answered %d", code)
	}
	if _, code := live.dnsExchange(netip.MustParseAddr("10.66.0.1"), query, time.Second); code != codeEngineStopped ||
		live.tap.pending.Load() != 0 {
		t.Fatal("a stopped tunnel queued a question")
	}
	for _, code := range logs.all() {
		if code == logProbeDNSFailed || code == logTapWakeFailed {
			t.Fatalf("an exchange logged %s", code)
		}
	}
}

// A device that closed itself fails its questions with engine_stopped.
func TestTunnelDNSExchangeAfterSelfStop(t *testing.T) {
	opened := useTestDevices(t, func(context.Context) bool { return false })
	handle := tunnelStart(kindWireGuard, 7, []byte(wgFixture), 0)
	if handle < 0 {
		t.Fatal(handle)
	}
	(<-opened).breakDevice()
	eventually(t, "engine_stopped", func() bool {
		status, code := tunnelStatusGet(handle)
		return code == codeOK && status.stoppedCode == codeEngineStopped
	})
	query := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x01, 0x00, 0x01}
	if _, code := tunnelDNSExchange(handle, "10.66.0.1", query, time.Second); code != codeEngineStopped {
		t.Fatalf("a self-stopped tunnel answered %d", code)
	}
	tunnelStop(handle)
}

// A resolver of a family the tunnel has no address of is refused at once,
// without queueing the question.
func TestTunnelDNSExchangeNeedsAnAddressOfTheResolverFamily(t *testing.T) {
	opened := useTestDevices(t, func(context.Context) bool { return false })
	ipv4Only := strings.Replace(wgFixture, `"addresses":["10.66.0.2/32","fd66::2/128"]`,
		`"addresses":["10.66.0.2/32"]`, 1)
	if ipv4Only == wgFixture {
		t.Fatal("the fixture kept its IPv6 address")
	}
	handle := tunnelStart(kindWireGuard, 7, []byte(ipv4Only), 0)
	if handle < 0 {
		t.Fatal(handle)
	}
	<-opened
	live := lookupTunnel(handle)
	query := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x01, 0x00, 0x01}
	started := time.Now()
	if _, code := tunnelDNSExchange(handle, "fd66::1", query, 5*time.Second); code != codeInvalidConfig {
		t.Fatalf("an IPv6 resolver without an IPv6 address gave %d", code)
	}
	if time.Since(started) > time.Second || live.tap.pending.Load() != 0 {
		t.Fatal("the question was queued")
	}
	if _, code := tunnelDNSExchange(handle, "10.66.0.1", query, 100*time.Millisecond); code != codeNetwork {
		t.Fatalf("the IPv4 resolver gave %d", code)
	}
	tunnelStop(handle)
}

func TestHandleCounterExhaustion(t *testing.T) {
	useTestDevices(t, func(context.Context) bool { return false })
	engine.Lock()
	saved := engine.nextHandle
	engine.nextHandle = math.MaxInt32 - 1
	engine.Unlock()
	t.Cleanup(func() {
		engine.Lock()
		engine.nextHandle = saved
		engine.Unlock()
	})
	last := tunnelStart(kindWireGuard, 7, []byte(wgFixture), 0)
	if last != math.MaxInt32-1 {
		t.Fatalf("unexpected handle %d", last)
	}
	tunnelStop(last)
	if code := tunnelStart(kindWireGuard, 7, []byte(wgFixture), 0); code != codeExhausted {
		t.Fatalf("the counter wrapped: %d", code)
	}
	if handle, _ := stealthStart([]byte(stealthFixture), 0); handle != codeExhausted {
		t.Fatalf("the relay ignored exhaustion: %d", handle)
	}
}

// A documentation address: the fake relay never dials it.
var netipEntry = netip.MustParseAddrPort("192.0.2.1:443")

// fakeRelay registers a running Xray instance (no handler) as the live
// relay on port, without touching the process-wide dialer.
func fakeRelay(t *testing.T, port uint16) int32 {
	t.Helper()
	instance, err := core.New(&core.Config{App: []*serial.TypedMessage{
		serial.ToTypedMessage(&dispatcher.Config{}),
		serial.ToTypedMessage(&proxyman.InboundConfig{}),
		serial.ToTypedMessage(&proxyman.OutboundConfig{}),
	}})
	if err != nil || instance.Start() != nil {
		t.Fatal("could not start an empty Xray")
	}
	relay := &stealthInstance{port: port, cancel: func() {}, xray: instance, guard: &stealthGuard{},
		target: newTarget(netipEntry, 1, 0)}
	engine.Lock()
	defer engine.Unlock()
	handle := registerLocked()
	engine.stealth, engine.stealthHandle = relay, handle
	return handle
}

func TestWireGuardLoopbackEndpointNeedsTheLiveRelay(t *testing.T) {
	useTestDevices(t, func(context.Context) bool { return false })
	logs := recordLogs(t)
	behindRelay := func(port string) []byte {
		return []byte(strings.Replace(wgFixture, "198.51.100.7:51820", "127.0.0.1:"+port, 1))
	}
	if code := tunnelStart(kindWireGuard, 7, behindRelay("41000"), 0); code != codeInvalidConfig ||
		!logs.has(logWGInvalidConfig) {
		t.Fatal("a loopback endpoint was accepted without a relay")
	}
	relay := fakeRelay(t, 41000)
	if r := lookupStealth(relay); r == nil || !r.alive() {
		t.Fatal("the relay is not alive")
	}
	if handle, _ := stealthStart([]byte(stealthFixture), 0); handle != codeBusy {
		t.Fatal("a second relay started")
	}
	if code := tunnelStart(kindWireGuard, 7, behindRelay("41001"), 0); code != codeInvalidConfig {
		t.Fatal("a loopback endpoint other than the relay was accepted")
	}
	// The relay serves the port of the device, for as long as it is open.
	served := func() []uint16 {
		guard := lookupStealth(relay).guard
		guard.mu.Lock()
		defer guard.mu.Unlock()
		return slices.Collect(maps.Keys(guard.clients))
	}
	handle := tunnelStart(kindWireGuard, 7, behindRelay("41000"), 0)
	if handle < 0 {
		t.Fatalf("the relay endpoint was refused: %d", handle)
	}
	if ports := served(); !slices.Equal(ports, []uint16{51999}) { // discardBind
		t.Fatalf("the relay serves the ports %v", ports)
	}
	tunnelStop(handle)
	if ports := served(); len(ports) != 0 {
		t.Fatalf("the relay still serves the ports %v after the tunnel", ports)
	}
	if handle = tunnelStart(kindWireGuard, 7, []byte(wgFixture), 0); handle < 0 || len(served()) != 0 {
		t.Fatal("the relay serves a tunnel that is not behind it")
	}
	tunnelStop(handle)
	stealthStop(relay)
	if lookupStealth(relay) != nil || stealthPathChanged(relay, 0) != codeUnknownHandle {
		t.Fatal("a stopped relay is still known")
	}
	if code := tunnelStart(kindWireGuard, 7, behindRelay("41000"), 0); code != codeInvalidConfig {
		t.Fatal("the endpoint of a stopped relay was accepted")
	}
	stealthStop(relay)
}

// A path change reaches the live relay only: its next dials use the new
// interface. Unknown and stopped handles are refused, as for the tunnel.
func TestStealthPathChangedNeedsTheLiveRelay(t *testing.T) {
	useTestDevices(t, func(context.Context) bool { return false })
	if code := stealthPathChanged(0, 7); code != codeUnknownHandle {
		t.Fatalf("a path change without a relay returned %d", code)
	}
	relay := fakeRelay(t, 41000)
	instance := lookupStealth(relay)
	if stealthPathChanged(relay+1, 7) != codeUnknownHandle || instance.target.path.Load().index != 0 {
		t.Fatal("another handle changed the relay's path")
	}
	if stealthPathChanged(relay, 7) != codeOK || instance.target.path.Load().index != 7 {
		t.Fatal("the live relay kept its interface")
	}
	if stealthPathChanged(relay, 0) != codeOK || instance.target.path.Load().index != 0 || !instance.alive() {
		t.Fatal("an unpinned path was refused or stopped the relay")
	}
	stopAll()
	if stealthPathChanged(relay, 7) != codeUnknownHandle || instance.target.path.Load().index != 0 {
		t.Fatal("a stopped relay accepted a path change")
	}
}

func TestEngineInfoMatchesTheModules(t *testing.T) {
	var info struct {
		Engine       string   `json:"engine"`
		Go           string   `json:"go"`
		AmneziaWG    string   `json:"amneziawg"`
		AWGProtocols []string `json:"awgProtocols"`
		Xray         *string  `json:"xray"`
	}
	if err := json.Unmarshal([]byte(engineInfo()), &info, json.RejectUnknownMembers(true)); err != nil {
		t.Fatal(err)
	}
	if info.Engine != "fuzeengine" || info.Go != runtime.Version() || len(info.AWGProtocols) != 1 ||
		info.AWGProtocols[0] != "3.1" || (info.Xray != nil) != stealthStamped() ||
		(info.Xray != nil && *info.Xray != "26.11.9") {
		t.Fatalf("unexpected engine info %+v", info)
	}
	mod, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	for _, pin := range []string{
		`(?m)^go 1\.27\.5\r?$`,
		`(?m)^\tgithub\.com/amnezia-vpn/amneziawg-go/v3 v` + regexp.QuoteMeta(info.AmneziaWG) + `\r?$`,
		`(?m)^\tgithub\.com/xtls/xray-core v1\.260327\.1-0\.20261109052709-676eaf66f8f0\r?$`,
	} {
		if !regexp.MustCompile(pin).Match(mod) {
			t.Fatalf("go.mod does not pin %s", pin)
		}
	}
}

func TestConcurrentCallsAreSafe(t *testing.T) {
	useTestDevices(t, func(context.Context) bool { return false })
	// A live relay: path changes race with the stops below.
	relay := fakeRelay(t, 41000)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			handle := tunnelStart(kindWireGuard, 7, []byte(wgFixture), 0)
			for range 20 {
				tunnelStatusGet(handle)
				tunnelPathChanged(handle, 0, false)
				stealthPathChanged(relay, uint32(i))
			}
			if i%2 == 0 {
				stopAll()
			} else {
				tunnelStop(handle)
			}
		})
	}
	wg.Wait()
	stopAll()
	engine.Lock()
	defer engine.Unlock()
	if engine.tunnel != nil || engine.stealth != nil || engine.tunnelStarting || engine.tunnelStopping || engine.stealthStarting {
		t.Fatal("the engine state leaked")
	}
}

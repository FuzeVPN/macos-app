// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"encoding/json/v2"
	"math"
	"net/netip"
	"os"
	"regexp"
	"runtime"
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
	index := loopbackIndex(t)
	opened := useTestDevices(t, index, func(context.Context) bool { return true })
	logs := recordLogs(t)

	profile := []byte(awgFixture)
	first := tunnelStart(kindAmneziaWG, 7, profile)
	if first < 0 {
		t.Fatalf("start failed: %d", first)
	}
	device := <-opened
	if strings.Trim(string(profile), "\x00") != "" {
		t.Fatal("the profile buffer was not cleared")
	}
	if code := tunnelStart(kindWireGuard, 7, []byte(wgFixture)); code != codeBusy {
		t.Fatalf("a second tunnel started: %d", code)
	}
	eventually(t, "the tunnel check", func() bool {
		status, code := tunnelStatusGet(first)
		return code == codeOK && status.probePassed == 1 && status.stoppedCode == 0
	})
	if !logs.has(logProbePassed) {
		t.Fatal("probe_passed was not logged")
	}
	if tunnelSolicit(first) != codeOK || tunnelPathChanged(first) != codeOK {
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
	if tunnelSolicit(first) != codeUnknownHandle || tunnelPathChanged(first) != codeUnknownHandle {
		t.Fatal("a stopped handle is still known")
	}

	second := tunnelStart(kindWireGuard, 7, []byte(wgFixture))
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
	opened := useTestDevices(t, loopbackIndex(t), func(context.Context) bool { return false })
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
		if code := tunnelStart(tc.kind, 7, []byte(tc.profile)); code != codeInvalidConfig {
			t.Fatalf("invalid profile returned %d", code)
		}
		if codes := logs.all(); len(codes) != 1 || codes[0] != tc.code {
			t.Fatalf("invalid profile logged %v", codes)
		}
	}
	logs.reset()
	if code := tunnelStart(kindWireGuard, -1, []byte(wgFixture)); code != codeTun || !logs.has(logTunOpenFailed) {
		t.Fatalf("a bad descriptor returned %d", code)
	}
	if len(opened) != 0 {
		t.Fatal("a device was opened for an invalid start")
	}
	// A failed start does not consume a handle.
	engine.Lock()
	next := engine.nextHandle
	engine.Unlock()
	handle := tunnelStart(kindWireGuard, 7, []byte(wgFixture))
	if handle != next {
		t.Fatalf("expected handle %d, got %d", next, handle)
	}
}

// The utun fails under a running device: the device closes itself and the
// status reports engine_stopped with the last counters.
func TestTunnelReportsSelfStop(t *testing.T) {
	opened := useTestDevices(t, loopbackIndex(t), func(ctx context.Context) bool {
		<-ctx.Done()
		return false
	})
	logs := recordLogs(t)
	handle := tunnelStart(kindAmneziaWG, 7, []byte(awgFixture))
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
	if tunnelSolicit(handle) != codeOK || tunnelPathChanged(handle) != codeOK {
		t.Fatal("a stopped tunnel must keep its handle until fuze_tunnel_stop")
	}
	if code := tunnelStart(kindAmneziaWG, 7, []byte(awgFixture)); code != codeBusy {
		t.Fatal("a self-stopped tunnel must still be stopped by the caller")
	}
	tunnelStop(handle)
}

// fuze_stop_all overtakes a start in progress: the start stops what it
// opened and reports engine_stopped. A concurrent start is busy meanwhile.
func TestStopAllOvertakesAStart(t *testing.T) {
	opened := useTestDevices(t, loopbackIndex(t), func(context.Context) bool { return false })
	inner := openTunnelDevice
	entered, release := make(chan struct{}), make(chan struct{})
	openTunnelDevice = func(fd int32) (tun.Device, uint32, error) {
		close(entered)
		<-release
		return inner(fd)
	}
	result := make(chan int32, 1)
	go func() { result <- tunnelStart(kindWireGuard, 7, []byte(wgFixture)) }()
	<-entered
	if code := tunnelStart(kindAmneziaWG, 7, []byte(awgFixture)); code != codeBusy {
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

func TestHandleCounterExhaustion(t *testing.T) {
	useTestDevices(t, loopbackIndex(t), func(context.Context) bool { return false })
	engine.Lock()
	saved := engine.nextHandle
	engine.nextHandle = math.MaxInt32 - 1
	engine.Unlock()
	t.Cleanup(func() {
		engine.Lock()
		engine.nextHandle = saved
		engine.Unlock()
	})
	last := tunnelStart(kindWireGuard, 7, []byte(wgFixture))
	if last != math.MaxInt32-1 {
		t.Fatalf("unexpected handle %d", last)
	}
	tunnelStop(last)
	if code := tunnelStart(kindWireGuard, 7, []byte(wgFixture)); code != codeExhausted {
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
	useTestDevices(t, loopbackIndex(t), func(context.Context) bool { return false })
	logs := recordLogs(t)
	behindRelay := func(port string) []byte {
		return []byte(strings.Replace(wgFixture, "198.51.100.7:51820", "127.0.0.1:"+port, 1))
	}
	if code := tunnelStart(kindWireGuard, 7, behindRelay("41000")); code != codeInvalidConfig ||
		!logs.has(logWGInvalidConfig) {
		t.Fatal("a loopback endpoint was accepted without a relay")
	}
	relay := fakeRelay(t, 41000)
	if stealthAlive(relay) != 1 {
		t.Fatal("the relay is not alive")
	}
	if handle, _ := stealthStart([]byte(stealthFixture), 0); handle != codeBusy {
		t.Fatal("a second relay started")
	}
	if code := tunnelStart(kindWireGuard, 7, behindRelay("41001")); code != codeInvalidConfig {
		t.Fatal("a loopback endpoint other than the relay was accepted")
	}
	handle := tunnelStart(kindWireGuard, 7, behindRelay("41000"))
	if handle < 0 {
		t.Fatalf("the relay endpoint was refused: %d", handle)
	}
	tunnelStop(handle)
	stealthStop(relay)
	if stealthAlive(relay) != codeUnknownHandle {
		t.Fatal("a stopped relay is still known")
	}
	if code := tunnelStart(kindWireGuard, 7, behindRelay("41000")); code != codeInvalidConfig {
		t.Fatal("the endpoint of a stopped relay was accepted")
	}
	stealthStop(relay)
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
		`(?m)^go 1\.27\.4\r?$`,
		`(?m)^\tgithub\.com/amnezia-vpn/amneziawg-go/v3 v` + regexp.QuoteMeta(info.AmneziaWG) + `\r?$`,
		`(?m)^\tgithub\.com/xtls/xray-core v1\.260327\.1-0\.20261109052709-676eaf66f8f0\r?$`,
	} {
		if !regexp.MustCompile(pin).Match(mod) {
			t.Fatalf("go.mod does not pin %s", pin)
		}
	}
}

func TestConcurrentCallsAreSafe(t *testing.T) {
	useTestDevices(t, loopbackIndex(t), func(context.Context) bool { return false })
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			handle := tunnelStart(kindWireGuard, 7, []byte(wgFixture))
			for range 20 {
				tunnelStatusGet(handle)
				tunnelPathChanged(handle)
				stealthAlive(int32(i))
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
	if engine.tunnel != nil || engine.tunnelStarting || engine.stealthStarting {
		t.Fatal("the engine state leaked")
	}
}

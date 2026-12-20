// SPDX-License-Identifier: MPL-2.0

//go:build darwin

package main

import (
	"bytes"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"golang.org/x/sys/unix"
)

// fileTUN reads datagrams from a pollable file, as the darwin utun device
// does, without the 4-byte family header. It does not interrupt its reads
// itself: tapTUN falls back to fileInterrupter.
type fileTUN struct {
	file   *os.File
	events chan tun.Event
}

func (d *fileTUN) File() *os.File { return d.file }

func (d *fileTUN) Read(buffers [][]byte, sizes []int, offset int) (int, error) {
	n, err := d.file.Read(buffers[0][offset:])
	if n <= 0 {
		return 0, err
	}
	sizes[0] = n
	return 1, nil
}

func (d *fileTUN) Write(buffers [][]byte, offset int) (int, error) {
	for index, buffer := range buffers {
		if _, err := d.file.Write(buffer[offset:]); err != nil {
			return index, err
		}
	}
	return len(buffers), nil
}

func (d *fileTUN) MTU() (int, error)        { return 1420, nil }
func (d *fileTUN) Name() (string, error)    { return "utun-test", nil }
func (d *fileTUN) Events() <-chan tun.Event { return d.events }
func (d *fileTUN) Close() error             { return d.file.Close() }
func (d *fileTUN) BatchSize() int           { return 1 }

// newFileTUN returns the device over one end of a non-blocking datagram
// socket pair (pollable, like the utun duplicate of openUtun) and the
// descriptor of the other end.
func newFileTUN(t *testing.T) (*fileTUN, int) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, fd := range fds {
		if err := unix.SetNonblock(fd, true); err != nil {
			t.Fatal(err)
		}
	}
	device := &fileTUN{file: os.NewFile(uintptr(fds[0]), "utun-test"), events: make(chan tun.Event)}
	t.Cleanup(func() {
		device.Close()
		unix.Close(fds[1])
	})
	return device, fds[1]
}

type fileRead struct {
	packet []byte
	err    error
}

func readOnce(tapped *tapTUN) <-chan fileRead {
	done := make(chan fileRead, 1)
	go func() {
		buffers, sizes := [][]byte{make([]byte, 1500)}, []int{0}
		count, err := tapped.Read(buffers, sizes, tapReadOffset)
		if count != 1 {
			done <- fileRead{err: err}
			return
		}
		done <- fileRead{packet: bytes.Clone(buffers[0][tapReadOffset : tapReadOffset+sizes[0]]), err: err}
	}()
	return done
}

func waitRead(t *testing.T, done <-chan fileRead) fileRead {
	t.Helper()
	select {
	case got := <-done:
		return got
	case <-time.After(2 * time.Second):
		t.Fatal("the read did not return")
	}
	return fileRead{}
}

func TestFileInterrupterWakesAnIdleRead(t *testing.T) {
	device, peer := newFileTUN(t)
	tapped := newTapTUN(device)
	if _, ok := tapped.interrupt.(fileInterrupter); !ok {
		t.Fatal("the file is not used to wake the read")
	}
	idle := readOnce(tapped)
	select {
	case got := <-idle:
		t.Fatalf("an idle read returned %+v", got)
	case <-time.After(50 * time.Millisecond):
	}
	exchanged := make(chan error, 1)
	go func() {
		_, err := tapped.tap.exchange(t.Context(), tapLocal, tapResolver, dnsQuery(0x4444))
		exchanged <- err
	}()
	question := waitRead(t, idle)
	if question.err != nil {
		t.Fatalf("the interruption escaped: %v", question.err)
	}
	if _, _, payload, ok := parseUDPPacket(question.packet); !ok || !bytes.Equal(payload, dnsQuery(0x4444)) {
		t.Fatal("the read returned something else than the question")
	}

	// The deadline was cleared: a plain read of the file waits for data.
	plain := make(chan error, 1)
	go func() {
		buffer := make([]byte, 64)
		_, err := device.file.Read(buffer)
		plain <- err
	}()
	time.Sleep(50 * time.Millisecond)
	if _, err := unix.Write(peer, []byte{0x45, 0, 0, 20}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-plain:
		if err != nil {
			t.Fatalf("the read deadline was left set: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the plain read did not return")
	}

	if _, err := tapped.Write([][]byte{append(make([]byte, tapReadOffset), answerFrom(t, question.packet, nil)...)},
		tapReadOffset); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-exchanged:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the reply did not reach the question")
	}
	if n, err := unix.Read(peer, make([]byte, 1500)); n > 0 || !errors.Is(err, unix.EAGAIN) {
		t.Fatal("the reply reached the utun")
	}
}

// A system datagram that arrives together with a wake is still read: the
// poller reports the expired deadline before it reads, and the next read
// takes the datagram.
func TestFileInterrupterKeepsARacingDatagram(t *testing.T) {
	device, peer := newFileTUN(t)
	tapped := newTapTUN(device)
	system := []byte{0x45, 0, 0, 20, 1, 2, 3, 4}
	if _, err := unix.Write(peer, system); err != nil {
		t.Fatal(err)
	}
	if err := tapped.interrupt.interruptRead(); err != nil {
		t.Fatal(err)
	}
	got := waitRead(t, readOnce(tapped))
	if got.err != nil || !bytes.Equal(got.packet, system) {
		t.Fatalf("the racing datagram was lost: %+v", got)
	}

	// A question queued while a datagram waits is served first, then the
	// datagram.
	if _, err := unix.Write(peer, system); err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = tapped.tap.exchange(t.Context(), tapLocal, tapResolver, dnsQuery(0x5555)) }()
	// queued, not pending: pending is set first, and a read that sees no
	// queued question takes the datagram.
	eventually(t, "a queued question", func() bool { return tapped.tap.queued.Load() == 1 })
	first := waitRead(t, readOnce(tapped))
	if _, _, payload, ok := parseUDPPacket(first.packet); first.err != nil || !ok || !bytes.Equal(payload, dnsQuery(0x5555)) {
		t.Fatalf("the question was not served first: %+v", first)
	}
	second := waitRead(t, readOnce(tapped))
	if second.err != nil || !bytes.Equal(second.packet, system) {
		t.Fatalf("the datagram was lost: %+v", second)
	}
}

// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package fakeyk

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"filippo.io/yubikey-agent/internal/piv"
)

// TestNotModeled verifies that unmodeled commands fail with ErrNotModeled
// rather than returning a fabricated response.
func TestNotModeled(t *testing.T) {
	for _, fw := range Firmwares() {
		card := New(fw, 1)
		backend := NewBackend(card)
		readers, _ := backend.Readers()
		conn, err := backend.Connect(readers[0], piv.Exclusive)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Transmit([]byte{0x00, insSelect, 0x04, 0x00, 0x05, 0xa0, 0x00, 0x00, 0x03, 0x08}); err != nil {
			t.Fatal(err)
		}
		for _, cmd := range [][]byte{
			{0x00, 0xf6, 0xff, 0x9a, 0x00},            // MOVE KEY
			{0x00, 0xfe, 0x11, 0x9a, 0x00},            // IMPORT KEY
			{0x00, insReset, 0x00, 0x00, 0x00},        // RESET while PIN/PUK not blocked
			{0x00, insGetResponse, 0x00, 0x00, 0x00},  // GET RESPONSE with no pending data
			{0x00, insVerify, 0x00, 0x96, 0x02, 3, 0}, // biometric VERIFY
			{0x80, insGetVersion, 0x00, 0x00, 0x00},   // unsupported CLA
			{0x00, insSelect, 0x04, 0x00, 0x02, 1, 2}, // unmodeled AID
		} {
			if resp, err := conn.Transmit(cmd); !errors.Is(err, ErrNotModeled) {
				t.Errorf("firmware %v: % x: got % x, %v, want ErrNotModeled", fw, cmd, resp, err)
			}
		}
	}
}

// TestCrash verifies the modeled YubiKey 4 crash bug (see ErrCrashed).
// Hardware tests intentionally avoid triggering this on physical keys.
func TestCrash(t *testing.T) {
	for _, fw := range Firmwares() {
		card := New(fw, 1)
		backend := NewBackend(card)
		readers, _ := backend.Readers()
		var conn piv.Conn
		connect := func() {
			t.Helper()
			var err error
			if conn, err = backend.Connect(readers[0], piv.Exclusive); err != nil {
				t.Fatal(err)
			}
			if _, err := conn.Transmit([]byte{0x00, insSelect, 0x04, 0x00, 0x05, 0xa0, 0x00, 0x00, 0x03, 0x08}); err != nil {
				t.Fatal(err)
			}
			card.managementAuth = true
		}
		put := func(id byte, n int) ([]byte, error) {
			data := append([]byte{0x5c, 0x03, 0x5f, 0xc1, id}, encodeTLV(0x53, make([]byte, n))...)
			for len(data) > 0xff {
				resp, err := conn.Transmit(append([]byte{0x10, insPutData, 0x3f, 0xff, 0xff}, data[:0xff]...))
				if err != nil || !bytes.Equal(resp, []byte{0x90, 0x00}) {
					return resp, err
				}
				data = data[0xff:]
			}
			return conn.Transmit(append([]byte{0x00, insPutData, 0x3f, 0xff, byte(len(data))}, data...))
		}
		ok := func(what string, resp []byte, err error) {
			t.Helper()
			if err != nil || !bytes.Equal(resp, []byte{0x90, 0x00}) {
				t.Errorf("firmware %v: %s: got % x, %v", fw, what, resp, err)
			}
		}
		// size returns the length of the object's value, or -1 if not found.
		size := func(id byte) int {
			t.Helper()
			resp, err := conn.Transmit([]byte{0x00, insGetData, 0x3f, 0xff, 0x05, 0x5c, 0x03, 0x5f, 0xc1, id})
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(resp, []byte{0x6a, 0x82}) {
				return -1
			}
			var data []byte
			for len(resp) >= 2 && resp[len(resp)-2] == 0x61 {
				data = append(data, resp[:len(resp)-2]...)
				if resp, err = conn.Transmit([]byte{0x00, insGetResponse, 0x00, 0x00, 0x00}); err != nil {
					t.Fatal(err)
				}
			}
			objs, err := parseTLVs(append(data, resp[:len(resp)-2]...))
			if err != nil || len(objs) != 1 {
				t.Fatalf("firmware %v: object %02x: % x, %v", fw, id, resp, err)
			}
			return len(objs[0].value)
		}

		// Operations known not to crash real hardware.
		connect()
		resp, err := put(0x0d, 100)
		ok("a small object", resp, err)
		resp, err = put(0x0e, 2805)
		ok("an object of 2805 bytes", resp, err)
		resp, err = put(0x0d, 200)
		ok("changing an object before one of 2805 bytes", resp, err)
		resp, err = put(0x0f, 2806)
		ok("an object of 2806 bytes", resp, err)
		resp, err = put(0x0f, 3063)
		ok("changing the object written last", resp, err)
		resp, err = put(0x10, 100)
		ok("a small object after the large one", resp, err)
		resp, err = put(0x10, 150)
		ok("changing an object after the large one", resp, err)
		resp, err = put(0x0f, 3000)
		ok("changing the large object", resp, err)
		if len(card.Crashes()) != 0 {
			t.Fatalf("firmware %v: crashed: %v", fw, card.Crashes())
		}

		// Object 0x0f (3000 bytes) was written last, so modifying 0x10 crashes
		// firmwares with the fragileObject bug.
		resp, err = put(0x10, 300)
		if fw.fragileObject == 0 {
			ok("changing an object before a large one", resp, err)
			resp, err = put(0x0d, 0)
			ok("deleting an object before a large one", resp, err)
			if len(card.Crashes()) != 0 {
				t.Errorf("firmware %v: crashed: %v", fw, card.Crashes())
			}
			continue
		}
		if !errors.Is(err, ErrCrashed) {
			t.Fatalf("firmware %v: changing an object before a large one: got % x, %v, want ErrCrashed", fw, resp, err)
		}
		if len(card.Crashes()) != 1 {
			t.Errorf("firmware %v: Crashes() = %v", fw, card.Crashes())
		}
		// The crashed connection must reject all further operations.
		if _, err := conn.Transmit([]byte{0x00, insGetVersion, 0x00, 0x00, 0x00}); !errors.Is(err, ErrCrashed) {
			t.Errorf("firmware %v: a command after the crash: %v", fw, err)
		}
		if err := conn.Begin(); !errors.Is(err, ErrCrashed) {
			t.Errorf("firmware %v: a transaction after the crash: %v", fw, err)
		}
		if err := conn.Close(piv.LeaveCard); err != nil {
			t.Fatal(err)
		}

		// On a new connection, session state is cleared and the target object
		// (0x10) is gone, while all other objects remain intact.
		if conn, err = backend.Connect(readers[0], piv.Exclusive); err != nil {
			t.Fatal(err)
		}
		if resp, err := conn.Transmit([]byte{0x00, insVerify, 0x00, 0x80, 0x00}); err != nil || !bytes.Equal(resp, []byte{0x6d, 0x00}) {
			t.Errorf("firmware %v: a PIV command before SELECT: % x, %v", fw, resp, err)
		}
		conn.Close(piv.LeaveCard)
		connect()
		card.managementAuth = false
		if resp, err := put(0x11, 1); err != nil || !bytes.Equal(resp, []byte{0x69, 0x82}) {
			t.Errorf("firmware %v: PUT DATA without the management key: % x, %v", fw, resp, err)
		}
		card.managementAuth = true
		for id, want := range map[byte]int{0x0d: 200, 0x0e: 2805, 0x0f: 3000, 0x10: -1} {
			if got := size(id); got != want {
				t.Errorf("firmware %v: object %02x has %d bytes after the crash, want %d", fw, id, got, want)
			}
		}

		// Writing new objects still works, but modifying or deleting any
		// existing object crashes again and deletes it until PIV is reset—even
		// the large object itself (0x0f) or an object written after it (0x10).
		resp, err = put(0x10, 300)
		ok("writing the lost object again", resp, err)
		resp, err = put(0x12, 0)
		ok("deleting an object that is not there", resp, err)
		for i, id := range []byte{0x0d, 0x0f, 0x10} {
			n := 50
			if i == 1 {
				n = 0
			}
			if resp, err := put(id, n); !errors.Is(err, ErrCrashed) {
				t.Errorf("firmware %v: changing object %02x after the crash: got % x, %v, want ErrCrashed", fw, id, resp, err)
			}
			conn.Close(piv.LeaveCard)
			connect()
			if got := size(id); got != -1 {
				t.Errorf("firmware %v: object %02x has %d bytes after it crashed the card, want none", fw, id, got)
			}
		}
		if got := size(0x0e); got != 2805 {
			t.Errorf("firmware %v: object 0e has %d bytes after the crashes, want 2805", fw, got)
		}
		if len(card.Crashes()) != 4 {
			t.Errorf("firmware %v: Crashes() = %v", fw, card.Crashes())
		}

		// A PIV reset clears the post-crash state.
		conn.Close(piv.LeaveCard)
		card.resetPIV()
		connect()
		resp, err = put(0x0d, 100)
		ok("an object after the reset", resp, err)
		resp, err = put(0x0d, 200)
		ok("changing it", resp, err)
		resp, err = put(0x0e, 3063)
		ok("a large object", resp, err)
		if _, err = put(0x0d, 0); !errors.Is(err, ErrCrashed) {
			t.Errorf("firmware %v: deleting an object before a large one: got %v, want ErrCrashed", fw, err)
		}
		if len(card.Crashes()) != 5 {
			t.Errorf("firmware %v: Crashes() = %v", fw, card.Crashes())
		}
	}
}

// TestNewTest verifies that NewTest fails the test if the card crashes.
func TestNewTest(t *testing.T) {
	rec := &recordTB{}
	card := NewTest(rec, Firmware437, 1)
	for _, f := range rec.cleanups {
		f()
	}
	if len(rec.errors) != 0 {
		t.Errorf("errors with no crash: %v", rec.errors)
	}
	card.crash("a test")
	for _, f := range rec.cleanups {
		f()
	}
	if len(rec.errors) != 1 || !strings.Contains(rec.errors[0], "a test") {
		t.Errorf("errors after a crash: %v", rec.errors)
	}
}

type recordTB struct {
	cleanups []func()
	errors   []string
}

func (r *recordTB) Helper()          {}
func (r *recordTB) Cleanup(f func()) { r.cleanups = append(r.cleanups, f) }
func (r *recordTB) Errorf(format string, args ...any) {
	r.errors = append(r.errors, fmt.Sprintf(format, args...))
}

// TestUnplug verifies that unplugging hides the reader, invalidates open
// connections, and clears PIN verification upon reinsertion.
func TestUnplug(t *testing.T) {
	for _, fw := range Firmwares() {
		card := New(fw, 1)
		client := piv.Client{Backend: NewBackend(card)}
		open := func() *piv.YubiKey {
			t.Helper()
			readers, err := client.Cards()
			if err != nil || len(readers) != 1 {
				t.Fatalf("firmware %v: Cards() = %v, %v, want one reader", fw, readers, err)
			}
			yk, err := client.Open(readers[0])
			if err != nil {
				t.Fatalf("firmware %v: %v", fw, err)
			}
			return yk
		}
		verified := func(yk *piv.YubiKey) bool {
			t.Helper()
			// Retries fails while the PIN is verified.
			_, err := yk.Retries()
			return err != nil
		}

		yk := open()
		if err := yk.VerifyPIN(piv.DefaultPIN); err != nil {
			t.Fatal(err)
		}
		if !verified(yk) {
			t.Fatalf("firmware %v: the PIN is not verified after VerifyPIN", fw)
		}
		card.Unplug()
		if err := yk.Ping(); err == nil {
			t.Errorf("firmware %v: a connection to an unplugged card works", fw)
		}
		if readers, err := client.Cards(); err != nil || len(readers) != 0 {
			t.Errorf("firmware %v: Cards() = %v, %v with the card unplugged", fw, readers, err)
		}
		card.Plug()
		if err := yk.Ping(); err == nil {
			t.Errorf("firmware %v: a connection from before the card was unplugged works", fw)
		}
		// The stale connection must not block new connections after reinsertion.
		yk2 := open()
		if verified(yk2) {
			t.Errorf("firmware %v: the PIN is verified after the card was unplugged", fw)
		}
		yk.Close()
		if err := yk2.Ping(); err != nil {
			t.Errorf("firmware %v: closing the old connection broke the new one: %v", fw, err)
		}
		yk2.Close()
	}
}

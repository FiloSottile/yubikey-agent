// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file or at
// https://developers.google.com/open-source/licenses/bsd

package main

import (
	"bytes"
	"crypto/ed25519"
	"debug/buildinfo"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/yubikey-agent/internal/fakeyk"
	"filippo.io/yubikey-agent/internal/piv"
	"filippo.io/yubikey-agent/internal/pivhybrid"
	"filippo.io/yubikey-agent/internal/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func TestVersion(t *testing.T) {
	for _, version := range []string{"", "v1.2.3-packaged"} {
		bin := filepath.Join(t.TempDir(), "yubikey-agent")
		args := []string{"build", "-o", bin}
		if version != "" {
			args = append(args, "-ldflags", "-X main.Version="+version)
		}
		if out, err := exec.Command("go", args...).CombinedOutput(); err != nil {
			t.Fatalf("go build: %v\n%s", err, out)
		}
		if version == "" {
			info, err := buildinfo.ReadFile(bin)
			if err != nil {
				t.Fatal(err)
			}
			version = info.Main.Version
		}
		var stderr bytes.Buffer
		cmd := exec.Command(bin, "-version")
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil || string(out) != version+"\n" || stderr.Len() != 0 {
			t.Errorf("-version: stdout %q, stderr %q, err %v; want %q on stdout only and success", out, stderr.String(), err, version+"\n")
		}
	}
}

// otherKey generates a random SSH public key not present on any YubiKey.
func otherKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// sameKeys reports whether the agent lists exactly the given keys, regardless
// of order (key ordering is tested by TestHybridKeys and TestMakeKey).
func sameKeys(listed []*agent.Key, keys []ssh.PublicKey) bool {
	var a, b []string
	for _, l := range listed {
		a = append(a, string(l.Marshal()))
	}
	for _, k := range keys {
		b = append(b, string(k.Marshal()))
	}
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

// TestList verifies that the agent lists the public keys created by setup with
// the YubiKey's serial number in each key comment.
func TestList(t *testing.T) { eachFirmware(t, testList) }

func testList(t *testing.T, e *env) {
	keys := e.setup("hunter22")
	listed := e.keys()
	if !sameKeys(listed, keys) {
		t.Errorf("the agent lists %v, and setup printed %v", listed, keys)
	}
	for _, k := range listed {
		if !strings.Contains(k.Comment, fmt.Sprintf("#%d", e.serial)) {
			t.Errorf("the comment %q doesn't have the serial number of the YubiKey", k.Comment)
		}
	}
}

// TestListNotSetUp verifies that List returns an empty list (not an error) for
// an unconfigured or freshly reset YubiKey, since some SSH clients abort
// authentication if an agent fails to list keys.
func TestListNotSetUp(t *testing.T) { eachFirmware(t, testListNotSetUp) }

func testListNotSetUp(t *testing.T, e *env) {
	if keys := e.keys(); len(keys) != 0 {
		t.Errorf("the agent lists %d keys, want none", len(keys))
	}
	e.agent.Close()

	// A freshly reset YubiKey should also list no keys.
	e.setup("hunter22")
	if err := e.runReset("delete"); err != nil {
		t.Fatalf("reset: %v", err)
	}
	if keys := e.keys(); len(keys) != 0 {
		t.Errorf("after a reset the agent lists %d keys, want none", len(keys))
	}
}

// TestListNoCertificate verifies that List returns an empty list when slot 9a
// contains a key without a certificate.
func TestListNoCertificate(t *testing.T) { eachFirmware(t, testListNoCertificate) }

func testListNoCertificate(t *testing.T, e *env) {
	e.otherProgramKey()
	if keys := e.keys(); len(keys) != 0 {
		t.Errorf("the agent lists %d keys, want none", len(keys))
	}
}

// TestLogNoKey verifies that List logs -setup guidance for an empty slot 9a,
// but avoids suggesting -setup when slot 9a holds a key without a certificate.
func TestLogNoKey(t *testing.T) { eachFirmware(t, testLogNoKey) }

func testLogNoKey(t *testing.T, e *env) {
	e.keys()
	if logged := e.logged(); !strings.Contains(logged, "-setup") {
		t.Errorf("the log doesn't point an unconfigured YubiKey to -setup:\n%s", logged)
	}
	e.agent.Close()

	e.otherProgramKey()
	before := len(e.logged())
	e.keys()
	logged := e.logged()[before:]
	if !strings.Contains(logged, "no certificate") {
		t.Errorf("the log doesn't say that the key has no certificate:\n%s", logged)
	}
	// Firmware < 5.3 lacks GET METADATA and cannot distinguish an empty slot.
	if e.metadata() && strings.Contains(logged, "-setup") {
		t.Errorf("the log points a YubiKey that has a key to -setup:\n%s", logged)
	}
}

// TestListNoYubiKey verifies that List returns an empty list (not an error)
// when no YubiKey is plugged in.
func TestListNoYubiKey(t *testing.T) {
	eachFirmware(t, func(t *testing.T, e *env) {
		e.setup("hunter22")
		e.card.Unplug()
		if keys := e.keys(); len(keys) != 0 {
			t.Errorf("the agent lists %d keys, want none", len(keys))
		}
	})
}

// brokenBackend simulates an unavailable PC/SC service.
type brokenBackend struct{ piv.Backend }

func (brokenBackend) Readers() ([]string, error) {
	return nil, errors.New("the smart card service is not running")
}

// TestListBroken verifies that List returns an error when PC/SC fails rather
// than silently returning an empty list.
func TestListBroken(t *testing.T) { eachFirmware(t, testListBroken) }

func testListBroken(t *testing.T, e *env) {
	e.agent.client.Backend = brokenBackend{}
	if keys, err := e.connect().List(); err == nil {
		t.Errorf("the agent lists %d keys, want a failure", len(keys))
	}
}

// TestSign verifies that signing prompts for the PIN once, requires a touch
// per signature once the previous touch has run out, and rejects unknown keys without requesting a touch.
func TestSign(t *testing.T) { eachFirmware(t, testSign) }

func testSign(t *testing.T, e *env) {
	key := e.setup("hunter22")[0]
	for i := 1; i <= 3; i++ {
		if err := e.sign(key); err != nil {
			t.Fatalf("signature %d: %v", i, err)
		}
		if got := e.prompts(); !slices.Equal(got, []int{3}) {
			t.Errorf("after signature %d, the PIN prompts were %v, want one with 3 tries left", i, got)
		}
		if got := e.touches(); got != i*e.touchesPerSignature() {
			t.Errorf("after signature %d, the YubiKey was touched %d times", i, got)
		}
	}
	if err := e.sign(otherKey(t)); err == nil {
		t.Error("the agent signed with a key that is not on the YubiKey")
	}
	if got := e.touches(); got != 3*e.touchesPerSignature() {
		t.Errorf("a request for another key took a touch")
	}
	if got := e.notifications(); len(got) != 0 {
		t.Errorf("the user got notifications for signatures that didn't wait: %q", got)
	}
}

// TestSignNoYubiKey verifies that signing fails while the YubiKey is unplugged
// and recovers once it is plugged back in.
func TestSignNoYubiKey(t *testing.T) {
	eachFirmware(t, func(t *testing.T, e *env) {
		key := e.setup("hunter22")[0]
		e.card.Unplug()
		if err := e.sign(key); err == nil {
			t.Error("the agent signed with no YubiKey connected")
		}
		e.card.Plug()
		if err := e.sign(key); err != nil {
			t.Errorf("after the YubiKey came back: %v", err)
		}
	})
}

// TestLogin verifies end-to-end SSH authentication against a test server using
// the agent.
func TestLogin(t *testing.T) { eachFirmware(t, testLogin) }

func testLogin(t *testing.T, e *env) {
	keys := e.setup("hunter22")
	if err := e.login(otherKey(t)); err == nil {
		t.Error("the client logged in to a server that doesn't know the key")
	}
	if got := e.touches(); got != 0 {
		t.Errorf("the YubiKey was touched %d times for a server that doesn't know the key", got)
	}
	if err := e.login(loginKey(keys)); err != nil {
		t.Fatalf("login: %v", err)
	}
	if got := e.touches(); got != e.touchesPerSignature() {
		t.Errorf("the YubiKey was touched %d times for one login", got)
	}
}

// TestWrongPIN verifies that entering a wrong PIN decrements the reported
// retry count and that a subsequent valid PIN succeeds.
func TestWrongPIN(t *testing.T) { eachFirmware(t, testWrongPIN) }

func testWrongPIN(t *testing.T, e *env) {
	key := e.setup("hunter22")[0]
	e.answer("hunter33")
	// Allow either retrying within the same Sign call or failing and
	// succeeding on the next Sign call.
	if err := e.sign(key); err != nil {
		t.Logf("signature with a wrong PIN: %v", err)
		if err := e.sign(key); err != nil {
			t.Fatalf("signature after a wrong PIN: %v", err)
		}
	}
	if got := e.prompts(); !slices.Equal(got, []int{3, 2}) {
		t.Errorf("the PIN prompts had %v tries left, want 3 and then 2", got)
	}
}

// TestRetryPIN verifies that wrong PINs are retried within the same Sign call,
// indicating the failure and remaining tries without requesting a touch.
func TestRetryPIN(t *testing.T) { eachFirmware(t, testRetryPIN) }

func testRetryPIN(t *testing.T, e *env) {
	key := e.setup("hunter22")[0]
	e.answer("hunter33", "hunter44")
	if err := e.sign(key); err != nil {
		t.Fatalf("signature with two wrong PINs and then the right one: %v", err)
	}
	if got := e.prompts(); !slices.Equal(got, []int{3, 2, 1}) {
		t.Errorf("the PIN prompts had %v tries left, want 3, 2 and 1", got)
	}
	if got := e.touches(); got != e.touchesPerSignature() {
		t.Errorf("the YubiKey was touched %d times for one signature", got)
	}
	// Verify retries reset to 3 after the successful PIN entry.
	e.agent.Close()
	if err := e.sign(key); err != nil {
		t.Fatal(err)
	}
	if got := e.prompts(); !slices.Equal(got, []int{3, 2, 1, 3}) {
		t.Errorf("the PIN prompts had %v tries left, want 3 after the right PIN", got)
	}
	if got := e.saidWrong(); !slices.Equal(got, []bool{false, true, true, false}) {
		t.Errorf("the PIN prompts said \"wrong PIN\" %v, want only the two after a wrong PIN", got)
	}
}

// TestSameWrongPIN verifies that repeating a wrong PIN fails immediately
// without consuming another retry on the YubiKey.
func TestSameWrongPIN(t *testing.T) { eachFirmware(t, testSameWrongPIN) }

func testSameWrongPIN(t *testing.T, e *env) {
	key := e.setup("hunter22")[0]
	e.answer("hunter33", "hunter33")
	if err := e.sign(key); err == nil {
		t.Error("the agent signed with a wrong PIN")
	}
	if got := e.touches(); got != 0 {
		t.Errorf("the YubiKey was touched %d times without the PIN", got)
	}
	if got := e.notifications(); len(got) != 1 || !strings.Contains(got[0], "same wrong PIN") {
		t.Errorf("the notifications were %q, want one about the same wrong PIN", got)
	}
	if err := e.sign(key); err != nil {
		t.Fatalf("signature after the same wrong PIN twice: %v", err)
	}
	if got := e.prompts(); !slices.Equal(got, []int{3, 2, 2}) {
		t.Errorf("the PIN prompts had %v tries left, want 3, 2 and 2", got)
	}
}

// TestSavedWrongPIN verifies that a stale keyring PIN only consumes one retry
// across repeated signing requests when the user cancels the retry prompt.
func TestSavedWrongPIN(t *testing.T) { eachFirmware(t, testSavedWrongPIN) }

func testSavedWrongPIN(t *testing.T, e *env) {
	key := e.setup("hunter22")[0]
	e.save("hunter33")
	e.answer(cancel, cancel, cancel)
	for range 3 {
		if err := e.sign(key); err == nil {
			t.Error("the agent signed with a wrong PIN")
		}
	}
	if err := e.sign(key); err != nil {
		t.Fatalf("signature after three with a saved wrong PIN: %v", err)
	}
	if got := e.prompts(); !slices.Equal(got, []int{3, 2, 2, 2, 2}) {
		t.Errorf("the PIN prompts had %v tries left, want 3 and then 2", got)
	}
}

// TestBlockedPIN verifies that a blocked PIN notifies the user and suppresses
// further PIN prompts.
func TestBlockedPIN(t *testing.T) { eachFirmware(t, testBlockedPIN) }

func testBlockedPIN(t *testing.T, e *env) {
	keys := e.setup("hunter22")
	key := keys[0]
	e.answer("hunter31", "hunter32", "hunter33")
	if err := e.sign(key); err == nil {
		t.Error("the agent signed with three wrong PINs")
	}
	if got := e.prompts(); !slices.Equal(got, []int{3, 2, 1}) {
		t.Errorf("the PIN prompts had %v tries left, want 3, 2 and 1", got)
	}
	blocked := func(what string, want int) {
		t.Helper()
		got := e.notifications()
		if len(got) != want || !strings.Contains(got[len(got)-1], "blocked") {
			t.Errorf("%s the notifications were %q, want %d and the last about the blocked PIN", what, got, want)
		}
	}
	blocked("after the third wrong PIN", 1)
	if !strings.Contains(e.logged(), "ykman piv access unblock-pin") {
		t.Errorf("the log doesn't say how to unblock the PIN:\n%s", e.logged())
	}

	if err := e.sign(key); err == nil {
		t.Error("the agent signed with a blocked PIN")
	}
	blocked("for a signature with a blocked PIN", 2)
	if got := e.prompts(); len(got) != 3 {
		t.Errorf("the agent asked for a blocked PIN: prompts %v", got)
	}
	if got := e.touches(); got != 0 {
		t.Errorf("the YubiKey was touched %d times without the PIN", got)
	}
	if listed := e.keys(); !sameKeys(listed, keys) {
		t.Errorf("with a blocked PIN the agent lists %v", listed)
	}
}

// TestCancelPIN verifies that cancelling the PIN prompt fails the signature
// without requesting a touch or consuming a PIN retry.
func TestCancelPIN(t *testing.T) { eachFirmware(t, testCancelPIN) }

func testCancelPIN(t *testing.T, e *env) {
	key := e.setup("hunter22")[0]
	e.answer(cancel)
	if err := e.sign(key); err == nil {
		t.Error("the agent signed without the PIN")
	}
	if got := e.touches(); got != 0 {
		t.Errorf("the YubiKey was touched %d times without the PIN", got)
	}
	if err := e.sign(key); err != nil {
		t.Fatalf("signature after a closed prompt: %v", err)
	}
	if got := e.prompts(); !slices.Equal(got, []int{3, 3}) {
		t.Errorf("the PIN prompts had %v tries left, want 3 both times", got)
	}
}

// TestUntouched verifies that a missed touch fails the signature without
// clearing PIN verification.
func TestUntouched(t *testing.T) {
	eachFirmware(t, func(t *testing.T, e *env) {
		key := e.setup("hunter22")[0]
		if err := e.sign(key); err != nil {
			t.Fatal(err)
		}
		e.card.SetTouch(false)
		if err := e.sign(key); err == nil {
			t.Error("the agent signed without a touch")
		}
		e.card.SetTouch(true)
		if err := e.sign(key); err != nil {
			t.Errorf("signature after one that nobody touched for: %v", err)
		}
		if got := e.prompts(); len(got) != 1 {
			t.Errorf("the user was asked for the PIN %d times, want once", len(got))
		}
	})
}

// TestTouchCached verifies that keys made by setup accept further signatures
// without a touch while the last touch is cached, and need a new one after.
func TestTouchCached(t *testing.T) {
	eachFirmware(t, func(t *testing.T, e *env) {
		key := e.setup("hunter22")[0]
		if err := e.sign(key); err != nil {
			t.Fatal(err)
		}
		e.card.SetTouch(false)
		e.card.Advance(touchCache - time.Second)
		if err := e.signCached(key); err != nil {
			t.Errorf("signature while the touch is cached: %v", err)
		}
		if got := e.touches(); got != 1 {
			t.Errorf("the YubiKey was touched %d times, want once", got)
		}
		if err := e.sign(key); err == nil {
			t.Error("the agent signed without a touch after the cached one ran out")
		}
		e.card.SetTouch(true)
		if err := e.sign(key); err != nil {
			t.Errorf("signature with a new touch: %v", err)
		}
		if got := e.touches(); got != 2 {
			t.Errorf("the YubiKey was touched %d times, want twice", got)
		}
	})
}

// TestReplug verifies that the agent reconnects after the YubiKey is unplugged
// and reinserted, prompting for the PIN again.
func TestReplug(t *testing.T) {
	eachFirmware(t, func(t *testing.T, e *env) {
		keys := e.setup("hunter22")
		if err := e.sign(keys[0]); err != nil {
			t.Fatal(err)
		}
		e.card.Unplug()
		e.card.Plug()
		if listed := e.keys(); !sameKeys(listed, keys) {
			t.Errorf("after the YubiKey came back the agent lists %v, want %v", listed, keys)
		}
		if err := e.sign(keys[0]); err != nil {
			t.Fatalf("signature after the YubiKey came back: %v", err)
		}
		if got := e.prompts(); !slices.Equal(got, []int{3, 3}) {
			t.Errorf("the PIN prompts were %v, want one before and one after", got)
		}
	})
}

// TestReplugStaleHint verifies that signing after an unplug/replug without
// re-listing (e.g. ssh-add -T) does not leak a PC/SC connection through a
// stale a.owners entry.
func TestReplugStaleHint(t *testing.T) {
	eachFirmware(t, func(t *testing.T, e *env) {
		keys := e.setup("hunter22")
		e.keys()
		e.card.Unplug()
		if listed := e.keys(); len(listed) != 0 {
			t.Fatalf("with the YubiKey unplugged the agent lists %v", listed)
		}
		e.card.Plug()
		// Sign an unknown key to populate a.cards with a fresh *card without
		// refreshing a.owners.
		if err := e.sign(otherKey(t)); err == nil {
			t.Fatal("the agent signed with a key that no YubiKey has")
		}
		if err := e.sign(keys[0]); err != nil {
			t.Fatalf("signature after the YubiKey came back: %v", err)
		}
		if err := e.connect().RemoveAll(); err != nil {
			t.Fatal(err)
		}
		// Exclusive open succeeds only if Close released every connection.
		yk, err := openYK(&e.agent.client, piv.Exclusive)
		if err != nil {
			t.Fatalf("after ssh-add -D, another program can't open the YubiKey exclusively: %v", err)
		}
		yk.Close()
	})
}

// TestUnknownKeyMetadata verifies that signing succeeds when slot metadata
// contains an unrecognized origin or touch policy (e.g. from future firmware),
// since the agent only needs the PIN policy. (No-op on firmware < 5.3.0, which
// lacks GET METADATA.)
func TestUnknownKeyMetadata(t *testing.T) { eachFirmware(t, testUnknownKeyMetadata) }

func testUnknownKeyMetadata(t *testing.T, e *env) {
	keys := e.setup("hunter22")
	e.agent.client.Backend = unknownMetadataBackend{e.agent.client.Backend}
	e.signEach(keys)
}

// unknownMetadataBackend rewrites the touch policy and origin in key slot
// GET METADATA responses to unrecognized values (0x7f).
type unknownMetadataBackend struct{ piv.Backend }

func (b unknownMetadataBackend) Connect(reader string, mode piv.ShareMode) (piv.Conn, error) {
	c, err := b.Backend.Connect(reader, mode)
	if err != nil {
		return nil, err
	}
	return unknownMetadataConn{c}, nil
}

type unknownMetadataConn struct{ piv.Conn }

func (c unknownMetadataConn) Transmit(cmd []byte) ([]byte, error) {
	resp, err := c.Conn.Transmit(cmd)
	// Only rewrite GET METADATA (INS 0xf7) for key slots, skipping PIN (0x80),
	// PUK (0x81), and management key (0x9b).
	if err != nil || len(cmd) < 4 || cmd[1] != 0xf7 || slices.Contains([]byte{0x80, 0x81, 0x9b}, cmd[3]) {
		return resp, err
	}
	resp = bytes.Clone(resp)
	// Walk leading single-byte-length TLVs: algorithm (0x01), policy (0x02:
	// [pinPolicy, touchPolicy]), and origin (0x03).
	for i := 0; i+1 < len(resp)-2; i += 2 + int(resp[i+1]) {
		switch tag, n := resp[i], resp[i+1]; {
		case tag == 0x02 && n == 2:
			resp[i+3] = 0x7f
		case tag == 0x03 && n == 1:
			resp[i+2] = 0x7f
		case tag > 0x03 || n >= 0x80:
			return resp, nil
		}
	}
	return resp, nil
}

// staleBackend simulates a PC/SC handle becoming stale: calling expire causes
// all previously opened connections to fail subsequent Transmit calls.
type staleBackend struct {
	piv.Backend
	mu    sync.Mutex
	conns []*staleConn
}

type staleConn struct {
	piv.Conn
	stale atomic.Bool
}

func (b *staleBackend) Connect(reader string, mode piv.ShareMode) (piv.Conn, error) {
	c, err := b.Backend.Connect(reader, mode)
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	sc := &staleConn{Conn: c}
	b.conns = append(b.conns, sc)
	return sc, nil
}

func (b *staleBackend) expire() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, c := range b.conns {
		c.stale.Store(true)
	}
}

func (c *staleConn) Transmit(req []byte) ([]byte, error) {
	if c.stale.Load() {
		return nil, errors.New("the connection is stale")
	}
	return c.Conn.Transmit(req)
}

// TestStaleConnection verifies that the agent reconnects when an existing
// PC/SC connection fails.
func TestStaleConnection(t *testing.T) { eachFirmware(t, testStaleConnection) }

func testStaleConnection(t *testing.T, e *env) {
	keys := e.setup("hunter22")
	b := &staleBackend{Backend: e.agent.client.Backend}
	e.agent.client.Backend = b
	if err := e.sign(keys[0]); err != nil {
		t.Fatal(err)
	}
	b.expire()
	if listed := e.keys(); !sameKeys(listed, keys) {
		t.Errorf("with a stale connection the agent lists %v, want %v", listed, keys)
	}
	b.expire()
	if err := e.sign(keys[0]); err != nil {
		t.Fatalf("signature with a stale connection: %v", err)
	}
}

// TestForget verifies that RemoveAll ("ssh-add -D") clears PIN verification so
// the next signature prompts for the PIN again.
func TestForget(t *testing.T) { eachFirmware(t, testForget) }

func testForget(t *testing.T, e *env) {
	key := e.setup("hunter22")[0]
	if err := e.sign(key); err != nil {
		t.Fatal(err)
	}
	if err := e.connect().RemoveAll(); err != nil {
		t.Fatalf("ssh-add -D: %v", err)
	}
	if err := e.sign(key); err != nil {
		t.Fatalf("signature after ssh-add -D: %v", err)
	}
	if got := e.prompts(); len(got) != 2 {
		t.Errorf("the user was asked for the PIN %d times, want once before and once after", len(got))
	}
}

// TestConcurrent verifies that concurrent clients are handled safely and only
// trigger a single PIN prompt and a single touch.
func TestConcurrent(t *testing.T) { eachFirmware(t, testConcurrent) }

func testConcurrent(t *testing.T, e *env) {
	keys := e.setup("hunter22")
	key := keys[0]
	e.unordered()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if !sameKeys(e.keys(), keys) {
				t.Error("a client got another list of keys")
			}
			if err := e.signCached(key); err != nil {
				t.Errorf("signature: %v", err)
			}
		})
	}
	wg.Wait()
	if got := e.prompts(); len(got) != 1 {
		t.Errorf("the user was asked for the PIN %d times, want once", len(got))
	}
	if got := e.touches(); got != e.touchesPerSignature() {
		t.Errorf("the YubiKey was touched %d times for 8 signatures at once, want %d", got, e.touchesPerSignature())
	}
}

// TestPINPolicy verifies that the agent honors non-default PIN policies
// (no prompts for PINPolicyNever, one prompt per signature for PINPolicyAlways).
func TestPINPolicy(t *testing.T) { eachFirmware(t, testPINPolicy) }

func testPINPolicy(t *testing.T, e *env) {
	if e.pinPolicyNever() {
		key := e.provision(piv.PINPolicyNever, piv.TouchPolicyNever)
		for i := range 2 {
			if err := e.sign(key); err != nil {
				t.Fatalf("PIN policy never, signature %d: %v", i+1, err)
			}
		}
		if got := e.prompts(); len(got) != 0 {
			t.Errorf("PIN policy never: the user was asked for the PIN %d times", len(got))
		}
		e.agent.Close()
	}

	key := e.provision(piv.PINPolicyAlways, piv.TouchPolicyNever)
	for i := range 2 {
		if err := e.sign(key); err != nil {
			t.Fatalf("PIN policy always, signature %d: %v", i+1, err)
		}
	}
	if got := e.prompts(); len(got) != 2 {
		t.Errorf("PIN policy always: the user was asked for the PIN %d times, want once per signature", len(got))
	}
	if got := e.touches(); got != 0 {
		t.Errorf("the YubiKey was touched %d times for keys that need no touch", got)
	}
}

// TestAlwaysPINTries verifies that PINPolicyAlways prompts report remaining
// tries (or -1 when unknown on firmware < 5.3) even when already verified,
// never 0.
func TestAlwaysPINTries(t *testing.T) { eachFirmware(t, testAlwaysPINTries) }

func testAlwaysPINTries(t *testing.T, e *env) {
	key := e.provision(piv.PINPolicyAlways, piv.TouchPolicyNever)
	for i := range 2 {
		if err := e.sign(key); err != nil {
			t.Fatalf("signature %d: %v", i+1, err)
		}
	}
	// The second prompt occurs while the PIN is still verified from the first.
	want := []int{3, 3}
	if !e.metadata() {
		want = []int{3, -1}
	}
	if got := e.prompts(); !slices.Equal(got, want) {
		t.Errorf("the PIN prompts had %v tries left, want %v (-1 is no count)", got, want)
	}
}

func TestHybridKeys(t *testing.T) { eachFirmware(t, testHybridKeys) }

func testHybridKeys(t *testing.T, e *env) {
	type key struct {
		slot string
		key  ssh.PublicKey
	}
	add := func(slot uint32, kind keyKind) key {
		return key{fmt.Sprintf("%02x", slot), e.addKey(slot, kind, piv.PINPolicyOnce)}
	}
	// Provision in out-of-order slots to verify sorting (most compatible first).
	want := []key{add(0x9a, kindP256)}
	p384 := add(0x95, kindP384)
	if e.ed25519() {
		want = append(want, add(0x94, kindEd25519))
	}
	want = append(want, p384)
	if e.ed25519() {
		want = append(want, add(0x83, kindMLDSA44Ed25519))
	}
	if e.mldsa() {
		// Equal-rank keys preserve slot order.
		want = append(want, add(0x85, kindMLDSA44Ed25519Card))
	}
	want = append(want, add(0x84, kindMLDSA87P384))

	keys := e.keys()
	if len(keys) != len(want) {
		t.Fatalf("the agent lists %d keys, want %d", len(keys), len(want))
	}
	for i, k := range keys {
		if k.Format != want[i].key.Type() || !bytes.Equal(k.Blob, want[i].key.Marshal()) {
			t.Errorf("key %d is a %s key, want the %s key of slot %s", i, k.Format, want[i].key.Type(), want[i].slot)
		}
		if comment := fmt.Sprintf("YubiKey #%d PIV Slot %s", e.serial, want[i].slot); k.Comment != comment {
			t.Errorf("key %d has comment %q, want %q", i, k.Comment, comment)
		}
	}
	for _, k := range want {
		touches := e.touches()
		if err := e.sign(k.key); err != nil {
			t.Errorf("signature with the %s key of slot %s: %v", k.key.Type(), k.slot, err)
		}
		if got := e.touches() - touches; got != e.touchesPerSignature() {
			t.Errorf("a signature with the %s key of slot %s took %d touches, want %d", k.key.Type(), k.slot, got, e.touchesPerSignature())
		}
	}
	if got := e.prompts(); len(got) != 1 {
		t.Errorf("the user was asked for the PIN %d times, want once", len(got))
	}

	// Test full SSH login for key types supported by x/crypto/ssh.
	for _, k := range want {
		if k.key.Type() == ssh.KeyAlgoMLDSA87P384 {
			continue
		}
		if err := e.login(k.key); err != nil {
			t.Errorf("login with the %s key of slot %s: %v", k.key.Type(), k.slot, err)
		}
	}
}

func TestHybridPINPolicies(t *testing.T) { eachFirmware(t, testHybridPINPolicies) }

func testHybridPINPolicies(t *testing.T, e *env) {
	kinds := e.hybrids()
	var always, never []ssh.PublicKey
	for i, kind := range kinds {
		always = append(always, e.addKey(0x82+2*uint32(i), kind, piv.PINPolicyAlways))
		if e.pinPolicyNever() {
			never = append(never, e.addKey(0x83+2*uint32(i), kind, piv.PINPolicyNever))
		}
	}
	for i, kind := range kinds {
		prompts := len(e.prompts())
		if e.pinPolicyNever() {
			for n := range 2 {
				if err := e.sign(never[i]); err != nil {
					t.Errorf("%s in the slot: signature %d with PIN policy never: %v", kind.inSlot, n+1, err)
				}
			}
			if got := len(e.prompts()) - prompts; got != 0 {
				t.Errorf("%s in the slot: the user was asked for the PIN %d times for a key with PIN policy never", kind.inSlot, got)
			}
		}
		for n := range 2 {
			if err := e.sign(always[i]); err != nil {
				t.Errorf("%s in the slot: signature %d with PIN policy always: %v", kind.inSlot, n+1, err)
			}
		}
		if got := len(e.prompts()) - prompts; got != 2 {
			t.Errorf("%s in the slot: the user was asked for the PIN %d times for two signatures with PIN policy always", kind.inSlot, got)
		}
	}
}

func TestHybridBroken(t *testing.T) { eachFirmware(t, testHybridBroken) }

func testHybridBroken(t *testing.T, e *env) {
	var good []ssh.PublicKey
	broken := make(map[string]bool)
	for i, kind := range e.hybrids() {
		base := 0x82 + 3*uint32(i)
		yk := e.open()
		e.testCredentials(yk)
		if err := yk.VerifyPIN(testPIN); err != nil {
			t.Fatal(err)
		}
		// Slot base has a hybrid certificate with no stored key; slot
		// base+1 has a stored key that doesn't match its certificate.
		for n := range uint32(2) {
			s := e.retired(base + n)
			pub, err := yk.GenerateKey(testKey, s, piv.Key{
				Algorithm:   kind.alg,
				PINPolicy:   piv.PINPolicyOnce,
				TouchPolicy: keyTouchPolicy,
			})
			if err != nil {
				t.Fatal(err)
			}
			named, err := kind.stored()
			if err != nil {
				t.Fatal(err)
			}
			if n == 1 {
				stored, err := kind.stored()
				if err != nil {
					t.Fatal(err)
				}
				if err := pivhybrid.SetStoredKey(yk, testKey, s, pub, piv.PINPolicyOnce, stored); err != nil {
					t.Fatal(err)
				}
			}
			ext, err := pivhybrid.Extension(named.Public())
			if err != nil {
				t.Fatal(err)
			}
			cert, err := newUnsignedCertificate(pub, ext)
			if err != nil {
				t.Fatal(err)
			}
			if err := yk.SetCertificate(testKey, s, cert); err != nil {
				t.Fatal(err)
			}
			broken[fmt.Sprintf("Slot %02x", base+n)] = true
		}
		yk.CloseWith(piv.ResetCard)
		good = append(good, e.addKey(base+2, kind, piv.PINPolicyOnce))
	}

	listed := 0
	for _, k := range e.keys() {
		if !broken[k.Comment[len(k.Comment)-len("Slot 82"):]] {
			continue
		}
		listed++
		key, err := ssh.ParsePublicKey(k.Blob)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.connect().Sign(key, make([]byte, 32)); err == nil {
			t.Errorf("the agent signed with the broken hybrid key of %s", k.Comment)
		}
	}
	if listed != len(broken) {
		t.Errorf("the agent lists %d of the %d broken keys", listed, len(broken))
	}
	for _, key := range good {
		if err := e.sign(key); err != nil {
			t.Errorf("signature with a good %s key next to broken ones: %v", key.Type(), err)
		}
	}
}

func TestOtherSlots(t *testing.T) { eachFirmware(t, testOtherSlots) }

func testOtherSlots(t *testing.T, e *env) {
	key := e.addKey(0x83, kindP384, piv.PINPolicyOnce)

	yk := e.open()
	e.testCredentials(yk)
	s82, _ := piv.RetiredKeyManagementSlot(0x82)
	pub, err := yk.GenerateKey(testKey, s82, piv.Key{
		Algorithm:   piv.AlgorithmEC256,
		PINPolicy:   piv.PINPolicyOnce,
		TouchPolicy: keyTouchPolicy,
	})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := otherToolCertificate(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := yk.SetCertificate(testKey, s82, cert); err != nil {
		t.Fatal(err)
	}
	// Also verify non-certificate data in a retired slot is ignored.
	s84, _ := piv.RetiredKeyManagementSlot(0x84)
	if err := yk.SetObject(testKey, s84.Object, []byte("not a certificate")); err != nil {
		t.Fatal(err)
	}
	yk.Close()

	keys := e.keys()
	if len(keys) != 1 || !bytes.Equal(keys[0].Blob, key.Marshal()) {
		t.Errorf("the agent lists %d keys, want only its own", len(keys))
	}
	foreign, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.connect().Sign(foreign, make([]byte, 32)); err == nil {
		t.Error("the agent signed with the key of another tool")
	}
}

// TestOtherProgram verifies that another program can share the YubiKey with
// the agent and reuse PIN verification across both connections.
func TestOtherProgram(t *testing.T) { eachFirmware(t, testOtherProgram) }

func testOtherProgram(t *testing.T, e *env) {
	key := e.setup("hunter22")[0]
	e.keys()
	other := e.otherProgram()
	if err := other.Begin(); err != nil {
		t.Fatal(err)
	}
	if _, err := other.Certificate(e.retired(0x82)); err != nil {
		t.Errorf("the other program can't read the certificate: %v", err)
	}
	if err := other.VerifyPIN("hunter22"); err != nil {
		t.Fatal(err)
	}
	if err := other.End(); err != nil {
		t.Fatal(err)
	}

	if err := e.sign(key); err != nil {
		t.Fatalf("signature after the other program verified the PIN: %v", err)
	}
	if got := e.prompts(); len(got) != 0 {
		t.Errorf("the user was asked for the PIN %d times after typing it in the other program", len(got))
	}
	if st, err := other.PINStatus(); err != nil || !st.Verified {
		t.Errorf("after a signature, the other program has PINStatus() = %+v, %v", st, err)
	}
}

// TestOtherApplication verifies that the agent re-selects PIV and re-prompts
// for the PIN after another program switches applets.
func TestOtherApplication(t *testing.T) { eachFirmware(t, testOtherApplication) }

func testOtherApplication(t *testing.T, e *env) {
	keys := e.setup("hunter22")
	key := keys[0]
	if err := e.sign(key); err != nil {
		t.Fatal(err)
	}
	c, err := e.agent.client.Backend.Connect(e.reader(), piv.Shared)
	if err != nil {
		t.Fatalf("another program can't open the YubiKey: %v", err)
	}
	defer c.Close(piv.LeaveCard)
	selectOpenPGP := []byte{0x00, 0xa4, 0x04, 0x00, 0x06, 0xd2, 0x76, 0x00, 0x01, 0x24, 0x01}
	if resp, err := c.Transmit(selectOpenPGP); err != nil || !bytes.Equal(resp, []byte{0x90, 0x00}) {
		t.Fatalf("selecting the OpenPGP application: %x, %v", resp, err)
	}

	if listed := e.keys(); !sameKeys(listed, keys) {
		t.Errorf("after another application was selected the agent lists %v", listed)
	}
	if err := e.sign(key); err != nil {
		t.Fatalf("signature after another application was selected: %v", err)
	}
	if got := e.prompts(); !slices.Equal(got, []int{3, 3}) {
		t.Errorf("the PIN prompts were %v, want one before and one after", got)
	}
}

// TestCardReset verifies that the agent reconnects and re-prompts for the PIN
// after another program resets the card.
func TestCardReset(t *testing.T) { eachFirmware(t, testCardReset) }

func testCardReset(t *testing.T, e *env) {
	key := e.setup("hunter22")[0]
	if err := e.sign(key); err != nil {
		t.Fatal(err)
	}
	if err := e.otherProgram().CloseWith(piv.ResetCard); err != nil {
		t.Fatal(err)
	}
	if err := e.sign(key); err != nil {
		t.Fatalf("signature after another program reset the card: %v", err)
	}
	if got := e.prompts(); !slices.Equal(got, []int{3, 3}) {
		t.Errorf("the PIN prompts were %v, want one before and one after", got)
	}
}

// TestPromptReleasesCard verifies that the agent ends its transaction while
// prompting for the PIN so other programs are not blocked.
func TestPromptReleasesCard(t *testing.T) { eachFirmware(t, testPromptReleasesCard) }

func testPromptReleasesCard(t *testing.T, e *env) {
	key := e.setup("hunter22")[0]
	e.keys()
	other := e.otherProgram()
	used := false
	e.duringPrompt(func() {
		done := make(chan error, 1)
		go func() {
			if err := other.Begin(); err != nil {
				done <- err
				return
			}
			_, err := other.Certificate(e.retired(0x82))
			other.End()
			done <- err
		}()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("the other program during the PIN prompt: %v", err)
			}
			used = true
		case <-time.After(2 * time.Second):
			t.Error("the other program has to wait for the PIN prompt")
		}
	})
	if err := e.sign(key); err != nil {
		t.Fatalf("signature: %v", err)
	}
	if !used {
		t.Error("the other program didn't get to use the YubiKey during the PIN prompt")
	}
}

// TestUnsupported verifies that Add, Remove, and Lock are rejected.
func TestUnsupported(t *testing.T) {
	e := newEnv(t, fakeyk.Firmware571)
	c := e.connect()
	if err := c.Add(agent.AddedKey{PrivateKey: ed25519.NewKeyFromSeed(make([]byte, 32))}); err == nil {
		t.Error("the agent took a key")
	}
	if err := c.Remove(otherKey(t)); err == nil {
		t.Error("the agent removed a key it doesn't have")
	}
	if err := c.Lock([]byte("passphrase")); err == nil {
		t.Error("the agent locked")
	}
}

// TestServeConnCloses verifies that serveConn closes its connection when the
// client disconnects.
func TestServeConnCloses(t *testing.T) {
	e := newEnv(t, fakeyk.Firmware571)
	e.setup("hunter22")
	conn, closed := e.dial()
	if _, err := agent.NewClient(conn).List(); err != nil {
		t.Errorf("List(): %v", err)
	}
	conn.Close()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Error("the agent didn't close the connection after the client went away")
	}
}

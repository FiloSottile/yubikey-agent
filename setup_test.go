// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file or at
// https://developers.google.com/open-source/licenses/bsd

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"filippo.io/yubikey-agent/internal/fakeyk"
	"filippo.io/yubikey-agent/internal/piv"
	"filippo.io/yubikey-agent/internal/pivhybrid"
	"filippo.io/yubikey-agent/internal/ssh"
)

// TestSetupAgain verifies that re-running setup on a configured YubiKey prints
// its public keys without prompting for a PIN or modifying the card.
func TestSetupAgain(t *testing.T) { eachFirmware(t, testSetupAgain) }

func testSetupAgain(t *testing.T, e *env) {
	keys := e.setup("hunter22")
	key := e.managementKey("hunter22")
	out, err := e.typeSetup()
	if err != nil {
		t.Fatalf("the second setup failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "This YubiKey is already set up") {
		t.Errorf("the second setup doesn't say that the YubiKey is set up:\n%s", out)
	}
	if printed := publicKeys(out); !samePublicKeys(printed, keys) {
		t.Errorf("the second setup printed %v, want %v", printed, keys)
	}
	if listed := e.keys(); !sameKeys(listed, keys) {
		t.Errorf("after the second setup the agent lists %v, want %v", listed, keys)
	}
	if err := e.sign(keys[0]); err != nil {
		t.Errorf("signature with the PIN of the first setup: %v", err)
	}
	if !bytes.Equal(e.managementKey("hunter22"), key) {
		t.Error("the second setup changed the management key")
	}
}

// TestSetupAgainNextToAgent verifies that a read-only setup run does not reset
// the card or clear a running agent's verified PIN.
func TestSetupAgainNextToAgent(t *testing.T) { eachFirmware(t, testSetupAgainNextToAgent) }

func testSetupAgainNextToAgent(t *testing.T, e *env) {
	if e.version.Major < 5 {
		t.Skip("a YubiKey 4 forgets the PIN when another program selects PIV")
	}
	keys := e.setup("hunter22")
	if err := e.sign(keys[0]); err != nil {
		t.Fatal(err)
	}
	prompts := len(e.prompts())
	if out, err := e.typeSetup(); err != nil || !strings.Contains(out, "This YubiKey is already set up") {
		t.Fatalf("the second setup: %v\n%s", err, out)
	}
	if err := e.sign(keys[0]); err != nil {
		t.Errorf("signature after the second setup: %v", err)
	}
	if n := len(e.prompts()) - prompts; n != 0 {
		t.Errorf("the agent asked for the PIN %d times after a setup that changed nothing", n)
	}
}

// TestSetupOlderVersion verifies that setup upgrades a YubiKey from an older
// yubikey-agent by adding the new keys and setting the pivman flag while
// keeping the existing slot 9a key, PIN, and management key.
func TestSetupOlderVersion(t *testing.T) { eachFirmware(t, testSetupOlderVersion) }

func testSetupOlderVersion(t *testing.T, e *env) {
	key := e.olderSetup("hunter22")
	mk := e.managementKey("hunter22")

	// Cancelling at the PIN prompt leaves the card unchanged.
	out, err := e.typeSetup()
	if err == nil {
		t.Fatalf("setup worked without the PIN:\n%s", out)
	}
	const message = "This YubiKey is partially set up.\n" +
		"To complete setup, enter the PIN or Ctrl-C to stop (no keys will be deleted)."
	if !strings.Contains(out, message) {
		t.Errorf("setup doesn't explain why it asks for the PIN:\n%s", out)
	}
	if e.marked() {
		t.Error("setup changed the YubiKey without the PIN")
	}

	// Wrong PIN followed by the right PIN completes setup.
	out, err = e.typeSetup("hunter33", "hunter22")
	if err != nil {
		t.Fatalf("setup failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "Wrong PIN") || !strings.Contains(out, "2 tries left") {
		t.Errorf("setup doesn't say that the PIN was wrong, with the tries left:\n%s", out)
	}
	// Setup should recognize a YubiKey it previously configured, neither
	// printing pukNotice nor spending a PUK retry probing DefaultPUK.
	if strings.Contains(out, pukNotice) {
		t.Errorf("setup says that it couldn't set the PUK of a YubiKey that an older version set up:\n%s", out)
	}
	if got := e.pukTries("hunter22"); got != 3 {
		t.Errorf("after setup, the PUK has %d tries left, want 3", got)
	}
	printed := publicKeys(out)
	if got, want := keyTypes(printed), append(e.defaultTypes(), key.Type()); !slices.Equal(got, want) {
		t.Fatalf("setup printed keys of types %v, want %v", got, want)
	}
	if last := printed[len(printed)-1]; !bytes.Equal(last.Marshal(), key.Marshal()) {
		t.Error("the last key that setup printed is not the key of the first setup")
	}
	if first := e.keys()[0]; !bytes.Equal(first.Blob, key.Marshal()) {
		t.Error("the first key of the agent is not the key of the first setup")
	}
	if listed := e.keys(); !sameKeys(listed, printed) {
		t.Errorf("the agent lists %v, want %v", listed, printed)
	}
	if !e.marked() {
		t.Error("after setup, the YubiKey has no mark for YubiKey Manager")
	}
	if !bytes.Equal(e.managementKey("hunter22"), mk) {
		t.Error("setup changed the management key")
	}
	e.signEach(printed)

	// Subsequent runs report already set up, even with
	// -include-weak-compatibility-key (the old key counts).
	for _, weak := range []bool{false, true} {
		e.weakKey = weak
		out, err := e.typeSetup()
		if err != nil || !strings.Contains(out, "This YubiKey is already set up") {
			t.Errorf("setup of the completed YubiKey: %v\n%s", err, out)
		}
		if again := publicKeys(out); !samePublicKeys(again, printed) {
			t.Errorf("setup of the completed YubiKey printed %v, want %v", again, printed)
		}
	}
}

// TestSetupOutput verifies that setup writes only authorized_keys lines to
// keyOut and prompts/messages to out, so piping stdout does not capture
// interactive prompts.
func TestSetupOutput(t *testing.T) { eachFirmware(t, testSetupOutput) }

func testSetupOutput(t *testing.T, e *env) {
	e.olderSetup("hunter22")
	typed := false
	readPIN := func() ([]byte, error) {
		if typed {
			return nil, errors.New("the user pressed Ctrl-C")
		}
		typed = true
		return []byte("hunter22"), nil
	}
	var out, keyOut bytes.Buffer
	if err := setupYK(&e.agent.client, false, false, nil, &out, &keyOut, readPIN); err != nil {
		t.Fatalf("setup failed: %v\n%s%s", err, out.String(), keyOut.String())
	}
	keys := publicKeys(keyOut.String())
	if got, want := len(keys), len(e.defaultTypes())+1; got != want {
		t.Errorf("setup wrote %d keys to the key output, want %d:\n%s", got, want, keyOut.String())
	}
	if lines := strings.Count(keyOut.String(), "\n"); lines != len(keys) {
		t.Errorf("setup wrote %d lines to the key output, want only the %d keys:\n%s", lines, len(keys), keyOut.String())
	}
	if keys := publicKeys(out.String()); len(keys) != 0 {
		t.Errorf("setup wrote %d keys to the other output:\n%s", len(keys), out.String())
	}
	if want := "PIN (3 tries left): "; !strings.Contains(out.String(), want) {
		t.Errorf("setup didn't write the prompt %q to the other output:\n%s", want, out.String())
	}
}

// TestSetupPINTries verifies that setup displays remaining PIN tries even when
// the agent has already verified the PIN.
func TestSetupPINTries(t *testing.T) { eachFirmware(t, testSetupPINTries) }

func testSetupPINTries(t *testing.T, e *env) {
	key := e.olderSetup("hunter22")
	if err := e.sign(key); err != nil {
		t.Fatal(err)
	}
	out, err := e.typeSetup("hunter22")
	if err != nil {
		t.Fatalf("setup failed: %v\n%s", err, out)
	}
	if want := "PIN (3 tries left): "; !strings.Contains(out, want) {
		t.Errorf("setup doesn't ask with %q:\n%s", want, out)
	}
}

// TestSetupOtherTool verifies that setup adds SSH keys to a YubiKey configured
// by another tool with a PIN-protected management key, without modifying that
// tool's keys or PIN.
func TestSetupOtherTool(t *testing.T) { eachFirmware(t, testSetupOtherTool) }

func testSetupOtherTool(t *testing.T, e *env) {
	other := e.otherToolSetup("hunter22")
	mk := e.managementKey("hunter22")
	out, err := e.typeSetup("hunter22")
	if err != nil {
		t.Fatalf("setup failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "This YubiKey is partially set up") {
		t.Errorf("setup doesn't explain why it asks for the PIN:\n%s", out)
	}
	keys := publicKeys(out)
	if got, want := keyTypes(keys), e.defaultTypes(); !slices.Equal(got, want) {
		t.Fatalf("setup printed keys of types %v, want %v", got, want)
	}
	if listed := e.keys(); !sameKeys(listed, keys) {
		t.Errorf("the agent lists %v, want %v", listed, keys)
	}
	e.signEach(keys)
	if !bytes.Equal(e.managementKey("hunter22"), mk) {
		t.Error("setup changed the management key")
	}
	if cert := e.certificates()[0x82]; cert == nil || !cert.Equal(other) {
		t.Error("the certificate of the other tool is not in its slot")
	}
}

// TestSetupUnknownManagementKey verifies that setup fails when the management
// key is neither default nor PIN-protected, regardless of key length.
func TestSetupUnknownManagementKey(t *testing.T) {
	for _, size := range []int{24, 16, 32} {
		t.Run(fmt.Sprintf("%d bytes", size), func(t *testing.T) {
			eachFirmware(t, func(t *testing.T, e *env) { testSetupUnknownManagementKey(t, e, size) })
		})
	}
}

func testSetupUnknownManagementKey(t *testing.T, e *env, size int) {
	{
		// AES-128 and AES-256 management keys require firmware >= 5.4.
		if v := e.version; size != 24 && (v.Major < 5 || v.Major == 5 && v.Minor < 4) {
			t.Skip("this firmware has no AES management keys")
		}
		yk, err := openYK(&e.agent.client, piv.Exclusive)
		if err != nil {
			t.Fatal(err)
		}
		key := make([]byte, size)
		rand.Read(key)
		if err := yk.SetManagementKey(piv.DefaultManagementKey, key); err != nil {
			t.Fatal(err)
		}
		yk.Close()

		// Setup rotates DefaultPIN (and DefaultPUK on firmware >= 5.3.0) before
		// reading PIN-protected metadata, since firmware 5.7 FIPS refuses to
		// read it earlier.
		out, err := e.typeSetup(piv.DefaultPIN, "hunter22", "hunter22")
		const message = "Setup can't work with this YubiKey: the management key\n" +
			"is not the default and it is not PIN protected."
		if err == nil || !strings.Contains(err.Error(), message) {
			t.Errorf("setup: %v, want it to say that it can't get the management key\n%s", err, out)
		}
		if err == nil || !strings.Contains(err.Error(), pinNotice) {
			t.Errorf("setup: %v, want it to say that it changed the PIN\n%s", err, out)
		}

		// On a second run, the PIN (and PUK on firmware >= 5.3.0) is already
		// non-default, so pinNotice should not be printed.
		out, err = e.typeSetup("hunter22")
		if err == nil || !strings.Contains(err.Error(), message) {
			t.Errorf("second setup: %v, want it to say that it can't get the management key\n%s", err, out)
		}
		if err == nil || strings.Contains(err.Error(), pinNotice) {
			t.Errorf("second setup: %v, want it not to say that it changed the PIN\n%s", err, out)
		}
		if certs := e.certificates(); len(certs) != 0 {
			t.Errorf("setup made %d keys without the management key", len(certs))
		}
	}
}

// TestSetupWrongStoredKey verifies that setup fails with errManagementKey when
// the stored PIN-protected management key does not match the active one.
func TestSetupWrongStoredKey(t *testing.T) { eachFirmware(t, testSetupWrongStoredKey) }

func testSetupWrongStoredKey(t *testing.T, e *env) {
	yk := e.open()
	stored := e.otherToolAccess(yk, "hunter22", true)
	other := make([]byte, 24)
	rand.Read(other)
	if err := yk.SetManagementKey(stored, other); err != nil {
		t.Fatal(err)
	}
	yk.Close()

	out, err := e.typeSetup("hunter22")
	const message = "Setup can't work with this YubiKey: the management key\n" +
		"is not the default and it is not PIN protected."
	if err == nil || !strings.Contains(err.Error(), message) {
		t.Errorf("setup: %v, want it to say that it can't get the management key\n%s", err, out)
	}
	if certs := e.certificates(); len(certs) != 0 {
		t.Errorf("setup made %d keys without the management key", len(certs))
	}
	// Failing on an unusable management key must not consume a PUK retry on
	// firmware < 5.3.0 (otherwise repeated runs would block the PUK).
	if got := e.pukTries("hunter22"); got != 3 {
		t.Errorf("after setup, the PUK has %d tries left, want 3", got)
	}
}

// TestSetupNextToAgent verifies that setup coexists with a running agent,
// releases transactions during PIN prompts, and resets the card afterward so
// neither PIN nor management key authentication leaks to other connections.
func TestSetupNextToAgent(t *testing.T) { eachFirmware(t, testSetupNextToAgent) }

func testSetupNextToAgent(t *testing.T, e *env) {
	if listed := e.keys(); len(listed) != 0 {
		t.Fatalf("the agent lists %v on a new YubiKey", listed)
	}
	answered := 0
	e.onSetupPIN = func() {
		done := make(chan struct{})
		go func() {
			defer close(done)
			e.keys()
		}()
		select {
		case <-done:
			answered++
		case <-time.After(2 * time.Second):
			t.Error("the agent waits for setup while setup waits for the PIN")
		}
	}
	keys := e.setup("hunter22")
	if answered != 2 {
		t.Errorf("the agent answered during %d PIN prompts of setup, want 2", answered)
	}
	if listed := e.keys(); !sameKeys(listed, keys) {
		t.Errorf("after setup the agent lists %v, want %v", listed, keys)
	}
	if err := e.sign(keys[0]); err != nil {
		t.Fatalf("signature after setup: %v", err)
	}
	if got := e.prompts(); len(got) != 1 {
		t.Errorf("the agent asked for the PIN %d times, want once: setup must not leave it verified", len(got))
	}

	// Re-running setup while the agent holds a verified PIN succeeds.
	if out, err := e.typeSetup(); err != nil {
		t.Fatalf("the second setup failed: %v\n%s", err, out)
	}
	if err := e.sign(keys[0]); err != nil {
		t.Fatalf("signature after the second setup: %v", err)
	}

	// Verify management key auth was cleared by setup's CloseWith(ResetCard).
	c, err := e.agent.client.Backend.Connect(e.reader(), piv.Shared)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(piv.LeaveCard)
	selectPIV := []byte{0x00, 0xa4, 0x04, 0x00, 0x05, 0xa0, 0x00, 0x00, 0x03, 0x08}
	if _, err := c.Transmit(selectPIV); err != nil {
		t.Fatal(err)
	}
	putObject := []byte{0x00, 0xdb, 0x3f, 0xff, 0x08, 0x5c, 0x03, 0x5f, 0xc1, 0x02, 0x53, 0x01, 0x00}
	if resp, err := c.Transmit(putObject); err != nil || !bytes.Equal(resp, []byte{0x69, 0x82}) {
		t.Errorf("a write with no management key after setup: %x, %v, want it refused", resp, err)
	}
}

// TestSetupBadPIN verifies that setup rejects invalid or mismatched PINs
// without modifying the YubiKey.
func TestSetupBadPIN(t *testing.T) { eachFirmware(t, testSetupBadPIN) }

func testSetupBadPIN(t *testing.T, e *env) {
	for _, pins := range [][2]string{
		{"12345", "12345"},
		{"123456789", "123456789"},
		{"hunter22", "hunter23"},
	} {
		if out, err := e.runSetup(pins[0], pins[1]); err == nil {
			t.Fatalf("setup worked with the PINs %q:\n%s", pins, out)
		}
	}
	key := e.setup("hunter22")[0]
	if err := e.sign(key); err != nil {
		t.Errorf("signature after a setup that followed refused ones: %v", err)
	}
}

// TestSetupChangedPIN verifies that setup prompts for an existing non-default
// PIN (without probing DefaultPIN on firmware >= 5.3) and completes setup.
func TestSetupChangedPIN(t *testing.T) { eachFirmware(t, testSetupChangedPIN) }

func testSetupChangedPIN(t *testing.T, e *env) {
	yk := e.open()
	if err := yk.SetPIN(piv.DefaultPIN, "hunter22"); err != nil {
		t.Fatal(err)
	}
	yk.Close()

	if out, err := e.typeSetup(); err == nil {
		t.Fatalf("setup worked without the PIN:\n%s", out)
	}
	if e.metadata() {
		yk := e.otherProgram()
		if err := yk.Begin(); err != nil {
			t.Fatal(err)
		}
		if got, err := yk.PINRetries(); err != nil || got != 3 {
			t.Errorf("after a setup without the PIN, PINRetries() = %d, %v, want 3", got, err)
		}
		yk.End()
	}
	e.unchanged("hunter22", piv.DefaultPUK)

	keys := e.completeSetup("hunter22")
	if got, want := keyTypes(keys), e.defaultTypes(); !slices.Equal(got, want) {
		t.Fatalf("setup printed keys of types %v, want %v", got, want)
	}
	e.credentials("hunter22", "hunter22")
	e.signEach(keys)
}

// TestSetupChangedPUK verifies that setup preserves a non-default PUK and
// prints pukNotice.
func TestSetupChangedPUK(t *testing.T) { eachFirmware(t, testSetupChangedPUK) }

func testSetupChangedPUK(t *testing.T, e *env) {
	yk := e.open()
	if err := yk.SetPUK(piv.DefaultPUK, "hunter22"); err != nil {
		t.Fatal(err)
	}
	yk.Close()

	out, err := e.typeSetup("hunter33", "hunter33")
	if err != nil {
		t.Fatalf("setup failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, pukNotice) {
		t.Errorf("setup doesn't say that it left the PUK alone:\n%s", out)
	}
	e.mu.Lock()
	e.pin = "hunter33"
	e.mu.Unlock()
	e.credentials("hunter33", "hunter22")
	e.signEach(publicKeys(out))
}

// TestSetupChangedPINAndPUK is [TestSetupChangedPUK] with a non-default PIN.
func TestSetupChangedPINAndPUK(t *testing.T) { eachFirmware(t, testSetupChangedPINAndPUK) }

func testSetupChangedPINAndPUK(t *testing.T, e *env) {
	yk := e.open()
	if err := yk.SetPIN(piv.DefaultPIN, "hunter22"); err != nil {
		t.Fatal(err)
	}
	if err := yk.SetPUK(piv.DefaultPUK, "hunter33"); err != nil {
		t.Fatal(err)
	}
	yk.Close()

	out, err := e.typeSetup("hunter22")
	if err != nil {
		t.Fatalf("setup failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, pukNotice) {
		t.Errorf("setup doesn't say that it left the PUK alone:\n%s", out)
	}
	e.mu.Lock()
	e.pin = "hunter22"
	e.mu.Unlock()
	e.credentials("hunter22", "hunter33")
	e.signEach(publicKeys(out))
}

// TestSetupDefaultPIN verifies that setup prompts for a new PIN (and rotates a
// default PUK) when another tool stored a management key but left DefaultPIN.
func TestSetupDefaultPIN(t *testing.T) { eachFirmware(t, testSetupDefaultPIN) }

func testSetupDefaultPIN(t *testing.T, e *env) {
	yk := e.open()
	mk := make([]byte, 24)
	rand.Read(mk)
	if err := yk.SetManagementKey(piv.DefaultManagementKey, mk); err != nil {
		t.Fatal(err)
	}
	if err := yk.SetMetadata(mk, &piv.Metadata{ManagementKey: &mk}); err != nil {
		t.Fatal(err)
	}
	if err := yk.SetManagementKeyStored(mk); err != nil {
		t.Fatal(err)
	}
	yk.Close()

	// Cancelling before choosing a new PIN leaves the card unchanged.
	if out, err := e.typeSetup(piv.DefaultPIN); err == nil {
		t.Fatalf("setup worked with the default PIN:\n%s", out)
	}
	if certs := e.certificates(); len(certs) != 0 {
		t.Errorf("setup made %d keys with the default PIN", len(certs))
	}

	out, err := e.typeSetup(piv.DefaultPIN, "hunter22", "hunter22")
	if err != nil {
		t.Fatalf("setup failed: %v\n%s", err, out)
	}
	e.mu.Lock()
	e.pin = "hunter22"
	e.mu.Unlock()
	e.credentials("hunter22", "hunter22")
	if !bytes.Equal(e.managementKey("hunter22"), mk) {
		t.Error("setup changed the management key")
	}
	e.signEach(publicKeys(out))
}

// TestSetupDefaultPUK verifies that setup rotates a default PUK before reading
// a stored management key when another tool changed the PIN and management key
// but left DefaultPUK (required on firmware 5.7 FIPS to read PIN-protected
// metadata).
func TestSetupDefaultPUK(t *testing.T) { eachFirmware(t, testSetupDefaultPUK) }

func testSetupDefaultPUK(t *testing.T, e *env) {
	yk := e.open()
	mk := make([]byte, 24)
	rand.Read(mk)
	if err := yk.SetManagementKey(piv.DefaultManagementKey, mk); err != nil {
		t.Fatal(err)
	}
	if err := yk.SetMetadata(mk, &piv.Metadata{ManagementKey: &mk}); err != nil {
		t.Fatal(err)
	}
	if err := yk.SetManagementKeyStored(mk); err != nil {
		t.Fatal(err)
	}
	if err := yk.SetPIN(piv.DefaultPIN, "hunter22"); err != nil {
		t.Fatal(err)
	}
	yk.Close()

	keys := e.completeSetup("hunter22")
	e.credentials("hunter22", "hunter22")
	if !bytes.Equal(e.managementKey("hunter22"), mk) {
		t.Error("setup changed the management key")
	}
	e.signEach(keys)
}

// TestSetupDefaultCredentialsAgain verifies that setup rotates both DefaultPIN
// and DefaultPUK on a previously configured YubiKey whose credentials were
// reset to factory defaults (for example by "ykman piv access set-retries").
func TestSetupDefaultCredentialsAgain(t *testing.T) {
	eachFirmware(t, testSetupDefaultCredentialsAgain)
}

func testSetupDefaultCredentialsAgain(t *testing.T, e *env) {
	if e.fips57() {
		t.Skip("firmware 5.7 FIPS refuses the factory PIN and PUK as new values")
	}
	e.setup("hunter22")
	yk := e.otherProgram()
	if err := yk.Begin(); err != nil {
		t.Fatal(err)
	}
	if err := yk.SetPIN("hunter22", piv.DefaultPIN); err != nil {
		t.Fatal(err)
	}
	if err := yk.SetPUK("hunter22", piv.DefaultPUK); err != nil {
		t.Fatal(err)
	}
	yk.End()

	// Request a weak key so setup has a missing key to provision instead of
	// stopping at setupDone.
	e.weakKey = true
	out, err := e.typeSetup(piv.DefaultPIN, "hunter33", "hunter33")
	if err != nil {
		t.Fatalf("setup failed: %v\n%s", err, out)
	}
	e.mu.Lock()
	e.pin = "hunter33"
	e.mu.Unlock()
	e.credentials("hunter33", "hunter33")
	e.signEach(publicKeys(out))
}

// TestSetupOtherStoredData verifies that setup preserves unknown entries in
// the PRINTED (0x5fc109) object when storing a management key, except on
// firmware 5.7 FIPS where the object cannot be read before the default
// management key is changed and must be overwritten.
func TestSetupOtherStoredData(t *testing.T) { eachFirmware(t, testSetupOtherStoredData) }

func testSetupOtherStoredData(t *testing.T, e *env) {
	const protected = 0x5fc109
	entry := []byte{0x8a, 0x01, 0x42}
	yk := e.open()
	if err := yk.SetObject(piv.DefaultManagementKey, protected, append([]byte{0x88, 0x03}, entry...)); err != nil {
		t.Fatal(err)
	}
	yk.Close()

	keys := e.setup("hunter22")
	e.credentials("hunter22", "hunter22")
	e.signEach(keys)

	yk = e.otherProgram()
	if err := yk.Begin(); err != nil {
		t.Fatal(err)
	}
	defer yk.End()
	if err := yk.VerifyPIN("hunter22"); err != nil {
		t.Fatal(err)
	}
	obj, err := yk.Object(protected)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := bytes.Contains(obj, entry), !e.fips57(); got != want {
		t.Errorf("after setup, the object %x has the entry of the other tool: %v, want %v", obj, got, want)
	}
}

// TestSetupLastTry verifies that setup does not spend the last PIN retry
// probing DefaultPIN.
func TestSetupLastTry(t *testing.T) { eachFirmware(t, testSetupLastTry) }

func testSetupLastTry(t *testing.T, e *env) {
	yk := e.open()
	if err := yk.SetPIN(piv.DefaultPIN, "hunter22"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := yk.VerifyPIN("hunter33"); err == nil {
			t.Fatal("VerifyPIN worked with a wrong PIN")
		}
	}
	yk.Close()

	keys := e.completeSetup("hunter22")
	e.credentials("hunter22", "hunter22")
	e.signEach(keys)
}

// TestSetupStoredKey verifies that setup finds a PIN-protected management key
// even without the pivman flag or any existing yubikey-agent keys.
func TestSetupStoredKey(t *testing.T) { eachFirmware(t, testSetupStoredKey) }

func testSetupStoredKey(t *testing.T, e *env) {
	yk := e.open()
	mk := e.otherToolAccess(yk, "hunter22", false)
	yk.Close()

	keys := e.completeSetup("hunter22")
	if got, want := keyTypes(keys), e.defaultTypes(); !slices.Equal(got, want) {
		t.Fatalf("setup printed keys of types %v, want %v", got, want)
	}
	if !bytes.Equal(e.managementKey("hunter22"), mk) {
		t.Error("setup changed the management key")
	}
	if !e.marked() {
		t.Error("setup didn't mark the management key as stored")
	}
	e.signEach(keys)
}

// completeSetup runs setup against a card with existing PIN pin and returns
// the printed SSH public keys.
func (e *env) completeSetup(pin string) []ssh.PublicKey {
	e.t.Helper()
	out, err := e.typeSetup(pin)
	if err != nil {
		e.t.Fatalf("setup failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "This YubiKey is partially set up") {
		e.t.Errorf("setup doesn't explain why it asks for the PIN:\n%s", out)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.pin = pin
	return publicKeys(out)
}

// credentials verifies the card's PIN, PUK, pivman flag, and non-default
// PIN-protected management key.
func (e *env) credentials(pin, puk string) {
	e.t.Helper()
	mk := e.managementKey(pin)
	if bytes.Equal(mk, piv.DefaultManagementKey) {
		e.t.Error("the management key is the default one")
	}
	if !e.marked() {
		e.t.Error("setup didn't mark the management key as stored")
	}
	yk := e.otherProgram()
	if err := yk.Begin(); err != nil {
		e.t.Fatal(err)
	}
	defer yk.End()
	if err := yk.AuthenticateManagementKey(mk); err != nil {
		e.t.Errorf("the stored management key after setup: %v", err)
	}
	if err := yk.VerifyPIN(pin); err != nil {
		e.t.Errorf("the PIN after setup: %v", err)
	}
	if err := yk.SetPUK(puk, puk); err != nil {
		e.t.Errorf("the PUK after setup: %v", err)
	}
}

// unchanged verifies that the YubiKey still has no keys, the default
// management key, no pivman flag, and the given PIN and PUK.
func (e *env) unchanged(pin, puk string) {
	e.t.Helper()
	if certs := e.certificates(); len(certs) != 0 {
		e.t.Errorf("setup made %d keys", len(certs))
	}
	if e.marked() {
		e.t.Error("setup marked the management key as stored")
	}
	yk := e.otherProgram()
	if err := yk.Begin(); err != nil {
		e.t.Fatal(err)
	}
	defer yk.End()
	if err := yk.AuthenticateManagementKey(piv.DefaultManagementKey); err != nil {
		e.t.Errorf("the default management key after setup: %v", err)
	}
	if err := yk.VerifyPIN(pin); err != nil {
		e.t.Errorf("the PIN after setup: %v", err)
	}
	if puk == piv.DefaultPUK && e.metadata() {
		if isDef, err := yk.PUKDefault(); err != nil || !isDef {
			e.t.Errorf("after setup PUKDefault() = %v, %v, want true", isDef, err)
		}
	} else if err := yk.SetPUK(puk, puk); err != nil {
		e.t.Errorf("the PUK after setup: %v", err)
	}
}

func TestSetupRejectedPIN(t *testing.T) {
	e := newEnv(t, fakeyk.Firmware574FIPS)
	for _, pin := range []string{"hunter", "12345678"} {
		out, err := e.typeSetup(pin, pin)
		if err == nil || !strings.Contains(err.Error(), "did not accept the new PIN") {
			t.Errorf("setup with %q: %v, want it to say that the YubiKey did not accept the PIN\n%s", pin, err, out)
		}
		e.unchanged(piv.DefaultPIN, piv.DefaultPUK)
	}

	keys := e.setup("hunter22")
	e.signEach(keys)
}

func TestSetupFull(t *testing.T) {
	eachFirmware(t, func(t *testing.T, e *env) {
		yk := e.open()
		// Fill storage with unrelated objects (fakeyk accepts arbitrary object IDs).
		id := uint32(0x5fff10)
		for size := 2800; size > 0; {
			if err := yk.SetObject(piv.DefaultManagementKey, id, make([]byte, size)); err != nil {
				size /= 2
				continue
			}
			id++
		}
		yk.Close()

		out, err := e.typeSetup("hunter22", "hunter22")
		if err == nil {
			t.Fatalf("setup worked on a full YubiKey:\n%s", out)
		}
		if !strings.Contains(err.Error(), pinNotice) {
			t.Errorf("setup doesn't say that it changed the PIN: %v", err)
		}
		e.unchanged("hunter22", "hunter22")
	})
}

// TestSetupNearlyFull varies the card's remaining free space in 24-byte steps
// and verifies that running out of storage at any point during setup never
// loses the management key.
func TestSetupNearlyFull(t *testing.T) {
	for _, fw := range fakeyk.Firmwares() {
		t.Run(fw.String(), func(t *testing.T) {
			// Step in increments smaller than the stored management key so
			// every failure point is covered.
			for free := 0; ; free += 24 {
				e := newEnv(t, fw)
				yk := e.open()
				// Reserve free bytes with temporary objects, fill the remaining
				// storage, then delete the reserved objects.
				id := uint32(0x5fff10)
				var reserved []uint32
				for left := free; left > 0; left -= min(left, 2800) {
					if err := yk.SetObject(piv.DefaultManagementKey, id, make([]byte, min(left, 2800))); err != nil {
						t.Fatal(err)
					}
					reserved = append(reserved, id)
					id++
				}
				for size := 2800; size > 0; {
					if err := yk.SetObject(piv.DefaultManagementKey, id, make([]byte, size)); err != nil {
						size /= 2
						continue
					}
					id++
				}
				for _, id := range reserved {
					if err := yk.DeleteObject(piv.DefaultManagementKey, id); err != nil {
						t.Fatal(err)
					}
				}
				yk.Close()

				out, err := e.typeSetup("hunter22", "hunter22")
				if err == nil {
					e.mu.Lock()
					e.pin = "hunter22"
					e.mu.Unlock()
					e.signEach(publicKeys(out))
					return
				}
				yk = e.open()
				pin := piv.DefaultPIN
				if yk.VerifyPIN(pin) != nil {
					pin = "hunter22"
				}
				err = yk.AuthenticateManagementKey(piv.DefaultManagementKey)
				if err != nil {
					var m *piv.Metadata
					if m, err = yk.Metadata(pin); err == nil && m.ManagementKey != nil {
						err = yk.AuthenticateManagementKey(*m.ManagementKey)
					} else if err == nil {
						err = errors.New("no management key is stored")
					}
				}
				yk.Close()
				if err != nil {
					t.Fatalf("with room for %d bytes: the management key is neither the default nor the stored one: %v\n%s", free, err, out)
				}
			}
		})
	}
}

// TestSetupObjects verifies that other tools can still update the stored
// management key, pivman data, and CHUID after setup without hitting the
// firmware < 5.4.3 large-object bug.
func TestSetupObjects(t *testing.T) { eachFirmware(t, testSetupObjects) }

func testSetupObjects(t *testing.T, e *env) {
	// ykman updates CHUID whenever it modifies a certificate.
	const chuid = 0x5fc102
	yk := e.open()
	if err := yk.SetObject(piv.DefaultManagementKey, chuid, []byte("a CHUID")); err != nil {
		t.Fatal(err)
	}
	yk.Close()

	out, err := e.runSetup("hunter22", "hunter22")
	if err != nil {
		t.Fatalf("setup failed: %v\n%s", err, out)
	}
	if strings.Contains(out, fragileNotice) {
		t.Errorf("setup warned about the firmware bug:\n%s", out)
	}
	keys := publicKeys(out)
	e.mu.Lock()
	e.pin = "hunter22"
	e.mu.Unlock()
	yk = e.open()
	if got, err := yk.Object(chuid); err != nil || string(got) != "a CHUID" {
		t.Errorf("after setup the CHUID is %q, %v", got, err)
	}
	yk.Close()
	e.otherToolChanges("hunter22")
	e.signEach(keys)
}

// TestSetupMediumObject runs setup with a 2,500-byte object in MSROOTS, which
// is too small to trigger the firmware bug. Setup moves its objects as if the
// object weren't there, so other tools can still change them.
func TestSetupMediumObject(t *testing.T) { eachFirmware(t, testSetupMediumObject) }

func testSetupMediumObject(t *testing.T, e *env) {
	const msroots = 0x5fff11
	yk := e.open()
	if err := yk.SetObject(piv.DefaultManagementKey, msroots, make([]byte, 2500)); err != nil {
		t.Fatal(err)
	}
	yk.Close()

	out, err := e.runSetup("hunter22", "hunter22")
	if err != nil {
		t.Fatalf("setup failed: %v\n%s", err, out)
	}
	if strings.Contains(out, fragileNotice) {
		t.Errorf("setup warned about the firmware bug:\n%s", out)
	}
	keys := publicKeys(out)
	e.mu.Lock()
	e.pin = "hunter22"
	e.mu.Unlock()
	e.otherToolChanges("hunter22")
	e.signEach(keys)
}

// TestSetupOlderVersionObjects is [TestSetupObjects] for an upgraded older
// setup.
func TestSetupOlderVersionObjects(t *testing.T) { eachFirmware(t, testSetupOlderVersionObjects) }

func testSetupOlderVersionObjects(t *testing.T, e *env) {
	e.olderSetup("hunter22")
	keys := e.setup("hunter22")
	e.otherToolChanges("hunter22")
	e.signEach(keys)
}

// TestSetupLargeObject upgrades an older setup after another tool wrote a
// large (>2805-byte) certificate after the stored management key, ensuring
// setup does not trigger the firmware < 5.4.3 object-deletion bug.
func TestSetupLargeObject(t *testing.T) { eachFirmware(t, testSetupLargeObject) }

func testSetupLargeObject(t *testing.T, e *env) {
	old := e.olderSetup("hunter22")
	yk := e.open()
	m, err := yk.Metadata("hunter22")
	if err != nil || m.ManagementKey == nil {
		t.Fatalf("Metadata() = %+v, %v, want the management key", m, err)
	}
	key := *m.ManagementKey
	slot, _ := piv.RetiredKeyManagementSlot(0x95)
	pub, err := yk.GenerateKey(key, slot, piv.Key{
		Algorithm:   piv.AlgorithmEC256,
		PINPolicy:   piv.PINPolicyOnce,
		TouchPolicy: piv.TouchPolicyNever,
	})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{Organization: []string{"another tool"}},
		ExtraExtensions: []pkix.Extension{{
			Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1},
			Value: make([]byte, 2650),
		}},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if err := yk.SetCertificate(key, slot, cert); err != nil {
		t.Fatal(err)
	}
	yk.Close()

	keys := e.setup("hunter22")
	if got, want := keyTypes(keys), append(e.defaultTypes(), old.Type()); !slices.Equal(got, want) {
		t.Fatalf("setup printed keys of types %v, want %v", got, want)
	}
	if got := e.managementKey("hunter22"); !bytes.Equal(got, key) {
		t.Error("the stored management key changed")
	}
	yk = e.otherProgram()
	if err := yk.Begin(); err != nil {
		t.Fatal(err)
	}
	if err := yk.AuthenticateManagementKey(key); err != nil {
		t.Errorf("the stored management key after setup: %v", err)
	}
	yk.End()
	e.signEach(keys)
}

// TestSetupLargeOtherObject checks that setup detects a large non-certificate
// object (MSROOTS 0x5FFF11, which ykpiv writes in up to 3,063-byte chunks),
// skips relocating movedObjects, and warns about the firmware < 5.4.3 bug.
func TestSetupLargeOtherObject(t *testing.T) {
	eachFirmware(t, func(t *testing.T, e *env) { testSetupLargeOtherObject(t, e, 0x5fff11) })
}

// TestSetupLargePIVDataObject checks the same for a large age-plugin-yubikey
// piv-data object (0x5FA195).
func TestSetupLargePIVDataObject(t *testing.T) {
	eachFirmware(t, func(t *testing.T, e *env) { testSetupLargeOtherObject(t, e, 0x5fa195) })
}

// TestSetupLargeUnknownObject checks what happens when a large object sits at
// an unrecognized tag: on firmware < 5.4.3, deleting movedObjects crashes the
// YubiKey and setup fails with errCrashed.
func TestSetupLargeUnknownObject(t *testing.T) {
	eachFirmware(t, func(t *testing.T, e *env) {
		const unknown = 0x5fb001
		if !e.objectFault() {
			testSetupLargeOtherObject(t, e, unknown)
			return
		}
		e.card.AllowCrashes()
		yk := e.open()
		key := e.otherToolAccess(yk, "hunter22", false)
		if err := yk.SetObject(key, unknown, make([]byte, 3000)); err != nil {
			t.Fatal(err)
		}
		yk.Close()
		if out, err := e.runSetup("hunter22", "hunter22"); !errors.Is(err, errCrashed) {
			t.Fatalf("setup returned %v, want errCrashed\n%s", err, out)
		}
	})
}

func testSetupLargeOtherObject(t *testing.T, e *env, id uint32) {
	const chuid = 0x5fc102
	yk := e.open()
	key := e.otherToolAccess(yk, "hunter22", false)
	if err := yk.SetObject(key, chuid, []byte("a CHUID")); err != nil {
		t.Fatal(err)
	}
	large := make([]byte, 3000)
	rand.Read(large)
	if err := yk.SetObject(key, id, large); err != nil {
		t.Fatal(err)
	}
	yk.Close()

	out, err := e.runSetup("hunter22", "hunter22")
	if err != nil {
		t.Fatalf("setup failed: %v\n%s", err, out)
	}
	if got := strings.Contains(out, fragileNotice); got != e.objectFault() {
		t.Errorf("setup warned about the firmware bug: %v, want %v\n%s", got, e.objectFault(), out)
	}
	if got, want := keyTypes(publicKeys(out)), e.defaultTypes(); !slices.Equal(got, want) {
		t.Fatalf("setup printed keys of types %v, want %v", got, want)
	}
	if got := e.managementKey("hunter22"); !bytes.Equal(got, key) {
		t.Fatal("the stored management key changed")
	}

	// Run setup again with -include-weak-compatibility-key to confirm the
	// stored management key still works.
	e.weakKey = true
	keys := e.setup("hunter22")
	if got, want := keyTypes(keys), append(e.defaultTypes(), e.weakType()); !slices.Equal(got, want) {
		t.Fatalf("the second setup printed keys of types %v, want %v", got, want)
	}
	yk = e.otherProgram()
	if err := yk.Begin(); err != nil {
		t.Fatal(err)
	}
	if got, err := yk.Object(id); err != nil || !bytes.Equal(got, large) {
		t.Errorf("after setup the large object has %d bytes, %v", len(got), err)
	}
	if got, err := yk.Object(chuid); err != nil || string(got) != "a CHUID" {
		t.Errorf("after setup the CHUID is %q, %v", got, err)
	}
	yk.End()
	e.signEach(keys)
}

// unplugBackend unplugs card once *left APDUs have been transmitted.
type unplugBackend struct {
	piv.Backend
	card *fakeyk.Card
	left *int
}

func (b unplugBackend) Connect(reader string, mode piv.ShareMode) (piv.Conn, error) {
	c, err := b.Backend.Connect(reader, mode)
	if err != nil {
		return nil, err
	}
	return unplugConn{c, b}, nil
}

type unplugConn struct {
	piv.Conn
	b unplugBackend
}

func (c unplugConn) Transmit(cmd []byte) ([]byte, error) {
	if *c.b.left == 0 {
		c.b.card.Unplug()
	}
	*c.b.left--
	return c.Conn.Transmit(cmd)
}

// TestSetupUnplugged interrupts setup at every APDU before the pivman flag
// (and periodically after), verifying that the management key is never lost,
// a retry never finishes with the default PIN or PUK, and retrying after the
// pivman flag always succeeds.
func TestSetupUnplugged(t *testing.T) {
	for _, fw := range fakeyk.Firmwares() {
		t.Run(fw.String(), func(t *testing.T) {
			// Test every APDU up to the pivman flag, then sample every 7th APDU
			// during key generation.
			step := 1
			for n := 0; ; n += step {
				e := newEnv(t, fw)
				left := n
				backend := e.agent.client.Backend
				e.agent.client.Backend = unplugBackend{backend, e.card, &left}
				out, err := e.typeSetup("hunter22", "hunter22")
				e.agent.client.Backend = backend
				if left >= 0 {
					if err != nil {
						t.Fatalf("setup: %v\n%s", err, out)
					}
					return
				}
				if err == nil {
					t.Fatalf("setup worked although the YubiKey was unplugged at command %d:\n%s", n, out)
				}
				e.card.Plug()

				yk := e.open()
				pin := piv.DefaultPIN
				if yk.VerifyPIN(pin) != nil {
					pin = "hunter22"
				}
				err = yk.AuthenticateManagementKey(piv.DefaultManagementKey)
				missing := false
				if err != nil {
					var m *piv.Metadata
					if m, err = yk.Metadata(pin); err == nil && m.ManagementKey != nil {
						err = yk.AuthenticateManagementKey(*m.ManagementKey)
					} else if err == nil {
						err = errors.New("no management key is stored")
						missing = true
					}
				}
				marked, markErr := yk.ManagementKeyStored()
				yk.Close()
				if markErr != nil {
					t.Fatal(markErr)
				}
				if marked {
					step = 7
				}
				// On firmware < 5.4.3, unplugging while setCertificate temporarily
				// relocates the stored management key around a large certificate
				// can lose it (occurs after the pivman flag, when step == 7).
				if v := e.version; missing && step == 7 && (v.Major < 5 || v.Major == 5 && (v.Minor < 4 || v.Minor == 4 && v.Patch < 3)) {
					if out, err := e.typeSetup("hunter22", "hunter22"); err == nil {
						t.Errorf("unplugged at command %d: the second setup worked without the management key:\n%s", n, out)
					}
					continue
				}
				if err != nil {
					t.Fatalf("unplugged at command %d: the management key is neither the default nor the stored one: %v", n, err)
				}

				// A retry must succeed at every cut-off point, whether setup
				// prompts for a new PIN or the existing one.
				out, err = e.typeSetup("hunter22", "hunter22")
				if err != nil {
					t.Errorf("unplugged at command %d: the second setup failed: %v\n%s", n, err, out)
					continue
				}
				yk = e.open()
				if yk.VerifyPIN(piv.DefaultPIN) == nil {
					t.Errorf("unplugged at command %d: the second setup finished with the default PIN", n)
				}
				if e.metadata() {
					if isDef, err := yk.PUKDefault(); err != nil || isDef {
						t.Errorf("unplugged at command %d: after the second setup PUKDefault() = %v, %v, want false", n, isDef, err)
					}
				} else if yk.SetPUK(piv.DefaultPUK, piv.DefaultPUK) == nil {
					t.Errorf("unplugged at command %d: the second setup finished with the default PUK", n)
				}
				yk.Close()
				e.mu.Lock()
				e.pin = "hunter22"
				e.mu.Unlock()
				e.signEach(publicKeys(out))
			}
		})
	}
}

// TestSetupReset verifies that reset requires explicit confirmation and allows
// re-running setup to generate a new key and PIN.
func TestSetupReset(t *testing.T) { eachFirmware(t, testSetupReset) }

func testSetupReset(t *testing.T, e *env) {
	old := e.setup("hunter22")
	if err := e.runReset("yes"); err == nil {
		t.Fatal("the reset went ahead without the confirmation")
	}
	if listed := e.keys(); !sameKeys(listed, old) {
		t.Errorf("after a refused reset the agent lists %v, want %v", listed, old)
	}
	e.agent.Close()

	if err := e.runReset("delete"); err != nil {
		t.Fatalf("reset: %v", err)
	}
	keys := e.setup("hunter33")
	if bytes.Equal(keys[0].Marshal(), old[0].Marshal()) {
		t.Error("the key is the same after a reset")
	}
	if err := e.sign(keys[0]); err != nil {
		t.Errorf("signature after the second setup: %v", err)
	}
}

// setupAfterOtherKey uses the existing PIN on cards where the other tool
// had to change the default credentials before generating its key.
func (e *env) setupAfterOtherKey() []ssh.PublicKey {
	e.t.Helper()
	if e.fips57() {
		return e.completeSetup("hunter22")
	}
	return e.setup("hunter22")
}

// TestSetupKeyNoCertificate verifies that setup leaves an uncertificated key
// untouched.
func TestSetupKeyNoCertificate(t *testing.T) { eachFirmware(t, testSetupKeyNoCertificate) }

func testSetupKeyNoCertificate(t *testing.T, e *env) {
	key := e.otherProgramKey()
	// -include-weak-compatibility-key tries slot 9a first.
	e.weakKey = true
	keys := e.setupAfterOtherKey()
	if got, want := keyTypes(keys), append(e.defaultTypes(), e.weakType()); !slices.Equal(got, want) {
		t.Fatalf("setup printed keys of types %v, want %v", got, want)
	}
	if listed := e.keys(); !sameKeys(listed, keys) {
		t.Errorf("the agent lists %v, want %v", listed, keys)
	}
	e.signEach(keys)
	if cert := e.certificates()[0x9a]; cert != nil {
		t.Error("slot 9a has a certificate after setup")
	}
	// KeyInfo requires GET METADATA (>= 5.3) to inspect the public key.
	if !e.metadata() {
		return
	}
	yk := e.otherProgram()
	if err := yk.Begin(); err != nil {
		t.Fatal(err)
	}
	defer yk.End()
	info, err := yk.KeyInfo(piv.SlotAuthentication)
	if err != nil {
		t.Fatal(err)
	}
	if !key.(*ecdsa.PublicKey).Equal(info.PublicKey) {
		t.Error("the key in slot 9a changed")
	}
}

// TestSetupOtherKey verifies that a third-party key in slot 9a is still served
// but does not satisfy setup's own key list.
func TestSetupOtherKey(t *testing.T) { eachFirmware(t, testSetupOtherKey) }

func testSetupOtherKey(t *testing.T, e *env) {
	yk := e.open()
	mk := piv.DefaultManagementKey
	if e.fips57() {
		mk = e.otherToolAccess(yk, "hunter22", true)
	}
	pub, err := yk.GenerateKey(mk, piv.SlotAuthentication, piv.Key{
		Algorithm:   piv.AlgorithmEC384,
		PINPolicy:   piv.PINPolicyOnce,
		TouchPolicy: piv.TouchPolicyNever,
	})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := otherToolCertificate(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := yk.SetCertificate(mk, piv.SlotAuthentication, cert); err != nil {
		t.Fatal(err)
	}
	yk.Close()
	other, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}

	keys := e.setupAfterOtherKey()
	// The third-party P-384 key sorts after setup's own P-384 key.
	if got, want := keyTypes(keys), append(e.defaultTypes(), ssh.KeyAlgoECDSA384); !slices.Equal(got, want) {
		t.Fatalf("setup printed keys of types %v, want %v", got, want)
	}
	if last := keys[len(keys)-1]; !bytes.Equal(last.Marshal(), other.Marshal()) {
		t.Error("the key of the other tool is not the last one")
	}
	if first := e.keys()[0]; !bytes.Equal(first.Blob, other.Marshal()) {
		t.Error("the first key of the agent is not the key of the other tool")
	}
	if listed := e.keys(); !sameKeys(listed, keys) {
		t.Errorf("the agent lists %v, want %v", listed, keys)
	}
	for _, k := range keys {
		if err := e.sign(k); err != nil {
			t.Errorf("signature with the %s key: %v", k.Type(), err)
		}
	}
	if out, err := e.typeSetup(); err != nil || !strings.Contains(out, "This YubiKey is already set up") {
		t.Errorf("setup of the completed YubiKey: %v\n%s", err, out)
	}
}

// TestSetupUnknownKey verifies that setup skips a slot holding an
// uncertificated key whose algorithm internal/piv cannot parse (X25519).
func TestSetupUnknownKey(t *testing.T) { eachFirmware(t, testSetupUnknownKey) }

func testSetupUnknownKey(t *testing.T, e *env) {
	if !e.ed25519() {
		t.Skip("this firmware has no X25519 keys")
	}
	resp := e.generateX25519(e.retired(0x82))
	if !e.x25519() {
		if !bytes.Equal(resp, []byte{0x6a, 0x80}) {
			t.Errorf("generating an X25519 key: %x, want 6a80", resp)
		}
		return
	}
	if len(resp) != 39 || !bytes.HasSuffix(resp, []byte{0x90, 0x00}) {
		t.Fatalf("generating an X25519 key: %x", resp)
	}
	pub := resp[5:37]
	keys := e.setup("hunter22")
	if got, want := keyTypes(keys), e.defaultTypes(); !slices.Equal(got, want) {
		t.Fatalf("setup printed keys of types %v, want %v", got, want)
	}
	e.signEach(keys)
	if cert := e.certificates()[0x82]; cert != nil {
		t.Error("setup used the slot of the X25519 key")
	}

	c, err := e.agent.client.Backend.Connect(e.reader(), piv.Shared)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(piv.LeaveCard)
	selectPIV := []byte{0x00, 0xa4, 0x04, 0x00, 0x05, 0xa0, 0x00, 0x00, 0x03, 0x08}
	if _, err := c.Transmit(selectPIV); err != nil {
		t.Fatal(err)
	}
	// Verify slot 82's GET METADATA response still contains the X25519 public key.
	resp, err = c.Transmit([]byte{0x00, 0xf7, 0x00, 0x82})
	if err != nil || !bytes.Contains(resp, pub) {
		t.Errorf("the metadata of slot 82 is %x, %v, want the X25519 key %x", resp, err, pub)
	}
}

func TestSetupKeys(t *testing.T) { eachFirmware(t, testSetupKeys) }

func testSetupKeys(t *testing.T, e *env) {
	keys := e.setup("hunter22")
	if got, want := keyTypes(keys), e.defaultTypes(); !slices.Equal(got, want) {
		t.Fatalf("setup printed keys of types %v, want %v", got, want)
	}
	if listed := e.keys(); !sameKeys(listed, keys) {
		t.Errorf("the agent lists %v, want %v", listed, keys)
	}
	e.signEach(keys)
	if got := e.prompts(); len(got) != 1 {
		t.Errorf("the user was asked for the PIN %d times, want once", len(got))
	}

	certs := e.certificates()
	if len(certs) != len(keys) {
		t.Errorf("the YubiKey has %d certificates, want one for each of the %d keys", len(certs), len(keys))
	}
	if certs[0x9a] != nil {
		t.Error("slot 9a has a certificate, with no 256-bit key asked for")
	}
	// On firmware with ML-DSA, the ML-DSA half should be in the slot.
	mldsaSlot := false
	for _, cert := range certs {
		if _, ok := cert.PublicKey.(*mldsa.PublicKey); ok {
			mldsaSlot = true
		}
	}
	if mldsaSlot != e.mldsa() {
		t.Errorf("a slot holds an ML-DSA key: %v, want %v", mldsaSlot, e.mldsa())
	}
}

func TestSetupNewWeakKey(t *testing.T) { eachFirmware(t, testSetupNewWeakKey) }

func testSetupNewWeakKey(t *testing.T, e *env) {
	e.weakKey = true
	keys := e.setup("hunter22")
	if got, want := keyTypes(keys), append(e.defaultTypes(), e.weakType()); !slices.Equal(got, want) {
		t.Fatalf("setup printed keys of types %v, want %v", got, want)
	}
	if listed := e.keys(); !sameKeys(listed, keys) {
		t.Errorf("the agent lists %v, want %v", listed, keys)
	}
	e.signEach(keys)
	cert := e.certificates()[0x9a]
	if cert == nil {
		t.Fatal("slot 9a has no certificate")
	}
	weak, err := ssh.NewPublicKey(cert.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(weak.Marshal(), keys[len(keys)-1].Marshal()) {
		t.Error("the key in slot 9a is not the 256-bit key that setup printed")
	}
}

func TestSetupWeakKey(t *testing.T) { eachFirmware(t, testSetupWeakKey) }

func testSetupWeakKey(t *testing.T, e *env) {
	keys := e.setup("hunter22")
	mk := e.managementKey("hunter22")
	e.weakKey = true

	// Cancelling at the PIN prompt leaves the card unchanged.
	if out, err := e.typeSetup(); err == nil {
		t.Fatalf("setup added a key without the PIN:\n%s", out)
	}
	if listed := e.keys(); !sameKeys(listed, keys) {
		t.Errorf("after a setup without the PIN the agent lists %v, want %v", listed, keys)
	}

	out, err := e.typeSetup("hunter22")
	if err != nil {
		t.Fatalf("setup failed: %v\n%s", err, out)
	}
	if strings.Contains(out, pukNotice) {
		t.Errorf("setup says that it couldn't set the PUK that it set before:\n%s", out)
	}
	if got := e.pukTries("hunter22"); got != 3 {
		t.Errorf("after setup, the PUK has %d tries left, want 3", got)
	}
	printed := publicKeys(out)
	if got, want := keyTypes(printed), append(e.defaultTypes(), e.weakType()); !slices.Equal(got, want) {
		t.Fatalf("setup printed keys of types %v, want %v", got, want)
	}
	if !samePublicKeys(printed[:len(keys)], keys) {
		t.Error("setup changed the keys that the YubiKey had")
	}
	if listed := e.keys(); !sameKeys(listed, printed) {
		t.Errorf("the agent lists %v, want %v", listed, printed)
	}
	e.signEach(printed)
	if !bytes.Equal(e.managementKey("hunter22"), mk) {
		t.Error("setup changed the management key")
	}

	// Subsequent runs report already set up, with or without the flag.
	for _, weak := range []bool{true, false} {
		e.weakKey = weak
		out, err := e.typeSetup()
		if err != nil || !strings.Contains(out, "This YubiKey is already set up") {
			t.Errorf("setup of the completed YubiKey: %v\n%s", err, out)
		}
		if again := publicKeys(out); !samePublicKeys(again, printed) {
			t.Errorf("setup of the completed YubiKey printed %v, want %v", again, printed)
		}
	}
}

// TestSetupInterrupted verifies that setup resumes after an interrupted run,
// keeping existing keys and skipping slots that hold an uncertificated key.
func TestSetupInterrupted(t *testing.T) { eachFirmware(t, testSetupInterrupted) }

func testSetupInterrupted(t *testing.T, e *env) {
	// Simulate a setup interrupted after writing the first key and generating
	// a second key without its certificate.
	firstType := ssh.KeyAlgoMLDSA44Ed25519
	if !e.ed25519() {
		firstType = ssh.KeyAlgoMLDSA87P384
	}
	yk := e.open()
	mk := e.otherToolAccess(yk, "hunter22", true)
	if err := yk.VerifyPIN("hunter22"); err != nil {
		t.Fatal(err)
	}
	first, err := makeKey(yk, mk, e.retired(0x82), firstType, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	stranded, err := yk.GenerateKey(mk, e.retired(0x83), piv.Key{
		Algorithm:   piv.AlgorithmEC384,
		PINPolicy:   piv.PINPolicyOnce,
		TouchPolicy: keyTouchPolicy,
	})
	if err != nil {
		t.Fatal(err)
	}
	yk.CloseWith(piv.ResetCard)

	out, err := e.typeSetup("hunter22")
	if err != nil {
		t.Fatalf("setup failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "This YubiKey is partially set up") {
		t.Errorf("setup doesn't explain why it asks for the PIN:\n%s", out)
	}
	keys := publicKeys(out)
	if got, want := keyTypes(keys), e.defaultTypes(); !slices.Equal(got, want) {
		t.Fatalf("setup printed keys of types %v, want %v", got, want)
	}
	if !slices.ContainsFunc(keys, func(k ssh.PublicKey) bool {
		return bytes.Equal(k.Marshal(), first.Marshal())
	}) {
		t.Error("setup didn't keep the key that the YubiKey had")
	}
	if listed := e.keys(); !sameKeys(listed, keys) {
		t.Errorf("the agent lists %v, want %v", listed, keys)
	}
	e.signEach(keys)
	if out, err := e.typeSetup(); err != nil || !strings.Contains(out, "This YubiKey is already set up") {
		t.Errorf("setup of the completed YubiKey: %v\n%s", err, out)
	}

	if cert := e.certificates()[0x83]; cert != nil {
		t.Error("setup used the slot of the key with no certificate")
	}
	// KeyInfo requires GET METADATA (>= 5.3) to inspect the public key.
	if !e.metadata() {
		return
	}
	other := e.otherProgram()
	if err := other.Begin(); err != nil {
		t.Fatal(err)
	}
	defer other.End()
	info, err := other.KeyInfo(e.retired(0x83))
	if err != nil {
		t.Fatal(err)
	}
	if !stranded.(*ecdsa.PublicKey).Equal(info.PublicKey) {
		t.Error("the key with no certificate changed")
	}
}

// TestSetupNoRoom verifies that setup fails before prompting for a PIN when
// all retired slots are occupied.
func TestSetupNoRoom(t *testing.T) { eachFirmware(t, testSetupNoRoom) }

func testSetupNoRoom(t *testing.T, e *env) {
	yk := e.open()
	for key := uint32(0x82); key <= 0x95; key++ {
		pub, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := otherToolCertificate(pub.Public())
		if err != nil {
			t.Fatal(err)
		}
		if err := yk.SetCertificate(piv.DefaultManagementKey, e.retired(key), cert); err != nil {
			t.Fatal(err)
		}
	}
	yk.CloseWith(piv.ResetCard)

	asked := false
	e.onSetupPIN = func() { asked = true }
	out, err := e.typeSetup("hunter22", "hunter22")
	if err == nil {
		t.Fatalf("setup worked with no slot left:\n%s", out)
	}
	if asked {
		t.Error("setup asked for a PIN that it has no use for")
	}
	yk = e.open()
	defer yk.Close()
	if err := yk.AuthenticateManagementKey(piv.DefaultManagementKey); err != nil {
		t.Errorf("after the refused setup, the default management key: %v", err)
	}
}

// TestSetupManagementKey verifies that setup stores a non-default management
// key in PIN-protected metadata and uses 3DES where supported.
func TestSetupManagementKey(t *testing.T) { eachFirmware(t, testSetupManagementKey) }

func testSetupManagementKey(t *testing.T, e *env) {
	e.setup("hunter22")
	yk, err := openYK(&e.agent.client, piv.Exclusive)
	if err != nil {
		t.Fatal(err)
	}
	m, err := yk.Metadata("hunter22")
	if err != nil || m.ManagementKey == nil {
		t.Fatalf("Metadata() = %+v, %v, want the management key", m, err)
	}
	if bytes.Equal(*m.ManagementKey, piv.DefaultManagementKey) {
		t.Error("the management key is the default one")
	}
	if _, err := yk.GenerateKey(*m.ManagementKey, piv.SlotSignature, piv.Key{
		Algorithm:   piv.AlgorithmEC256,
		PINPolicy:   piv.PINPolicyOnce,
		TouchPolicy: piv.TouchPolicyNever,
	}); err != nil {
		t.Errorf("GenerateKey with the stored management key: %v", err)
	}
	yk.Close()

	if !e.metadata() {
		return
	}
	// GET METADATA for slot 9b begins with tag 0x01, len 0x01, algorithm.
	c, err := e.agent.client.Backend.Connect(e.reader(), piv.Shared)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(piv.LeaveCard)
	selectPIV := []byte{0x00, 0xa4, 0x04, 0x00, 0x05, 0xa0, 0x00, 0x00, 0x03, 0x08}
	if _, err := c.Transmit(selectPIV); err != nil {
		t.Fatal(err)
	}
	// Use 3DES for age-plugin-yubikey compatibility on 4.3.7, 5.4.3 (FIPS or
	// not), and 5.7.1. Firmware 5.7.4 FIPS and YubiKey 6 use AES-192 instead.
	alg, name := byte(0x03), "Triple DES"
	if !e.tdes() {
		alg, name = 0x0a, "AES-192"
	}
	resp, err := c.Transmit([]byte{0x00, 0xf7, 0x00, 0x9b})
	if err != nil || len(resp) < 3 || resp[0] != 0x01 || resp[2] != alg {
		t.Errorf("the metadata of the management key is %x, %v, want %s", resp, err, name)
	}
}

// TestSetupYubiKeyManager verifies that setup sets the pivman flag so YubiKey
// Manager knows to read the management key from PIN-protected metadata.
func TestSetupYubiKeyManager(t *testing.T) { eachFirmware(t, testSetupYubiKeyManager) }

func testSetupYubiKeyManager(t *testing.T, e *env) {
	e.setup("hunter22")
	yk := e.otherProgram()
	if err := yk.Begin(); err != nil {
		t.Fatal(err)
	}
	defer yk.End()
	if stored, err := yk.ManagementKeyStored(); err != nil || !stored {
		t.Errorf("after setup, ManagementKeyStored() = %v, %v, want true", stored, err)
	}
}

func TestUnsignedCertificate(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	ext, err := pivhybrid.Extension(stored.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	cert, err := newUnsignedCertificate(key.Public(), ext)
	if err != nil {
		t.Fatal(err)
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		t.Error("the certificate has another public key")
	}
	if got, err := pivhybrid.StoredPublicKey(cert); err != nil || !stored.PublicKey().Equal(got) {
		t.Errorf("the certificate doesn't have the extension: %v", err)
	}
	if !slices.Equal(cert.Issuer.Organization, []string{"yubikey-agent"}) {
		t.Errorf("the issuer is %v", cert.Issuer)
	}
	if !bytes.Equal(cert.RawIssuer, cert.RawSubject) {
		t.Errorf("the issuer %v is not the subject %v", cert.Issuer, cert.Subject)
	}
	if cert.Version != 3 || cert.SerialNumber.Sign() <= 0 || !cert.NotBefore.Before(cert.NotAfter) {
		t.Errorf("version %d, serial number %v, valid from %v to %v", cert.Version, cert.SerialNumber, cert.NotBefore, cert.NotAfter)
	}

	// Verify DER validity encoding: UTCTime (Z, no offset) before 2050 and
	// GeneralizedTime from 2050 on.
	notBefore := []byte(cert.NotBefore.UTC().Format("060102150405Z"))
	notAfter := []byte(cert.NotAfter.UTC().Format("20060102150405Z"))
	validity := append([]byte{0x30, 0x20, 0x17, 0x0d}, notBefore...)
	validity = append(append(validity, 0x18, 0x0f), notAfter...)
	if !bytes.Contains(cert.RawTBSCertificate, validity) {
		t.Errorf("the certificate doesn't have the validity %x (%s to %s) in DER", validity, notBefore, notAfter)
	}

	// id-alg-unsigned (1.3.6.1.5.5.7.6.36) with no parameters and an empty signature.
	unsigned := []byte{0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x24}
	if !bytes.HasSuffix(cert.Raw, append(unsigned, 0x03, 0x01, 0x00)) {
		t.Errorf("the certificate ends with %x, want the algorithm of an unsigned certificate and an empty signature", cert.Raw[len(cert.Raw)-20:])
	}
	// The same AlgorithmIdentifier must appear in TBSCertificate.
	if !bytes.Contains(cert.RawTBSCertificate[:40], unsigned) {
		t.Errorf("the signed part starts with %x, want the algorithm of an unsigned certificate in it", cert.RawTBSCertificate[:40])
	}
}

func TestMakeKey(t *testing.T) { eachFirmware(t, testMakeKey) }

func testMakeKey(t *testing.T, e *env) {
	yk := e.open()
	e.testCredentials(yk)
	if err := yk.VerifyPIN(testPIN); err != nil {
		t.Fatal(err)
	}
	// Provision weakest first across consecutive retired slots.
	var made []ssh.PublicKey
	for i, keyType := range []string{
		ssh.KeyAlgoECDSA256, ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA384,
		ssh.KeyAlgoMLDSA44Ed25519, ssh.KeyAlgoMLDSA87P384,
	} {
		slot, _ := piv.RetiredKeyManagementSlot(0x82 + uint32(i))
		key, err := makeKey(yk, testKey, slot, keyType, io.Discard)
		if needs := strings.Contains(keyType, "ed25519"); needs && !e.ed25519() {
			if err == nil {
				t.Errorf("makeKey(%s) worked on a YubiKey without Ed25519", keyType)
			}
			continue
		}
		if err != nil {
			t.Fatalf("makeKey(%s): %v", keyType, err)
		}
		if key.Type() != keyType {
			t.Errorf("makeKey(%s) returned a %s key", keyType, key.Type())
		}
		cert, err := yk.Certificate(slot)
		if err != nil {
			t.Fatal(err)
		}
		if len(cert.Signature) != 0 {
			t.Errorf("the certificate of the %s key is signed", keyType)
		}
		// On firmware with ML-DSA, the ML-DSA half of hybrids should be the slot key.
		if _, inSlot := cert.PublicKey.(*mldsa.PublicKey); inSlot != (e.mldsa() && strings.Contains(keyType, "mldsa")) {
			t.Errorf("the %s key has a %T in the slot", keyType, cert.PublicKey)
		}
		made = append(made, key)
	}
	yk.CloseWith(piv.ResetCard)

	keys := e.keys()
	if len(keys) != len(made) {
		t.Fatalf("the agent lists %d keys, want the %d that makeKey returned", len(keys), len(made))
	}
	// The agent lists the most compatible keys first.
	for i, key := range made {
		if !bytes.Equal(keys[i].Blob, key.Marshal()) {
			t.Errorf("key %d of the agent is a %s key, want the %s key that makeKey returned", i, keys[i].Format, key.Type())
		}
		touches := e.touches()
		if err := e.sign(key); err != nil {
			t.Errorf("signature with the %s key: %v", key.Type(), err)
		}
		if got := e.touches() - touches; got != e.touchesPerSignature() {
			t.Errorf("a signature with the %s key took %d touches, want %d", key.Type(), got, e.touchesPerSignature())
		}
	}
	if got := e.prompts(); len(got) != 1 {
		t.Errorf("the user was asked for the PIN %d times, want once", len(got))
	}
}

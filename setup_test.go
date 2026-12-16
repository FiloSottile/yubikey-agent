// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file or at
// https://developers.google.com/open-source/licenses/bsd

package main

import (
	"bytes"
	"crypto/ecdsa"
	"strings"
	"testing"

	"filippo.io/yubikey-agent/internal/piv"
)

// TestSetupTwice verifies that setup refuses an already-configured YubiKey
// without disturbing its existing key or PIN.
func TestSetupTwice(t *testing.T) {
	eachFirmware(t, func(t *testing.T, e *env) {
		keys := e.setup("hunter22")
		out, err := e.runSetup("hunter33", "hunter33")
		if err == nil {
			t.Fatalf("the second setup worked:\n%s", out)
		}
		if !strings.Contains(err.Error(), "--really-delete-all-piv-keys") {
			t.Errorf("the error doesn't say how to start over: %v", err)
		}
		if listed := e.keys(); !sameKeys(listed, keys) {
			t.Errorf("after a refused setup the agent lists %v, want %v", listed, keys)
		}
		if err := e.sign(keys[0]); err != nil {
			t.Errorf("signature with the PIN of the first setup: %v", err)
		}
	})
}

// TestSetupBadPIN verifies that setup rejects invalid or mismatched PINs
// without modifying the YubiKey.
func TestSetupBadPIN(t *testing.T) {
	eachFirmware(t, func(t *testing.T, e *env) {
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
	})
}

// TestSetupReset verifies that reset requires explicit confirmation and allows
// re-running setup to generate a new key and PIN.
func TestSetupReset(t *testing.T) {
	eachFirmware(t, func(t *testing.T, e *env) {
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
	})
}

// TestSetupKeyNoCertificate verifies that setup refuses to overwrite an
// uncertificated key in slot 9a on firmware supporting GET METADATA.
func TestSetupKeyNoCertificate(t *testing.T) {
	eachFirmware(t, func(t *testing.T, e *env) {
		if !e.metadata() {
			t.Skip("this firmware can't tell that a slot holds a key")
		}
		key := e.otherProgramKey()
		out, err := e.runSetup("hunter22", "hunter22")
		if err == nil {
			t.Fatalf("setup replaced a key:\n%s", out)
		}
		if !strings.Contains(err.Error(), "--really-delete-all-piv-keys") {
			t.Errorf("the error doesn't say how to start over: %v", err)
		}
		if strings.Contains(out, "PIN") {
			t.Errorf("setup asked for a PIN before it refused:\n%s", out)
		}

		yk, err := openYK(&e.agent.client, piv.Exclusive)
		if err != nil {
			t.Fatal(err)
		}
		info, err := yk.KeyInfo(piv.SlotAuthentication)
		yk.Close()
		if err != nil {
			t.Fatal(err)
		}
		if !key.(*ecdsa.PublicKey).Equal(info.PublicKey) {
			t.Error("the key in slot 9a changed")
		}

		if err := e.runReset("delete"); err != nil {
			t.Fatalf("reset: %v", err)
		}
		if err := e.sign(e.setup("hunter22")[0]); err != nil {
			t.Errorf("signature after reset and setup: %v", err)
		}
	})
}

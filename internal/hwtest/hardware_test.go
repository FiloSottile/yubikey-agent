// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build hardware

package hwtest

import (
	"errors"
	"testing"

	"filippo.io/yubikey-agent/internal/piv"
)

func TestMain(m *testing.M) {
	Main(m)
}

// TestKeys logs all connected test keys without modifying them.
func TestKeys(t *testing.T) {
	for _, k := range Keys(t) {
		t.Logf("test key %v on reader %q", k, k.reader)
	}
}

// TestHardwareReset resets each connected test key and verifies it returns to
// factory defaults.
func TestHardwareReset(t *testing.T) {
	for _, k := range Keys(t) {
		t.Run(k.String(), func(t *testing.T) {
			k.Reset(t)
			yk := k.Open(t)
			if n, err := yk.Retries(); err != nil || n != 3 {
				t.Errorf("Retries() = %d, %v", n, err)
			}
			if err := yk.VerifyPIN(piv.DefaultPIN); err != nil {
				t.Errorf("the default PIN: %v", err)
			}
			if err := yk.SetPUK(piv.DefaultPUK, piv.DefaultPUK); err != nil {
				t.Errorf("the default PUK: %v", err)
			}
			if _, err := yk.Certificate(piv.SlotAuthentication); !errors.Is(err, piv.ErrNotFound) {
				t.Errorf("Certificate() of an empty slot: %v", err)
			}
		})
	}
}

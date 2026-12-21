// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package hwtest

import (
	"crypto"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"testing"

	"filippo.io/yubikey-agent/internal/fakeyk"
	"filippo.io/yubikey-agent/internal/piv"
)

// fakeKeys wraps fake cards as *Keys via enumerate, simulating connected
// hardware test keys.
func fakeKeys(t *testing.T, cards ...*fakeyk.Card) []*Key {
	t.Helper()
	var allowed []uint32
	for _, card := range cards {
		allowed = append(allowed, card.Serial())
	}
	keys, err := enumerate(fakeyk.NewBackend(cards...), allowed)
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

func TestPair(t *testing.T) {
	eachFirmware(t, func(t *testing.T, fw *fakeyk.Firmware) {
		k := fakeKeys(t, fakeyk.NewTest(t, fw, testKey))[0]
		// Change the PIN before Pair to verify that Pair resets the key.
		yk := k.Open(t)
		if err := yk.SetPIN(piv.DefaultPIN, "abcdefgh"); err != nil {
			t.Fatal(err)
		}
		yk.Close()

		runs := 0
		k.Pair(t, func(t *testing.T, c Card) {
			runs++
			if readers, err := c.Backend.Readers(); err != nil || !slices.Equal(readers, []string{k.Reader()}) {
				t.Errorf("Readers() = %q, %v, want %q", readers, err, k.Reader())
			}
			yk := open(t, c.Backend)
			if serial, err := yk.Serial(); err != nil || serial != k.Serial {
				t.Errorf("Serial() = %d, %v, want %d", serial, err, k.Serial)
			}
			if err := yk.VerifyPIN(piv.DefaultPIN); err != nil {
				t.Errorf("the default PIN: %v", err)
			}
		})
		if runs != 2 {
			t.Errorf("Pair ran the test %d times, want twice", runs)
		}
	})
}

// TestPairUntouched verifies that Pair disables touch on the paired fake card
// so TouchPolicyAlways signing fails identically on both runs.
func TestPairUntouched(t *testing.T) {
	card := fakeyk.NewTest(t, fakeyk.Firmware571, testKey)
	card.SetTouch(false)
	k := fakeKeys(t, card)[0]
	k.Pair(t, func(t *testing.T, c Card) {
		yk := open(t, c.Backend)
		if _, err := yk.Serial(); err != nil {
			t.Fatal(err)
		}
		pub, err := yk.GenerateKey(piv.DefaultManagementKey, piv.SlotAuthentication, piv.Key{
			Algorithm:   piv.AlgorithmEC256,
			PINPolicy:   piv.PINPolicyNever,
			TouchPolicy: piv.TouchPolicyAlways,
		})
		if err != nil {
			t.Fatal(err)
		}
		priv, err := yk.PrivateKey(piv.SlotAuthentication, pub)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := priv.(crypto.Signer).Sign(rand.Reader, make([]byte, 32), crypto.SHA256); err == nil {
			t.Error("a signature that needs a touch worked")
		}
	})
}

func TestPairAll(t *testing.T) {
	keys := fakeKeys(t, fakeyk.NewTest(t, fakeyk.Firmware437, testKey),
		fakeyk.NewTest(t, fakeyk.Firmware571, testKey+1))
	PairAll(t, keys, func(t *testing.T, cs []Card) {
		if len(cs) != len(keys) {
			t.Fatalf("PairAll gave %d cards for %d keys", len(cs), len(keys))
		}
		for i, c := range cs {
			if readers, err := c.Backend.Readers(); err != nil || !slices.Equal(readers, []string{keys[i].Reader()}) {
				t.Errorf("card %d: Readers() = %q, %v, want %q", i, readers, err, keys[i].Reader())
			}
			if serial, err := open(t, c.Backend).Serial(); err != nil || serial != keys[i].Serial {
				t.Errorf("card %d: Serial() = %d, %v, want %d", i, serial, err, keys[i].Serial)
			}
		}
	})
}

// TestPairMismatch verifies that pair reports diverging APDU responses unless
// Unordered was called beforehand.
func TestPairMismatch(t *testing.T) {
	for _, unordered := range []bool{false, true} {
		// k uses Firmware437NotSupported (GET METADATA returns 6a81), while
		// pair pairs it with the standard Firmware437 profile (returns 6d00).
		// Both map to errors.ErrUnsupported, so the callback passes on both
		// runs and only APDU comparison detects the divergence.
		k := fakeKeys(t, fakeyk.NewTest(t, fakeyk.Firmware437NotSupported, testKey))[0]
		err := pair(t, []*Key{k}, func(t *testing.T, cs []Card) {
			yk := open(t, cs[0].Backend)
			if unordered {
				cs[0].Unordered()
			}
			if _, err := yk.PUKDefault(); !errors.Is(err, errors.ErrUnsupported) {
				t.Errorf("PUKDefault() = %v, want ErrUnsupported", err)
			}
		})
		switch {
		case unordered && err != nil:
			t.Errorf("pair() after Unordered = %v", err)
		case !unordered && (err == nil || !strings.Contains(err.Error(), "the key answered 6a81, and the fake 6d00")):
			t.Errorf("pair() = %v, want a mismatch", err)
		}
	}
}

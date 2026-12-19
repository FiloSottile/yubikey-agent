// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package hwtest

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"slices"
	"testing"

	"filippo.io/yubikey-agent/internal/piv"
)

// PIN is the PIN and PUK configured on idle test keys between test runs.
const PIN = "testtest"

// Key represents a connected, allowlisted hardware test YubiKey.
type Key struct {
	Serial  uint32
	Version piv.Version
	FIPS    bool

	reader  string
	allowed []uint32
	backend piv.Backend
	used    bool

	// creds tracks the last PIN, PUK, and management key observed on backend.
	creds credentials
}

// String returns the key's firmware version and serial number.
func (k *Key) String() string {
	if k.FIPS {
		return fmt.Sprintf("%d.%d.%d FIPS #%d", k.Version.Major, k.Version.Minor, k.Version.Patch, k.Serial)
	}
	return fmt.Sprintf("%d.%d.%d #%d", k.Version.Major, k.Version.Minor, k.Version.Patch, k.Serial)
}

// Backend returns a guarded [piv.Backend] scoped exclusively to this key.
//
// Connections start read-only and reject mutating commands until the key's
// serial number is read (for example via [piv.YubiKey.Serial] or [Key.Open]).
func (k *Key) Backend() piv.Backend {
	k.used = true
	return k.backend
}

// Reader returns the PC/SC reader name for this key.
func (k *Key) Reader() string { return k.reader }

// Open connects to the key, verifies its serial number to unlock writes, and
// registers Close with t.Cleanup.
func (k *Key) Open(t testing.TB) *piv.YubiKey {
	t.Helper()
	yk, err := k.open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { yk.Close() })
	return yk
}

func (k *Key) open() (*piv.YubiKey, error) {
	client := &piv.Client{Backend: k.Backend()}
	yk, err := client.Open(k.reader)
	if err != nil {
		return nil, fmt.Errorf("hwtest: opening key %v: %w", k, err)
	}
	if _, err := yk.Serial(); err != nil {
		yk.Close()
		return nil, fmt.Errorf("hwtest: reading the serial number of key %v: %w", k, err)
	}
	return yk, nil
}

// Reset wipes the key's PIV applet back to factory defaults (no keys, default
// PIN, PUK, and management key).
func (k *Key) Reset(t testing.TB) {
	t.Helper()
	if err := k.reset(false); err != nil {
		t.Fatal(err)
	}
}

// reset wipes the key's PIV applet. If rest is true, it also sets the PIN and
// PUK to [PIN] to leave the key in the idle state between runs.
func (k *Key) reset(rest bool) error {
	yk, err := k.open()
	if err != nil {
		return err
	}
	defer yk.Close()

	// Re-verify the serial number right before wiping, independent of the
	// underlying APDU guard.
	serial, err := yk.Serial()
	if err != nil {
		return fmt.Errorf("hwtest: reading the serial number of key %v: %w", k, err)
	}
	if serial != k.Serial || !slices.Contains(k.allowed, serial) {
		return fmt.Errorf("hwtest: not resetting the card with serial number %d: %w", serial, errNotTestKey)
	}

	if err := yk.Reset(); err != nil {
		return fmt.Errorf("hwtest: resetting key %v: %w", k, err)
	}
	if !rest {
		return nil
	}
	if err := yk.SetPIN(piv.DefaultPIN, PIN); err != nil {
		return fmt.Errorf("hwtest: setting the PIN of key %v: %w", k, err)
	}
	if err := yk.SetPUK(piv.DefaultPUK, PIN); err != nil {
		return fmt.Errorf("hwtest: setting the PUK of key %v: %w", k, err)
	}
	return nil
}

// isFIPS checks for the FIPS extension in the PIV attestation certificate.
func isFIPS(yk *piv.YubiKey) (bool, error) {
	obj, err := yk.Object(0x5fff01)
	if errors.Is(err, piv.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	tag, _, der, _, ok := readTLV(obj)
	if !ok || tag != 0x70 {
		return false, errors.New("invalid attestation certificate object")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return false, err
	}
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 3, 10}) {
			return true, nil
		}
	}
	return false, nil
}

// enumerate discovers all readers on b using read-only commands and returns
// them as Keys. It fails if any reader holds a card that cannot be identified
// or whose serial number is not in allowed.
func enumerate(b piv.Backend, allowed []uint32) ([]*Key, error) {
	readOnly := &guard{b: b}
	readers, err := readOnly.Readers()
	if err != nil {
		return nil, fmt.Errorf("hwtest: listing smart card readers: %w", err)
	}

	var keys []*Key
	for _, reader := range readers {
		client := &piv.Client{Backend: readOnly}
		yk, err := client.Open(reader)
		if err != nil {
			return nil, fmt.Errorf("hwtest: reader %q: %w: %w", reader, err, errNotTestKey)
		}
		serial, err := yk.Serial()
		if err != nil {
			yk.Close()
			return nil, fmt.Errorf("hwtest: reader %q: reading the serial number: %w: %w", reader, err, errNotTestKey)
		}
		if !slices.Contains(allowed, serial) {
			yk.Close()
			return nil, fmt.Errorf("hwtest: reader %q: YubiKey with serial number %d: %w", reader, serial, errNotTestKey)
		}
		if slices.ContainsFunc(keys, func(k *Key) bool { return k.Serial == serial }) {
			yk.Close()
			return nil, fmt.Errorf("hwtest: reader %q: second card with serial number %d", reader, serial)
		}
		version, err := yk.Version()
		if err != nil {
			yk.Close()
			return nil, fmt.Errorf("hwtest: reader %q: %w", reader, err)
		}
		fips, err := isFIPS(yk)
		yk.Close()
		if err != nil {
			return nil, fmt.Errorf("hwtest: reader %q: checking FIPS status: %w", reader, err)
		}

		k := &Key{Serial: serial, Version: version, FIPS: fips, reader: reader, allowed: allowed}
		k.backend = &guard{b: b, reader: reader, serial: serial, creds: &k.creds}
		keys = append(keys, k)
	}
	return keys, nil
}

// finish handles post-test cleanup for all keys used during a test run.
//
// If passed is true, each used key is reset to the idle state (PIV reset, PIN
// and PUK set to [PIN], default management key). Otherwise, keys are left
// untouched for inspection and their last observed credentials are written to w.
func finish(keys []*Key, passed bool, w io.Writer) error {
	var errs []error
	for _, k := range keys {
		if !k.used {
			continue
		}
		if passed {
			errs = append(errs, k.reset(true))
			continue
		}
		fmt.Fprintf(w, "hwtest: key %v was not reset\n", k)
		fmt.Fprintf(w, "hwtest: it was left with %v\n", &k.creds)
	}
	return errors.Join(errs...)
}

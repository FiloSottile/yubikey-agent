// Copyright 2026 Filippo Valsorda
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package piv_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"filippo.io/yubikey-agent/internal/fakeyk"
	"filippo.io/yubikey-agent/internal/piv"
)

// target is a freshly reset YubiKey under test—either a fake card or, with the
// "hardware" build tag, a physical test key.
type target struct {
	backend piv.Backend
	reader  string
	version piv.Version
	serial  uint32
	// touches returns the number of touch prompts satisfied on the card.
	// It is nil for physical test keys, which cannot be touched automatically.
	touches func() int
}

// clientTests is the test suite run against every fake firmware and physical
// test key.
var clientTests = []struct {
	name string
	test func(t *testing.T, tg target)
}{
	{"Identity", testIdentity},
	{"ManagementKey", testManagementKey},
	{"PINPolicy", testPINPolicy},
	{"WrongPIN", testWrongPIN},
	{"Setup", testSetup},
	{"Algorithms", testAlgorithms},
	{"Reset", testReset},
	{"KeepsPIN", testKeepsPIN},
	{"Ping", testPing},
}

// TestClient runs clientTests against every fake firmware profile.
func TestClient(t *testing.T) {
	for _, fw := range fakeyk.Firmwares() {
		for _, tt := range clientTests {
			t.Run(fw.String()+"/"+tt.name, func(t *testing.T) {
				tt.test(t, fakeTarget(t, fw, 12345678))
			})
		}
	}
}

// fakeTarget creates a fresh fake YubiKey target for fw.
func fakeTarget(t *testing.T, fw *fakeyk.Firmware, serial uint32) target {
	t.Helper()
	card := fakeyk.NewTest(t, fw, serial)
	backend := fakeyk.NewBackend(card)
	readers, err := backend.Readers()
	if err != nil {
		t.Fatal(err)
	}
	return target{
		backend: backend,
		reader:  readers[0],
		version: fw.Version(),
		serial:  serial,
		touches: card.Touches,
	}
}

// connect opens a connection via Client.Open without sending any extra commands.
func (tg target) connect(t *testing.T) *piv.YubiKey {
	t.Helper()
	yk, err := (&piv.Client{Backend: tg.backend}).Open(tg.reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { yk.Close() })
	return yk
}

// open connects to the card and reads its serial number, which unlocks mutating
// commands on guarded hardware test keys.
func (tg target) open(t *testing.T) *piv.YubiKey {
	t.Helper()
	yk := tg.connect(t)
	if serial, err := yk.Serial(); err != nil || serial != tg.serial {
		t.Fatalf("Serial() = %d, %v, want %d", serial, err, tg.serial)
	}
	return yk
}

// prerelease reports whether the PIV applet reports the pre-release sentinel
// version (0.0.1).
func (tg target) prerelease(t *testing.T) bool {
	t.Helper()
	conn, err := tg.backend.Connect(tg.reader)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.Begin(); err != nil {
		t.Fatal(err)
	}
	defer conn.End()
	var resp []byte
	for _, cmd := range [][]byte{
		{0x00, 0xa4, 0x04, 0x00, 0x05, 0xa0, 0x00, 0x00, 0x03, 0x08}, // SELECT PIV
		{0x00, 0xfd, 0x00, 0x00, 0x00},                               // GET VERSION
	} {
		if resp, err = conn.Transmit(cmd); err != nil {
			t.Fatal(err)
		}
	}
	return bytes.Equal(resp, []byte{0x00, 0x00, 0x01, 0x90, 0x00})
}

// atLeast reports whether the target's firmware is at least major.minor.
func (tg target) atLeast(major, minor int) bool {
	return tg.version.Major > major || tg.version.Major == major && tg.version.Minor >= minor
}

// verified reports whether the PIN is currently verified on yk.
func verified(t *testing.T, yk *piv.YubiKey) bool {
	t.Helper()
	n, err := yk.Retries()
	switch {
	case err == nil && n == 3:
		return false
	case err != nil && strings.Contains(err.Error(), "expected error code from empty pin"):
		return true
	}
	t.Fatalf("Retries() = %d, %v", n, err)
	return false
}

var neverKey = piv.Key{
	Algorithm:   piv.AlgorithmEC256,
	PINPolicy:   piv.PINPolicyNever,
	TouchPolicy: piv.TouchPolicyNever,
}

func testIdentity(t *testing.T, tg target) {
	yk := tg.connect(t)
	for range 2 {
		if serial, err := yk.Serial(); err != nil || serial != tg.serial {
			t.Errorf("Serial() = %d, %v, want %d", serial, err, tg.serial)
		}
		if v, err := yk.Version(); err != nil || v != tg.version {
			t.Errorf("Version() = %v, %v, want %v", v, err, tg.version)
		}
	}
	// Confirm the PIV applet remains selected after Serial and Version.
	if verified(t, yk) {
		t.Error("the PIN is verified out of the box")
	}
}

// testManagementKey verifies management key authentication and rotation across
// 3DES and AES key sizes.
func testManagementKey(t *testing.T, tg target) {
	aes := tg.atLeast(5, 4)
	random := func(n int) []byte {
		key := make([]byte, n)
		rand.Read(key)
		return key
	}
	yk := tg.open(t)

	// All firmware versions accept a 24-byte key (AES-192 on >=5.4, 3DES otherwise).
	key24 := random(24)
	if err := yk.SetManagementKey(piv.DefaultManagementKey, key24); err != nil {
		t.Fatal(err)
	}
	if err := yk.SetManagementKey(piv.DefaultManagementKey, key24); err == nil {
		t.Error("the default management key still works")
	}
	if _, err := yk.GenerateKey(key24, piv.SlotAuthentication, neverKey); err != nil {
		t.Errorf("GenerateKey with the new management key: %v", err)
	}
	if err := yk.SetManagementKey(key24, piv.DefaultManagementKey); err != nil {
		t.Fatal(err)
	}

	// 16- and 32-byte keys require AES management key support (>=5.4).
	key16, key32 := random(16), random(32)
	err := yk.SetManagementKey(piv.DefaultManagementKey, key16)
	if !aes {
		if err == nil {
			t.Error("a YubiKey without AES management keys took a key of 16 bytes")
		}
		if _, err := yk.GenerateKey(piv.DefaultManagementKey, piv.SlotAuthentication, neverKey); err != nil {
			t.Errorf("GenerateKey with the default management key, after a key was refused: %v", err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := yk.SetManagementKey(key16, key32); err != nil {
		t.Fatal(err)
	}
	if _, err := yk.GenerateKey(key32, piv.SlotAuthentication, neverKey); err != nil {
		t.Errorf("GenerateKey with a management key of 32 bytes: %v", err)
	}
	if err := yk.SetManagementKey(key32, piv.DefaultManagementKey); err != nil {
		t.Fatal(err)
	}
}

// testPINPolicy verifies that PrivateKey discovers each slot's PIN policy and
// prompts for the PIN the expected number of times.
func testPINPolicy(t *testing.T, tg target) {
	yk := tg.open(t)
	for _, tt := range []struct {
		slot    piv.Slot
		policy  piv.PINPolicy
		prompts int // expected PIN prompts across two signatures
	}{
		{piv.SlotCardAuthentication, piv.PINPolicyNever, 0},
		{piv.SlotAuthentication, piv.PINPolicyOnce, 1},
		{piv.SlotSignature, piv.PINPolicyAlways, 2},
	} {
		pub, err := yk.GenerateKey(piv.DefaultManagementKey, tt.slot, piv.Key{
			Algorithm:   piv.AlgorithmEC256,
			PINPolicy:   tt.policy,
			TouchPolicy: piv.TouchPolicyNever,
		})
		if err != nil {
			t.Fatal(err)
		}
		prompts := 0
		priv, err := yk.PrivateKey(tt.slot, pub, piv.KeyAuth{PINPrompt: func() (string, error) {
			prompts++
			return piv.DefaultPIN, nil
		}})
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256([]byte("hello"))
		for range 2 {
			sig, err := priv.(crypto.Signer).Sign(rand.Reader, digest[:], crypto.SHA256)
			if err != nil {
				t.Fatalf("slot %x: %v", tt.slot.Key, err)
			}
			if !ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), digest[:], sig) {
				t.Errorf("slot %x: the signature doesn't verify", tt.slot.Key)
			}
		}
		if prompts != tt.prompts {
			t.Errorf("slot %x: PINPrompt called %d times, want %d", tt.slot.Key, prompts, tt.prompts)
		}
	}
	if _, err := yk.Certificate(piv.SlotAuthentication); err != piv.ErrNotFound && !bytes.Contains([]byte(fmt.Sprint(err)), []byte("not found")) {
		t.Errorf("Certificate() of a slot without one: %v", err)
	}
}

func testWrongPIN(t *testing.T, tg target) {
	yk := tg.open(t)
	var authErr piv.AuthErr
	if err := yk.VerifyPIN("654321"); !errors.As(err, &authErr) || authErr.Retries != 2 {
		t.Errorf("VerifyPIN with the wrong PIN: %v", err)
	}
	if err := yk.VerifyPIN(piv.DefaultPIN); err != nil {
		t.Fatal(err)
	}
	if !verified(t, yk) {
		t.Error("the PIN is not verified after VerifyPIN")
	}
}

// testSetup exercises the full yubikey-agent -setup flow followed by signing.
func testSetup(t *testing.T, tg target) {
	touch := piv.TouchPolicyNever
	if tg.touches != nil {
		touch = piv.TouchPolicyAlways
	}
	yk := tg.open(t)

	key := make([]byte, 24)
	rand.Read(key)
	if err := yk.SetManagementKey(piv.DefaultManagementKey, key); err != nil {
		t.Fatal(err)
	}
	if err := yk.SetMetadata(key, &piv.Metadata{ManagementKey: &key}); err != nil {
		t.Fatal(err)
	}
	if err := yk.SetPIN(piv.DefaultPIN, "testtest"); err != nil {
		t.Fatal(err)
	}
	if err := yk.SetPUK(piv.DefaultPUK, "testtest"); err != nil {
		t.Fatal(err)
	}
	if _, err := yk.GenerateKey(piv.DefaultManagementKey, piv.SlotAuthentication, neverKey); err == nil {
		t.Error("the default management key still works")
	}
	pub, err := yk.GenerateKey(key, piv.SlotAuthentication, piv.Key{
		Algorithm:   piv.AlgorithmEC256,
		PINPolicy:   piv.PINPolicyOnce,
		TouchPolicy: touch,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := yk.Certificate(piv.SlotAuthentication); !errors.Is(err, piv.ErrNotFound) {
		t.Errorf("Certificate() of an empty slot: %v", err)
	}
	cert := certificate(t, pub)
	if err := yk.SetCertificate(key, piv.SlotAuthentication, cert); err != nil {
		t.Fatal(err)
	}

	// Reconnect and verify all persisted state.
	yk.Close()
	yk = tg.open(t)

	got, err := yk.Certificate(piv.SlotAuthentication)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Raw, cert.Raw) {
		t.Error("Certificate() returned a different certificate")
	}
	m, err := yk.Metadata("testtest")
	if err != nil {
		t.Fatal(err)
	}
	if m.ManagementKey == nil || !bytes.Equal(*m.ManagementKey, key) {
		t.Error("Metadata() didn't return the management key")
	}
	if _, err := yk.AttestationCertificate(); err != nil {
		t.Errorf("AttestationCertificate(): %v", err)
	}

	prompts := 0
	priv, err := yk.PrivateKey(piv.SlotAuthentication, pub, piv.KeyAuth{PINPrompt: func() (string, error) {
		prompts++
		return "testtest", nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("hello"))
	for i := range 2 {
		sig, err := priv.(crypto.Signer).Sign(rand.Reader, digest[:], crypto.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		if !ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), digest[:], sig) {
			t.Error("the signature doesn't verify")
		}
		if tg.touches == nil {
			continue
		}
		if got := tg.touches(); got != i+1 {
			t.Errorf("after %d signatures, the YubiKey was touched %d times", i+1, got)
		}
	}
	// Metadata already verified the PIN on this connection, so PINPolicyOnce
	// should not prompt again.
	if prompts != 0 {
		t.Errorf("PINPrompt called %d times, want 0", prompts)
	}
}

func testAlgorithms(t *testing.T, tg target) {
	yk := tg.open(t)

	pub, err := yk.GenerateKey(piv.DefaultManagementKey, piv.SlotSignature, piv.Key{
		Algorithm:   piv.AlgorithmEC384,
		PINPolicy:   piv.PINPolicyNever,
		TouchPolicy: piv.TouchPolicyNever,
	})
	if err != nil {
		t.Fatal(err)
	}
	priv, err := yk.PrivateKey(piv.SlotSignature, pub, piv.KeyAuth{})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha512.Sum384([]byte("hello"))
	sig, err := priv.(crypto.Signer).Sign(rand.Reader, digest[:], crypto.SHA384)
	if err != nil {
		t.Fatal(err)
	}
	if !ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), digest[:], sig) {
		t.Error("the P-384 signature doesn't verify")
	}

	// Ed25519 was added in firmware 5.7.
	slot, _ := piv.RetiredKeyManagementSlot(0x82)
	pub, err = yk.GenerateKey(piv.DefaultManagementKey, slot, piv.Key{
		Algorithm:   piv.AlgorithmEd25519,
		PINPolicy:   piv.PINPolicyNever,
		TouchPolicy: piv.TouchPolicyNever,
	})
	if !tg.atLeast(5, 7) {
		if err == nil || errors.Is(err, fakeyk.ErrNotModeled) {
			t.Errorf("GenerateKey of an Ed25519 key: %v", err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	priv, err = yk.PrivateKey(slot, pub, piv.KeyAuth{})
	if err != nil {
		t.Fatal(err)
	}
	sig, err = priv.(crypto.Signer).Sign(rand.Reader, []byte("hello"), crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(pub.(ed25519.PublicKey), []byte("hello"), sig) {
		t.Error("the Ed25519 signature doesn't verify")
	}
}

func testReset(t *testing.T, tg target) {
	yk := tg.open(t)

	if err := yk.SetPIN(piv.DefaultPIN, "testtest"); err != nil {
		t.Fatal(err)
	}
	pub, err := yk.GenerateKey(piv.DefaultManagementKey, piv.SlotAuthentication, neverKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := yk.SetCertificate(piv.DefaultManagementKey, piv.SlotAuthentication, certificate(t, pub)); err != nil {
		t.Fatal(err)
	}

	if err := yk.Reset(); err != nil {
		t.Fatal(err)
	}
	if err := yk.VerifyPIN(piv.DefaultPIN); err != nil {
		t.Errorf("the default PIN after a reset: %v", err)
	}
	if _, err := yk.Certificate(piv.SlotAuthentication); !errors.Is(err, piv.ErrNotFound) {
		t.Errorf("Certificate() after a reset: %v", err)
	}
}

// certificate creates a self-signed X.509 certificate for pub, mirroring what
// yubikey-agent stores alongside its SSH key.
func certificate(t *testing.T, pub crypto.PublicKey) *x509.Certificate {
	t.Helper()
	_, parent, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "SSH key"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().AddDate(42, 0, 0),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, parent)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// testKeepsPIN verifies that client operations preserve PIN verification state
// whenever the hardware permits.
//
// Selecting another applet clears PIN verification. On firmware >= 5.0, all
// normal operations stay in the PIV applet and re-selecting PIV in Open does
// not clear the PIN. On firmware < 5.0, Serial must switch to the OTP applet
// and re-selecting PIV clears the PIN.
//
// On pre-release firmware, only the first Version call switches to the
// management applet; subsequent calls use the cached version.
func testKeepsPIN(t *testing.T, tg target) {
	keeps := tg.atLeast(5, 0)
	prerelease := tg.prerelease(t)
	verify := func(yk *piv.YubiKey) {
		t.Helper()
		if err := yk.VerifyPIN(piv.DefaultPIN); err != nil {
			t.Fatal(err)
		}
		if !verified(t, yk) {
			t.Fatal("the PIN is not verified after VerifyPIN")
		}
	}

	// Management-key operations and PrivateKey lookup should preserve PIN state.
	yk := tg.open(t)
	verify(yk)
	pub, err := yk.GenerateKey(piv.DefaultManagementKey, piv.SlotAuthentication, neverKey)
	if err != nil {
		t.Fatal(err)
	}
	if !verified(t, yk) {
		t.Error("after GenerateKey, the PIN is not verified")
	}
	if _, err := yk.PrivateKey(piv.SlotAuthentication, pub, piv.KeyAuth{}); err != nil {
		t.Fatal(err)
	}
	if !verified(t, yk) {
		t.Error("after PrivateKey, the PIN is not verified")
	}

	// Serial preserves PIN state on firmware >= 5.0.
	if serial, err := yk.Serial(); err != nil || serial != tg.serial {
		t.Errorf("Serial() = %d, %v, want %d", serial, err, tg.serial)
	}
	if got := verified(t, yk); got != keeps {
		t.Errorf("after Serial, the PIN is verified: %v, want %v", got, keeps)
	}

	// Re-opening a connection preserves PIN state on firmware >= 5.0.
	verify(yk)
	if err := yk.Close(); err != nil {
		t.Fatal(err)
	}
	yk = tg.connect(t)
	if got := verified(t, yk); got != keeps {
		t.Errorf("after Open, the PIN is verified: %v, want %v", got, keeps)
	}
	if serial, err := yk.Serial(); err != nil || serial != tg.serial {
		t.Errorf("Serial() = %d, %v, want %d", serial, err, tg.serial)
	}
	if got := verified(t, yk); got != keeps {
		t.Errorf("after Open and Serial, the PIN is verified: %v, want %v", got, keeps)
	}

	// Version only drops PIN state on the first call for pre-release firmware.
	verify(yk)
	if v, err := yk.Version(); err != nil || v != tg.version {
		t.Errorf("Version() = %v, %v, want %v", v, err, tg.version)
	}
	if got := verified(t, yk); got == prerelease {
		t.Errorf("after Version, the PIN is verified: %v, want %v", got, !prerelease)
	}
	verify(yk)
	if v, err := yk.Version(); err != nil || v != tg.version {
		t.Errorf("Version() = %v, %v, want %v", v, err, tg.version)
	}
	if !verified(t, yk) {
		t.Error("after a second Version, the PIN is not verified")
	}
}

// testPing verifies that Ping succeeds on a live connection without clearing
// PIN verification and fails after the connection is closed.
func testPing(t *testing.T, tg target) {
	yk := tg.open(t)
	if err := yk.VerifyPIN(piv.DefaultPIN); err != nil {
		t.Fatal(err)
	}
	if err := yk.Ping(); err != nil {
		t.Errorf("Ping(): %v", err)
	}
	if !verified(t, yk) {
		t.Error("after Ping, the PIN is not verified")
	}
	if err := yk.Close(); err != nil {
		t.Fatal(err)
	}
	if err := yk.Ping(); err == nil {
		t.Error("Ping() worked on a closed connection")
	}
}

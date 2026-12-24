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

	"crypto/mldsa"

	"filippo.io/yubikey-agent/internal/fakeyk"
	"filippo.io/yubikey-agent/internal/piv"
)

// target is a freshly reset YubiKey under test—either a standalone fake card
// or, under the "hardware" build tag, a physical test key paired with its fake.
type target struct {
	backend   piv.Backend
	reader    string
	version   piv.Version
	serial    uint32
	fips      bool
	macosPCSC bool
	// touches returns the number of touch prompts satisfied on the card.
	// Nil in hardware tests (both the physical key and its paired fake), since
	// physical keys cannot be touched automatically.
	touches func() int
	// setTouch configures whether simulated touch prompts succeed on standalone
	// fake cards. Nil in hardware tests, where touch prompts always fail.
	setTouch func(bool)
	// wait advances time for the card (simulated clock on fake cards,
	// time.Sleep on hardware). If nil, sleep falls back to time.Sleep.
	wait func(time.Duration)
}

// sleep advances time by d (virtually on fake cards, via time.Sleep on real
// hardware).
func (tg target) sleep(d time.Duration) {
	if tg.wait != nil {
		tg.wait(d)
		return
	}
	time.Sleep(d)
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
	{"PINAlways", testPINAlways},
	{"Untouched", testUntouched},
	{"Shared", testShared},
	{"Transaction", testTransaction},
	{"CardReset", testCardReset},
	{"OtherApplication", testOtherApplication},
	{"TouchCached", testTouchCached},
	{"Idle", testIdle},
	{"CloseWith", testCloseWith},
	{"OpenShared", testOpenShared},
	{"PINStatus", testPINStatus},
	{"BlockedPIN", testBlockedPIN},
	{"ManagementKeyStored", testManagementKeyStored},
	{"PINRetries", testPINRetries},
	{"DefaultPIN", testDefaultPIN},
	{"ShortPUK", testShortPUK},
	{"Objects", testObjects},
	{"DeleteObject", testDeleteObject},
	{"InvalidCertificate", testInvalidCertificate},
	{"MLDSA", testMLDSA},
	{"UnsupportedAlgorithm", testUnsupportedAlgorithm},
	{"HasKey", testHasKey},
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

// TestClientFunctionNotSupported runs clientTests against a profile that
// returns SW 6A81 instead of 6D00 for GET METADATA.
func TestClientFunctionNotSupported(t *testing.T) {
	for _, tt := range clientTests {
		t.Run(tt.name, func(t *testing.T) {
			tt.test(t, fakeTarget(t, fakeyk.Firmware437NotSupported, 12345678))
		})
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
		backend:   backend,
		reader:    readers[0],
		version:   fw.Version(),
		serial:    serial,
		fips:      fw.FIPS(),
		macosPCSC: true,
		touches:   card.Touches,
		setTouch:  card.SetTouch,
		wait:      card.Advance,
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
	conn, err := tg.backend.Connect(tg.reader, piv.Exclusive)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(piv.LeaveCard)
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

func (tg target) fips57() bool         { return tg.fips && tg.atLeast(5, 7) }
func (tg target) commandsAgePIN() bool { return !tg.atLeast(5, 7) }
func (tg target) pinPolicyNever() bool { return !tg.fips57() }

// testPIN and testKey are the credentials configured by setCredentials.
const testPIN = "testtest"

var testKey = bytes.Repeat([]byte{0x42}, 24)

// setCredentials replaces the factory PIN, PUK, and management key with
// testPIN and testKey.
//
// Firmware 5.7 FIPS refuses to generate keys or read PIN-protected objects
// while any credential is still at its factory default (tested by
// testManagementKey and testObjects), so tests that do not specifically
// exercise factory credentials call this on all firmware.
func setCredentials(t *testing.T, yk *piv.YubiKey) {
	t.Helper()
	if err := yk.SetPIN(piv.DefaultPIN, testPIN); err != nil {
		t.Fatal(err)
	}
	if err := yk.SetPUK(piv.DefaultPUK, testPIN); err != nil {
		t.Fatal(err)
	}
	if err := yk.SetManagementKey(piv.DefaultManagementKey, testKey); err != nil {
		t.Fatal(err)
	}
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

// onceKey is a default key template for tests that only need a key in a slot
// (PINPolicyOnce works on all firmware, unlike PINPolicyNever on 5.7 FIPS).
var onceKey = piv.Key{
	Algorithm:   piv.AlgorithmEC256,
	PINPolicy:   piv.PINPolicyOnce,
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

	// All firmware versions accept a 24-byte key (3DES, falling back to AES-192
	// on firmware without 3DES).
	key24 := random(24)
	if err := yk.SetManagementKey(piv.DefaultManagementKey, key24); err != nil {
		t.Fatal(err)
	}
	if err := yk.SetManagementKey(piv.DefaultManagementKey, key24); err == nil {
		t.Error("the default management key still works")
	}
	if tg.fips57() {
		if _, err := yk.GenerateKey(key24, piv.SlotAuthentication, onceKey); !errors.Is(err, piv.ErrConditionsNotSatisfied) {
			t.Errorf("GenerateKey with the default PIN and PUK: %v, want ErrConditionsNotSatisfied", err)
		}
		if err := yk.SetPIN(piv.DefaultPIN, "testtest"); err != nil {
			t.Fatal(err)
		}
		if err := yk.SetPUK(piv.DefaultPUK, "testtest"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := yk.GenerateKey(key24, piv.SlotAuthentication, onceKey); err != nil {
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
		if _, err := yk.GenerateKey(piv.DefaultManagementKey, piv.SlotAuthentication, onceKey); err != nil {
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
	if _, err := yk.GenerateKey(key32, piv.SlotAuthentication, onceKey); err != nil {
		t.Errorf("GenerateKey with a management key of 32 bytes: %v", err)
	}
	if err := yk.SetManagementKey(key32, piv.DefaultManagementKey); err != nil {
		t.Fatal(err)
	}
}

// testPINPolicy verifies PINPolicy and the VerifyPIN requirements of each policy.
func testPINPolicy(t *testing.T, tg target) {
	yk := tg.open(t)
	setCredentials(t, yk)
	for _, tt := range []struct {
		slot   piv.Slot
		policy piv.PINPolicy
	}{
		{piv.SlotCardAuthentication, piv.PINPolicyNever},
		{piv.SlotAuthentication, piv.PINPolicyOnce},
		{piv.SlotSignature, piv.PINPolicyAlways},
	} {
		if tt.policy == piv.PINPolicyNever && !tg.pinPolicyNever() {
			key := piv.Key{Algorithm: piv.AlgorithmEC256, PINPolicy: tt.policy, TouchPolicy: piv.TouchPolicyNever}
			if _, err := yk.GenerateKey(testKey, tt.slot, key); !errors.Is(err, errors.ErrUnsupported) {
				t.Errorf("slot %x: GenerateKey with PINPolicyNever: %v, want ErrUnsupported", tt.slot.Key, err)
			}
			continue
		}
		sign := signer(t, yk, tt.slot, tt.policy, piv.TouchPolicyNever)
		if got, err := yk.PINPolicy(tt.slot); err != nil || got != tt.policy {
			t.Errorf("slot %x: PINPolicy() = %v, %v, want %v", tt.slot.Key, got, err, tt.policy)
		}
		if tt.policy != piv.PINPolicyNever {
			if err := sign(); !errors.Is(err, piv.ErrSecurityStatus) {
				t.Errorf("slot %x: signature without the PIN: %v, want ErrSecurityStatus", tt.slot.Key, err)
			}
			if err := yk.VerifyPIN(testPIN); err != nil {
				t.Fatal(err)
			}
		}
		if err := sign(); err != nil {
			t.Fatalf("slot %x: %v", tt.slot.Key, err)
		}
		if tt.policy == piv.PINPolicyAlways {
			if err := sign(); !errors.Is(err, piv.ErrSecurityStatus) {
				t.Errorf("slot %x: second signature after one PIN: %v, want ErrSecurityStatus", tt.slot.Key, err)
			}
			if err := yk.VerifyPIN(testPIN); err != nil {
				t.Fatal(err)
			}
		}
		if err := sign(); err != nil {
			t.Fatalf("slot %x: second signature: %v", tt.slot.Key, err)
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
	if _, err := yk.GenerateKey(piv.DefaultManagementKey, piv.SlotAuthentication, onceKey); !errors.Is(err, piv.ErrSecurityStatus) {
		t.Errorf("GenerateKey with the old management key: %v, want ErrSecurityStatus", err)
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

	// Metadata verified the PIN, which is enough for PINPolicyOnce.
	priv, err := yk.PrivateKey(piv.SlotAuthentication, pub)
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
}

func testAlgorithms(t *testing.T, tg target) {
	yk := tg.open(t)
	setCredentials(t, yk)

	pub, err := yk.GenerateKey(testKey, piv.SlotSignature, piv.Key{
		Algorithm:   piv.AlgorithmEC384,
		PINPolicy:   piv.PINPolicyOnce,
		TouchPolicy: piv.TouchPolicyNever,
	})
	if err != nil {
		t.Fatal(err)
	}
	priv, err := yk.PrivateKey(piv.SlotSignature, pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := yk.VerifyPIN(testPIN); err != nil {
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
	pub, err = yk.GenerateKey(testKey, slot, piv.Key{
		Algorithm:   piv.AlgorithmEd25519,
		PINPolicy:   piv.PINPolicyOnce,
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
	priv, err = yk.PrivateKey(slot, pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := yk.VerifyPIN(testPIN); err != nil {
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

	setCredentials(t, yk)
	pub, err := yk.GenerateKey(testKey, piv.SlotAuthentication, onceKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := yk.SetCertificate(testKey, piv.SlotAuthentication, certificate(t, pub)); err != nil {
		t.Fatal(err)
	}

	if err := yk.Reset(); err != nil {
		t.Fatal(err)
	}
	if err := yk.VerifyPIN(piv.DefaultPIN); err != nil {
		t.Errorf("the default PIN after a reset: %v", err)
	}
	if err := yk.AuthenticateManagementKey(piv.DefaultManagementKey); err != nil {
		t.Errorf("the default management key after a reset: %v", err)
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
	yk := tg.open(t)
	setCredentials(t, yk)
	verify := func(yk *piv.YubiKey) {
		t.Helper()
		if err := yk.VerifyPIN(testPIN); err != nil {
			t.Fatal(err)
		}
		if !verified(t, yk) {
			t.Fatal("the PIN is not verified after VerifyPIN")
		}
	}

	// Management-key operations and PrivateKey lookup should preserve PIN state.
	verify(yk)
	pub, err := yk.GenerateKey(testKey, piv.SlotAuthentication, onceKey)
	if err != nil {
		t.Fatal(err)
	}
	if !verified(t, yk) {
		t.Error("after GenerateKey, the PIN is not verified")
	}
	if _, err := yk.PrivateKey(piv.SlotAuthentication, pub); err != nil {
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

// signer generates a P-256 key in slot and returns a helper that signs a fixed
// digest without prompting for or sending a PIN.
func signer(t *testing.T, yk *piv.YubiKey, slot piv.Slot, pin piv.PINPolicy, touch piv.TouchPolicy) func() error {
	t.Helper()
	pub, err := yk.GenerateKey(testKey, slot, piv.Key{
		Algorithm:   piv.AlgorithmEC256,
		PINPolicy:   pin,
		TouchPolicy: touch,
	})
	if err != nil {
		t.Fatal(err)
	}
	priv, err := yk.PrivateKey(slot, pub)
	if err != nil {
		t.Fatal(err)
	}
	return func() error {
		digest := sha256.Sum256([]byte("hello"))
		sig, err := priv.(crypto.Signer).Sign(rand.Reader, digest[:], crypto.SHA256)
		if err != nil {
			return err
		}
		if !ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), digest[:], sig) {
			t.Errorf("slot %x: the signature doesn't verify", slot.Key)
		}
		return nil
	}
}

// testPINAlways verifies which commands may occur between VerifyPIN and a
// PINPolicyAlways signature.
//
// On firmware >= 5.7, read-only commands and PINPolicyNever signatures (if
// supported) are allowed in between. Earlier firmware, including 5.4.3 FIPS,
// requires VerifyPIN immediately before the signature. On all versions, any
// PIN-protected signature consumes the fresh PIN verification.
func testPINAlways(t *testing.T, tg target) {
	lenient := !tg.commandsAgePIN()
	yk := tg.open(t)
	setCredentials(t, yk)
	always := signer(t, yk, piv.SlotSignature, piv.PINPolicyAlways, piv.TouchPolicyNever)
	once := signer(t, yk, piv.SlotKeyManagement, piv.PINPolicyOnce, piv.TouchPolicyNever)
	verify := func() {
		t.Helper()
		if err := yk.VerifyPIN(testPIN); err != nil {
			t.Fatal(err)
		}
	}

	const iris = 0x5fc121
	if err := yk.SetObject(testKey, iris, []byte("only with the PIN")); err != nil {
		t.Fatal(err)
	}

	verify()
	if err := always(); err != nil {
		t.Errorf("signature right after the PIN: %v", err)
	}
	if _, err := yk.Object(iris); err != nil {
		t.Errorf("reading an object that needs the PIN, after a signature with PIN policy always: %v", err)
	}
	if err := always(); err == nil {
		t.Error("a second signature worked without the PIN again")
	}
	if !verified(t, yk) {
		t.Error("after a signature with PIN policy always, the PIN is not verified")
	}
	if err := once(); err != nil {
		t.Errorf("signature with PIN policy once, after one with PIN policy always: %v", err)
	}

	check := func(name string, between func() error, works bool) {
		t.Helper()
		verify()
		if err := between(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := always(); (err == nil) != works {
			t.Errorf("signature with %s between the PIN and it: %v, want success: %v", name, err, works)
		}
	}
	check("Ping", yk.Ping, lenient)
	check("a read", func() error {
		if _, err := yk.Certificate(piv.SlotAuthentication); !errors.Is(err, piv.ErrNotFound) {
			return fmt.Errorf("Certificate() of an empty slot: %v", err)
		}
		return nil
	}, lenient)
	if tg.pinPolicyNever() {
		never := signer(t, yk, piv.SlotCardAuthentication, piv.PINPolicyNever, piv.TouchPolicyNever)
		check("a signature with PIN policy never", never, lenient)
	}
	check("a signature with PIN policy once", once, false)
}

// testUntouched verifies that an untouched signing operation fails (after
// hardware's touch timeout) without clearing PIN verification.
func testUntouched(t *testing.T, tg target) {
	yk := tg.open(t)
	setCredentials(t, yk)
	touched := signer(t, yk, piv.SlotAuthentication, piv.PINPolicyOnce, piv.TouchPolicyAlways)
	plain := signer(t, yk, piv.SlotKeyManagement, piv.PINPolicyOnce, piv.TouchPolicyNever)

	// On fake cards, also verify that touch is requested before the PIN check.
	if tg.touches != nil {
		if err := touched(); err == nil {
			t.Error("signature without the PIN worked")
		}
		if got := tg.touches(); got != 1 {
			t.Errorf("a signature without the PIN took %d touches, want 1", got)
		}
	}

	if tg.setTouch != nil {
		tg.setTouch(false)
	}
	if err := yk.VerifyPIN(testPIN); err != nil {
		t.Fatal(err)
	}
	if err := touched(); err == nil {
		t.Error("signature worked without a touch")
	}
	if !verified(t, yk) {
		t.Error("after a touch that didn't come, the PIN is not verified")
	}
	if err := plain(); err != nil {
		t.Errorf("signature with a key that needs no touch: %v", err)
	}
}

// sharedConn wraps a shared piv.Conn with no-op Begin/End so piv.Client does
// not hold an exclusive transaction, allowing tests to manage transactions
// directly on the underlying Conn.
type sharedConn struct{ piv.Conn }

func (c *sharedConn) Begin() error { return nil }
func (c *sharedConn) End() error   { return nil }

type sharedBackend struct {
	piv.Backend
	conn *sharedConn
}

func (b *sharedBackend) Connect(reader string, _ piv.ShareMode) (piv.Conn, error) {
	c, err := b.Backend.Connect(reader, piv.Shared)
	if err != nil {
		return nil, err
	}
	b.conn = &sharedConn{c}
	return b.conn, nil
}

// shared opens a YubiKey on a shared connection without holding a transaction,
// returning both the client and the underlying Conn.
func (tg target) shared(t *testing.T) (*piv.YubiKey, piv.Conn) {
	t.Helper()
	b := &sharedBackend{Backend: tg.backend}
	yk, err := (&piv.Client{Backend: b}).Open(tg.reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { yk.Close() })
	return yk, b.conn.Conn
}

// sharedPair opens two shared clients on the same card with the serial number
// read and the PIN verified on the first.
func (tg target) sharedPair(t *testing.T) (yk1 *piv.YubiKey, c1 piv.Conn, yk2 *piv.YubiKey, c2 piv.Conn) {
	t.Helper()
	yk1, c1 = tg.shared(t)
	if serial, err := yk1.Serial(); err != nil || serial != tg.serial {
		t.Fatalf("Serial() = %d, %v, want %d", serial, err, tg.serial)
	}
	yk2, c2 = tg.shared(t)
	if err := yk1.VerifyPIN(piv.DefaultPIN); err != nil {
		t.Fatal(err)
	}
	return yk1, c1, yk2, c2
}

// testShared verifies share-mode exclusivity rules and that shared connections
// observe the same card-wide PIN verification state.
func testShared(t *testing.T, tg target) {
	yk1, _, yk2, _ := tg.sharedPair(t)
	if c, err := tg.backend.Connect(tg.reader, piv.Exclusive); err == nil {
		c.Close(piv.LeaveCard)
		t.Error("an exclusive connection opened next to shared ones")
	}
	if !verified(t, yk2) {
		t.Error("the PIN that one connection verified is not verified on another")
	}
	if err := yk2.Ping(); err != nil {
		t.Errorf("Ping() on the second connection: %v", err)
	}
	if !verified(t, yk1) {
		t.Error("after a command on another connection, the PIN is not verified")
	}
	yk1.Close()
	yk2.Close()

	tg.connect(t)
	for _, mode := range []piv.ShareMode{piv.Shared, piv.Exclusive} {
		if c, err := tg.backend.Connect(tg.reader, mode); err == nil {
			c.Close(piv.LeaveCard)
			t.Errorf("a connection (mode %d) opened next to an exclusive one", mode)
		}
	}
}

// testTransaction verifies that an active transaction on one connection blocks
// commands and Begin calls on other connections until End is called.
func testTransaction(t *testing.T, tg target) {
	yk1, c1, yk2, c2 := tg.sharedPair(t)

	// waits runs f while c1 holds a transaction and asserts that f blocks until
	// c1.End returns.
	waits := func(what string, f func() error) {
		t.Helper()
		if err := c1.Begin(); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- f() }()
		select {
		case err := <-done:
			t.Errorf("%s went through during the transaction of another connection: %v", what, err)
		case <-time.After(200 * time.Millisecond):
		}
		if err := yk1.Ping(); err != nil {
			t.Errorf("Ping() in the transaction: %v", err)
		}
		if err := c1.End(); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("%s after the transaction: %v", what, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s is still waiting after the transaction ended", what)
		}
	}
	waits("a command", yk2.Ping)
	waits("a transaction", c2.Begin)
	if err := c2.End(); err != nil {
		t.Fatal(err)
	}
	if !verified(t, yk1) {
		t.Error("after the transactions, the PIN is not verified")
	}
}

// testCardReset verifies that closing a connection with ResetCard or
// UnpowerCard clears PIN verification and invalidates other open connections.
func testCardReset(t *testing.T, tg target) {
	yk1, _, _, c2 := tg.sharedPair(t)
	if err := c2.Close(piv.ResetCard); err != nil {
		t.Fatal(err)
	}
	if err := yk1.Ping(); err == nil {
		t.Error("a connection still works after another one reset the card")
	}
	yk1.Close()
	yk := tg.connect(t)
	if verified(t, yk) {
		t.Error("the PIN is verified after a reset")
	}
	yk.Close()

	for _, d := range []piv.Disposition{piv.ResetCard, piv.UnpowerCard} {
		yk, c := tg.shared(t)
		if serial, err := yk.Serial(); err != nil || serial != tg.serial {
			t.Fatalf("Serial() = %d, %v, want %d", serial, err, tg.serial)
		}
		if err := yk.VerifyPIN(piv.DefaultPIN); err != nil {
			t.Fatal(err)
		}
		if err := c.Close(d); err != nil {
			t.Fatal(err)
		}
		yk = tg.connect(t)
		if verified(t, yk) {
			t.Errorf("the PIN is verified after a connection closed with disposition %d", d)
		}
		yk.Close()
	}

	if tg.macosPCSC {
		// On macOS PC/SC, closing a connection while it still holds a transaction
		// ignores ResetCard and leaves volatile state intact (on firmware < 5.0,
		// the next connection's SELECT PIV clears the PIN anyway).
		yk, c := tg.shared(t)
		if serial, err := yk.Serial(); err != nil || serial != tg.serial {
			t.Fatalf("Serial() = %d, %v, want %d", serial, err, tg.serial)
		}
		if err := yk.VerifyPIN(piv.DefaultPIN); err != nil {
			t.Fatal(err)
		}
		if err := c.Begin(); err != nil {
			t.Fatal(err)
		}
		if err := c.Close(piv.ResetCard); err != nil {
			t.Fatal(err)
		}
		if got, want := verified(t, tg.connect(t)), tg.atLeast(5, 0); got != want {
			t.Errorf("after a reset by a connection that held a transaction, the PIN is verified: %v, want %v", got, want)
		}
	}
}

// testOtherApplication verifies that selecting a non-PIV applet (OpenPGP) on
// one connection deselects PIV and clears PIN verification across all
// connections.
func testOtherApplication(t *testing.T, tg target) {
	yk1, _, yk2, c2 := tg.sharedPair(t)
	selectOpenPGP := []byte{0x00, 0xa4, 0x04, 0x00, 0x06, 0xd2, 0x76, 0x00, 0x01, 0x24, 0x01}
	if resp, err := c2.Transmit(selectOpenPGP); err != nil || !bytes.Equal(resp, []byte{0x90, 0x00}) {
		t.Fatalf("selecting the OpenPGP application: %x, %v", resp, err)
	}
	if err := yk1.Ping(); err == nil {
		t.Error("Ping() worked with another application selected")
	}
	yk1.Close()
	yk2.Close()
	yk := tg.connect(t)
	if verified(t, yk) {
		t.Error("the PIN is verified after another application was selected")
	}
}

// testTouchCached verifies that TouchPolicyCached caches a touch across
// repeated signatures until expiry, ignores touches from TouchPolicyAlways
// keys, and preserves PIN verification after the cache expires.
func testTouchCached(t *testing.T, tg target) {
	if tg.touches == nil {
		t.Skip("nobody touches a physical test key")
	}
	yk := tg.open(t)
	setCredentials(t, yk)
	cached := signer(t, yk, piv.SlotAuthentication, piv.PINPolicyOnce, piv.TouchPolicyCached)
	always := signer(t, yk, piv.SlotKeyManagement, piv.PINPolicyOnce, piv.TouchPolicyAlways)
	if err := yk.VerifyPIN(testPIN); err != nil {
		t.Fatal(err)
	}
	touches := 0
	sign := func(what string, f func() error, touch bool) {
		t.Helper()
		if err := f(); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if touch {
			touches++
		}
		if got := tg.touches(); got != touches {
			t.Errorf("%s: the YubiKey was touched %d times so far, want %d", what, got, touches)
		}
	}
	sign("first signature", cached, true)
	sign("signature right after a touch", cached, false)
	sign("another signature right after a touch", cached, false)
	tg.sleep(40 * time.Second)
	if !verified(t, yk) {
		t.Error("after the touch ran out, the PIN is not verified")
	}
	sign("signature with the always policy", always, true)
	sign("signature after a touch for another key", cached, true)
	tg.sleep(40 * time.Second)
	sign("signature after the touch ran out", cached, true)
}

// testIdle verifies that PIN verification persists while any connection stays
// open, and is lost after the card powers down following the last Close.
func testIdle(t *testing.T, tg target) {
	yk1, _, yk2, _ := tg.sharedPair(t)
	yk1.Close()
	tg.sleep(10 * time.Second)
	if !verified(t, yk2) {
		t.Error("the PIN is not verified 10 s later, with a connection open all along")
	}
	yk2.Close()
	tg.sleep(10 * time.Second)
	if verified(t, tg.connect(t)) {
		t.Error("the PIN is verified 10 s after the last connection closed")
	}
}

// testCloseWith verifies that CloseWith(ResetCard) clears PIN verification and
// leaves the card usable by subsequent connections.
func testCloseWith(t *testing.T, tg target) {
	yk := tg.open(t)
	if err := yk.VerifyPIN(piv.DefaultPIN); err != nil {
		t.Fatal(err)
	}
	if !verified(t, yk) {
		t.Fatal("the PIN is not verified after VerifyPIN")
	}
	if err := yk.CloseWith(piv.ResetCard); err != nil {
		t.Fatal(err)
	}
	yk = tg.open(t)
	if verified(t, yk) {
		t.Error("the PIN is verified after a close with a reset")
	}
	if err := yk.VerifyPIN(piv.DefaultPIN); err != nil {
		t.Errorf("VerifyPIN after a close with a reset: %v", err)
	}
}

func (tg target) openShared(t *testing.T) *piv.YubiKey {
	t.Helper()
	yk, err := (&piv.Client{Backend: tg.backend}).OpenShared(tg.reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { yk.Close() })
	return yk
}

// testOpenShared verifies shared connections, transaction blocking, shared PIN
// state, and CloseWith(ResetCard) without an active transaction.
func testOpenShared(t *testing.T, tg target) {
	yk1, yk2 := tg.openShared(t), tg.openShared(t)
	if c, err := tg.backend.Connect(tg.reader, piv.Exclusive); err == nil {
		c.Close(piv.LeaveCard)
		t.Error("an exclusive connection opened next to shared clients")
	}

	if err := yk1.End(); err == nil {
		t.Error("End() worked without a transaction")
	}
	if err := yk1.Begin(); err != nil {
		t.Fatal(err)
	}
	if err := yk1.Begin(); err == nil {
		t.Error("Begin() worked twice")
	}
	if serial, err := yk1.Serial(); err != nil || serial != tg.serial {
		t.Fatalf("Serial() = %d, %v, want %d", serial, err, tg.serial)
	}
	if err := yk1.VerifyPIN(piv.DefaultPIN); err != nil {
		t.Fatal(err)
	}

	// yk2 should block until yk1.End, then observe the verified PIN.
	status := make(chan piv.PINStatus, 1)
	go func() {
		st, err := yk2.PINStatus()
		if err != nil {
			t.Errorf("PINStatus() on the other client: %v", err)
		}
		status <- st
	}()
	select {
	case <-status:
		t.Error("the other client didn't wait for the transaction to end")
	case <-time.After(200 * time.Millisecond):
	}
	if err := yk1.End(); err != nil {
		t.Fatal(err)
	}
	select {
	case st := <-status:
		if !st.Verified {
			t.Error("the PIN that one client verified is not verified for the other")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the other client is still waiting after the transaction ended")
	}

	if err := yk1.CloseWith(piv.ResetCard); err != nil {
		t.Errorf("CloseWith(ResetCard) with no transaction: %v", err)
	}
	if err := yk2.Begin(); err == nil {
		t.Error("a client started a transaction after another one reset the card")
	}
	yk2.Close()
	yk3 := tg.openShared(t)
	if st, err := yk3.PINStatus(); err != nil || st.Verified {
		t.Errorf("after a reset, PINStatus() = %+v, %v, want not verified", st, err)
	}
}

// testPINStatus verifies PINStatus transitions, ErrSecurityStatus on
// unauthenticated signing, and ErrNotSelected after another applet is selected.
func testPINStatus(t *testing.T, tg target) {
	yk := tg.openShared(t)
	if err := yk.Begin(); err != nil {
		t.Fatal(err)
	}
	if serial, err := yk.Serial(); err != nil || serial != tg.serial {
		t.Fatalf("Serial() = %d, %v, want %d", serial, err, tg.serial)
	}
	setCredentials(t, yk)
	sign := signer(t, yk, piv.SlotAuthentication, piv.PINPolicyOnce, piv.TouchPolicyNever)
	want := func(what string, want piv.PINStatus) {
		t.Helper()
		if got, err := yk.PINStatus(); err != nil || got != want {
			t.Errorf("%s, PINStatus() = %+v, %v, want %+v", what, got, err, want)
		}
	}

	want("at first", piv.PINStatus{Retries: 3})
	if err := sign(); !errors.Is(err, piv.ErrSecurityStatus) {
		t.Errorf("signature without the PIN: %v, want ErrSecurityStatus", err)
	}
	if err := yk.VerifyPIN("654321"); err == nil {
		t.Fatal("VerifyPIN worked with a wrong PIN")
	}
	want("after a wrong PIN", piv.PINStatus{Retries: 2})
	if err := yk.VerifyPIN(testPIN); err != nil {
		t.Fatal(err)
	}
	want("after the PIN", piv.PINStatus{Verified: true})
	if err := sign(); err != nil {
		t.Errorf("signature with the PIN: %v", err)
	}
	if err := yk.End(); err != nil {
		t.Fatal(err)
	}

	// Deselect PIV from a second connection.
	_, c := tg.shared(t)
	selectOpenPGP := []byte{0x00, 0xa4, 0x04, 0x00, 0x06, 0xd2, 0x76, 0x00, 0x01, 0x24, 0x01}
	if resp, err := c.Transmit(selectOpenPGP); err != nil || !bytes.Equal(resp, []byte{0x90, 0x00}) {
		t.Fatalf("selecting the OpenPGP application: %x, %v", resp, err)
	}
	if err := yk.Begin(); err != nil {
		t.Fatal(err)
	}
	if st, err := yk.PINStatus(); !errors.Is(err, piv.ErrNotSelected) {
		t.Errorf("with another application selected, PINStatus() = %+v, %v, want ErrNotSelected", st, err)
	}
	if err := yk.Select(); err != nil {
		t.Fatal(err)
	}
	want("after selecting PIV again", piv.PINStatus{Retries: 3})
	if err := yk.End(); err != nil {
		t.Fatal(err)
	}
}

// testBlockedPIN verifies PIN retry countdown, blocking after 3 wrong PINs,
// and unblocking with the PUK.
func testBlockedPIN(t *testing.T, tg target) {
	yk := tg.open(t)
	for left := 2; left >= 0; left-- {
		var wrong piv.AuthErr
		if err := yk.VerifyPIN("654321"); !errors.As(err, &wrong) || wrong.Retries != left {
			t.Fatalf("VerifyPIN with a wrong PIN: %v, want %d tries left", err, left)
		}
		if st, err := yk.PINStatus(); err != nil || st != (piv.PINStatus{Retries: left}) {
			t.Errorf("PINStatus() = %+v, %v, want %d tries left", st, err, left)
		}
	}
	var blocked piv.AuthErr
	if err := yk.VerifyPIN(piv.DefaultPIN); !errors.As(err, &blocked) || blocked.Retries != 0 {
		t.Errorf("VerifyPIN with the right PIN while blocked: %v, want no tries left", err)
	}
	if st, err := yk.PINStatus(); err != nil || st != (piv.PINStatus{}) {
		t.Errorf("PINStatus() of a blocked PIN = %+v, %v", st, err)
	}

	if err := yk.Unblock(piv.DefaultPUK, testPIN); err != nil {
		t.Fatal(err)
	}
	if st, err := yk.PINStatus(); err != nil || st != (piv.PINStatus{Retries: 3}) {
		t.Errorf("after Unblock, PINStatus() = %+v, %v, want 3 tries left", st, err)
	}
	if err := yk.VerifyPIN(testPIN); err != nil {
		t.Errorf("VerifyPIN with the PIN set by Unblock: %v", err)
	}
}

// testManagementKeyStored verifies ManagementKeyStored, SetManagementKeyStored,
// and the raw 0x5FFF00 pivman data object format expected by YubiKey Manager.
func testManagementKeyStored(t *testing.T, tg target) {
	yk, _ := tg.shared(t)
	if serial, err := yk.Serial(); err != nil || serial != tg.serial {
		t.Fatalf("Serial() = %d, %v, want %d", serial, err, tg.serial)
	}
	if stored, err := yk.ManagementKeyStored(); err != nil || stored {
		t.Fatalf("on a new YubiKey, ManagementKeyStored() = %v, %v", stored, err)
	}
	if err := yk.SetManagementKeyStored(make([]byte, 24)); err == nil {
		t.Error("SetManagementKeyStored worked with a wrong management key")
	}
	setCredentials(t, yk)
	key := testKey
	if err := yk.SetManagementKeyStored(key); err != nil {
		t.Fatal(err)
	}
	if err := yk.SetMetadata(key, &piv.Metadata{ManagementKey: &key}); err != nil {
		t.Fatal(err)
	}

	// Verify the flag and raw object persist across reconnects.
	yk.Close()
	yk, c := tg.shared(t)
	if serial, err := yk.Serial(); err != nil || serial != tg.serial {
		t.Fatalf("Serial() = %d, %v, want %d", serial, err, tg.serial)
	}
	if stored, err := yk.ManagementKeyStored(); err != nil || !stored {
		t.Errorf("ManagementKeyStored() = %v, %v, want true", stored, err)
	}
	getObject := []byte{0x00, 0xcb, 0x3f, 0xff, 0x05, 0x5c, 0x03, 0x5f, 0xff, 0x00}
	want := []byte{0x53, 0x05, 0x80, 0x03, 0x81, 0x01, 0x02, 0x90, 0x00}
	if resp, err := c.Transmit(getObject); err != nil || !bytes.Equal(resp, want) {
		t.Errorf("the YubiKey Manager data object is %x, %v, want %x", resp, err, want)
	}
	m, err := yk.Metadata(testPIN)
	if err != nil || m.ManagementKey == nil || !bytes.Equal(*m.ManagementKey, key) {
		t.Errorf("Metadata() = %+v, %v, want the management key", m, err)
	}
	// Setting an already-set flag is a no-op and does not authenticate.
	if err := yk.SetManagementKeyStored(nil); err != nil {
		t.Errorf("SetManagementKeyStored with the mark set: %v", err)
	}
}

func testDefaultPIN(t *testing.T, tg target) {
	yk := tg.open(t)
	want := func(what string, pin, puk bool) {
		t.Helper()
		gotPIN, errPIN := yk.PINDefault()
		gotPUK, errPUK := yk.PUKDefault()
		if !tg.atLeast(5, 3) {
			if !errors.Is(errPIN, errors.ErrUnsupported) || !errors.Is(errPUK, errors.ErrUnsupported) {
				t.Errorf("%s, PINDefault() = %v, %v and PUKDefault() = %v, %v, want ErrUnsupported",
					what, gotPIN, errPIN, gotPUK, errPUK)
			}
			return
		}
		if errPIN != nil || gotPIN != pin {
			t.Errorf("%s, PINDefault() = %v, %v, want %v", what, gotPIN, errPIN, pin)
		}
		if errPUK != nil || gotPUK != puk {
			t.Errorf("%s, PUKDefault() = %v, %v, want %v", what, gotPUK, errPUK, puk)
		}
	}
	want("at first", true, true)
	if err := yk.VerifyPIN("654321"); err == nil {
		t.Fatal("VerifyPIN worked with a wrong PIN")
	}
	want("after a wrong PIN", true, true)
	if err := yk.SetPIN(piv.DefaultPIN, "hunter22"); err != nil {
		t.Fatal(err)
	}
	want("with another PIN", false, true)
	if err := yk.SetPUK(piv.DefaultPUK, "hunter33"); err != nil {
		t.Fatal(err)
	}
	want("with another PIN and PUK", false, false)
	if tg.fips57() {
		if err := yk.SetPIN("hunter22", piv.DefaultPIN); !errors.Is(err, piv.ErrConditionsNotSatisfied) {
			t.Errorf("restoring the default PIN: %v, want ErrConditionsNotSatisfied", err)
		}
		if err := yk.SetPUK("hunter33", piv.DefaultPUK); !errors.Is(err, piv.ErrConditionsNotSatisfied) {
			t.Errorf("restoring the default PUK: %v, want ErrConditionsNotSatisfied", err)
		}
		want("after refusing default PIN and PUK", false, false)
		return
	}
	if err := yk.SetPIN("hunter22", piv.DefaultPIN); err != nil {
		t.Fatal(err)
	}
	want("with the default PIN again", true, false)
	if err := yk.SetPUK("hunter33", piv.DefaultPUK); err != nil {
		t.Fatal(err)
	}
	want("with the default PIN and PUK again", true, true)
}

// testShortPUK verifies that a six-character PUK can be set and then used to
// unblock the PIN, except on 5.7 FIPS, which requires eight characters.
func testShortPUK(t *testing.T, tg target) {
	yk := tg.open(t)
	puk := "654321"
	err := yk.SetPUK(piv.DefaultPUK, puk)
	if tg.fips57() {
		if !errors.Is(err, piv.ErrConditionsNotSatisfied) {
			t.Errorf("SetPUK with six characters: %v, want ErrConditionsNotSatisfied", err)
		}
		// The refused change leaves the old PUK in place.
		puk = piv.DefaultPUK
	} else if err != nil {
		t.Fatalf("SetPUK with six characters: %v", err)
	}
	if err := yk.Unblock(puk, testPIN); err != nil {
		t.Fatalf("Unblock: %v", err)
	}
	if err := yk.VerifyPIN(testPIN); err != nil {
		t.Errorf("VerifyPIN with the PIN set by Unblock: %v", err)
	}
}

// testPINRetries verifies that PINRetries reports remaining tries even while
// the PIN is verified (on firmware >= 5.3), and returns ErrUnsupported on
// older firmware.
func testPINRetries(t *testing.T, tg target) {
	yk := tg.open(t)
	want := func(what string, want int) {
		t.Helper()
		got, err := yk.PINRetries()
		if !tg.atLeast(5, 3) {
			if !errors.Is(err, errors.ErrUnsupported) {
				t.Errorf("%s, PINRetries() = %d, %v, want ErrUnsupported", what, got, err)
			}
			return
		}
		if err != nil || got != want {
			t.Errorf("%s, PINRetries() = %d, %v, want %d", what, got, err, want)
		}
	}
	want("at first", 3)
	if err := yk.VerifyPIN("654321"); err == nil {
		t.Fatal("VerifyPIN worked with a wrong PIN")
	}
	want("after a wrong PIN", 2)
	if err := yk.VerifyPIN(piv.DefaultPIN); err != nil {
		t.Fatal(err)
	}
	want("with the PIN verified", 3)
	if !verified(t, yk) {
		t.Error("PINRetries forgot the PIN")
	}
}

// testObjects verifies Object and SetObject, including multi-APDU payloads,
// management key enforcement, and PIN-protected objects (0x5fc121).
func testObjects(t *testing.T, tg target) {
	yk := tg.open(t)
	const plain, iris = 0x5fa1ff, 0x5fc121
	for _, id := range []uint32{plain, iris} {
		if got, err := yk.Object(id); !errors.Is(err, piv.ErrNotFound) && !errors.Is(err, piv.ErrSecurityStatus) {
			t.Errorf("on a new YubiKey, Object(%06x) = %x, %v, want ErrNotFound or ErrSecurityStatus", id, got, err)
		}
	}
	if got, err := yk.Object(plain); !errors.Is(err, piv.ErrNotFound) {
		t.Errorf("on a new YubiKey, Object(%06x) = %x, %v, want ErrNotFound", plain, got, err)
	}
	if err := yk.SetObject(make([]byte, 24), plain, []byte("hello")); err == nil {
		t.Error("SetObject worked with a wrong management key")
	}
	if got, err := yk.Object(plain); !errors.Is(err, piv.ErrNotFound) {
		t.Errorf("after a failed SetObject, Object(%06x) = %x, %v, want ErrNotFound", plain, got, err)
	}
	if err := yk.SetObject(piv.DefaultManagementKey, plain, nil); err == nil {
		t.Error("SetObject worked with no data")
	}

	// Large payload spanning multiple APDUs and multi-byte TLV length.
	long := bytes.Repeat([]byte("0123456789abcdef"), 40)
	values := map[uint32][]byte{plain: long, iris: []byte("only with the PIN")}
	for _, id := range []uint32{plain, iris} {
		if err := yk.SetObject(piv.DefaultManagementKey, id, values[id]); err != nil {
			t.Fatalf("SetObject(%06x): %v", id, err)
		}
	}

	// Reconnect so neither management key nor PIN remain authenticated.
	yk.Close()
	yk = tg.open(t)
	if got, err := yk.Object(plain); err != nil || !bytes.Equal(got, long) {
		t.Errorf("Object(%06x) = %x, %v, want the %d bytes written", plain, got, err, len(long))
	}
	if got, err := yk.Object(iris); !errors.Is(err, piv.ErrSecurityStatus) {
		t.Errorf("without the PIN, Object(%06x) = %x, %v, want ErrSecurityStatus", iris, got, err)
	}
	if err := yk.SetObject(piv.DefaultManagementKey, plain, []byte("short")); err != nil {
		t.Fatal(err)
	}
	if got, err := yk.Object(plain); err != nil || string(got) != "short" {
		t.Errorf("after an overwrite, Object(%06x) = %q, %v", plain, got, err)
	}
	if err := yk.VerifyPIN(piv.DefaultPIN); err != nil {
		t.Fatal(err)
	}
	if tg.fips57() {
		if got, err := yk.Object(iris); !errors.Is(err, piv.ErrConditionsNotSatisfied) {
			t.Errorf("with the default PIN, Object(%06x) = %x, %v, want ErrConditionsNotSatisfied", iris, got, err)
		}
		setCredentials(t, yk)
		if err := yk.VerifyPIN(testPIN); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := yk.Object(iris); err != nil || !bytes.Equal(got, values[iris]) {
		t.Errorf("with the PIN, Object(%06x) = %q, %v, want %q", iris, got, err, values[iris])
	}
}

func testDeleteObject(t *testing.T, tg target) {
	yk := tg.open(t)
	setCredentials(t, yk)
	const plain, iris = 0x5fa1ff, 0x5fc121
	for _, id := range []uint32{plain, iris} {
		if err := yk.SetObject(testKey, id, []byte("hello")); err != nil {
			t.Fatalf("SetObject(%06x): %v", id, err)
		}
	}
	if err := yk.DeleteObject(make([]byte, 24), plain); err == nil {
		t.Error("DeleteObject worked with a wrong management key")
	}
	if got, err := yk.Object(plain); err != nil || string(got) != "hello" {
		t.Errorf("after a failed DeleteObject, Object(%06x) = %q, %v", plain, got, err)
	}
	if err := yk.VerifyPIN(testPIN); err != nil {
		t.Fatal(err)
	}
	for _, id := range []uint32{plain, iris} {
		if err := yk.DeleteObject(testKey, id); err != nil {
			t.Fatalf("DeleteObject(%06x): %v", id, err)
		}
		if got, err := yk.Object(id); !errors.Is(err, piv.ErrNotFound) {
			t.Errorf("after DeleteObject, Object(%06x) = %q, %v, want ErrNotFound", id, got, err)
		}
		if err := yk.SetObject(testKey, id, []byte("again")); err != nil {
			t.Fatalf("SetObject(%06x) after DeleteObject: %v", id, err)
		}
		if got, err := yk.Object(id); err != nil || string(got) != "again" {
			t.Errorf("after DeleteObject and SetObject, Object(%06x) = %q, %v", id, got, err)
		}
	}
}

// testInvalidCertificate verifies that Certificate returns ErrInvalidCertificate
// (not ErrNotFound) when a slot holds unparseable data.
func testInvalidCertificate(t *testing.T, tg target) {
	yk := tg.open(t)
	empty, _ := piv.RetiredKeyManagementSlot(0x82)
	if _, err := yk.Certificate(empty); !errors.Is(err, piv.ErrNotFound) || errors.Is(err, piv.ErrInvalidCertificate) {
		t.Errorf("Certificate of an empty slot: %v, want ErrNotFound", err)
	}
	// Test both arbitrary bytes and a valid TLV wrapper around invalid DER.
	for i, object := range [][]byte{
		[]byte("not a certificate"),
		{0x70, 0x03, 0x01, 0x02, 0x03, 0x71, 0x01, 0x00, 0xfe, 0x00},
	} {
		slot, _ := piv.RetiredKeyManagementSlot(0x83 + uint32(i))
		if err := yk.SetObject(piv.DefaultManagementKey, slot.Object, object); err != nil {
			t.Fatal(err)
		}
		if _, err := yk.Certificate(slot); !errors.Is(err, piv.ErrInvalidCertificate) || errors.Is(err, piv.ErrNotFound) {
			t.Errorf("Certificate of a slot with the object %x: %v, want ErrInvalidCertificate", object, err)
		}
	}
}

// testMLDSA verifies ML-DSA-44/65/87 key generation, KeyInfo, and signing
// (with and without context, short and long messages) on firmware >= 6.0.
func testMLDSA(t *testing.T, tg target) {
	if !tg.atLeast(6, 0) {
		t.Skip("no ML-DSA before firmware 6.0")
	}
	yk := tg.open(t)
	for i, tt := range []struct {
		alg    piv.Algorithm
		params mldsa.Parameters
	}{
		{piv.AlgorithmMLDSA44, mldsa.MLDSA44()},
		{piv.AlgorithmMLDSA65, mldsa.MLDSA65()},
		{piv.AlgorithmMLDSA87, mldsa.MLDSA87()},
	} {
		slot, _ := piv.RetiredKeyManagementSlot(0x82 + uint32(i))
		pub, err := yk.GenerateKey(piv.DefaultManagementKey, slot, piv.Key{
			Algorithm:   tt.alg,
			PINPolicy:   piv.PINPolicyNever,
			TouchPolicy: piv.TouchPolicyNever,
		})
		if err != nil {
			t.Fatalf("%v: %v", tt.params, err)
		}
		key, ok := pub.(*mldsa.PublicKey)
		if !ok || key.Parameters() != tt.params {
			t.Fatalf("%v: GenerateKey returned a %T", tt.params, pub)
		}
		info, err := yk.KeyInfo(slot)
		if err != nil {
			t.Fatal(err)
		}
		if info.Algorithm != tt.alg || !key.Equal(info.PublicKey) || info.PINPolicy != piv.PINPolicyNever {
			t.Errorf("%v: KeyInfo = %+v", tt.params, info)
		}

		priv, err := yk.PrivateKey(slot, pub)
		if err != nil {
			t.Fatal(err)
		}
		signer := priv.(crypto.Signer)
		if !key.Equal(signer.Public()) {
			t.Errorf("%v: the signer has another public key", tt.params)
		}
		long := bytes.Repeat([]byte("0123456789abcdef"), 60)
		for _, tc := range []struct {
			name    string
			message []byte
			opts    crypto.SignerOpts
			context string
		}{
			{"no options", []byte("hello"), nil, ""},
			{"no context", []byte("hello"), &mldsa.Options{}, ""},
			{"a context", []byte("hello"), &mldsa.Options{Context: "a context"}, "a context"},
			{"a long message", long, &mldsa.Options{Context: "a context"}, "a context"},
		} {
			sig, err := signer.Sign(rand.Reader, tc.message, tc.opts)
			if err != nil {
				t.Errorf("%v, %s: %v", tt.params, tc.name, err)
				continue
			}
			if err := mldsa.Verify(key, tc.message, sig, &mldsa.Options{Context: tc.context}); err != nil {
				t.Errorf("%v, %s: the signature doesn't verify: %v", tt.params, tc.name, err)
			}
		}
		if _, err := signer.Sign(rand.Reader, make([]byte, 64), crypto.MLDSAMu); err == nil {
			t.Errorf("%v: a signature of a precomputed μ worked, and nothing checks it", tt.params)
		}
	}

	// Verify PINPolicyAlways consumes fresh PIN verification per signature
	// while keeping the PIN verified for subsequent PIN-protected object reads.
	const iris = 0x5fc121
	if err := yk.SetObject(piv.DefaultManagementKey, iris, []byte("only with the PIN")); err != nil {
		t.Fatal(err)
	}
	slot, _ := piv.RetiredKeyManagementSlot(0x85)
	pub, err := yk.GenerateKey(piv.DefaultManagementKey, slot, piv.Key{
		Algorithm:   piv.AlgorithmMLDSA44,
		PINPolicy:   piv.PINPolicyAlways,
		TouchPolicy: piv.TouchPolicyNever,
	})
	if err != nil {
		t.Fatal(err)
	}
	priv, err := yk.PrivateKey(slot, pub)
	if err != nil {
		t.Fatal(err)
	}
	sign := func() error {
		sig, err := priv.(crypto.Signer).Sign(rand.Reader, []byte("hello"), nil)
		if err != nil {
			return err
		}
		return mldsa.Verify(pub.(*mldsa.PublicKey), []byte("hello"), sig, nil)
	}
	if err := sign(); !errors.Is(err, piv.ErrSecurityStatus) {
		t.Errorf("signature with PIN policy always and no PIN: %v, want ErrSecurityStatus", err)
	}
	if err := yk.VerifyPIN(piv.DefaultPIN); err != nil {
		t.Fatal(err)
	}
	if err := sign(); err != nil {
		t.Errorf("signature with PIN policy always, right after the PIN: %v", err)
	}
	if _, err := yk.Object(iris); err != nil {
		t.Errorf("reading an object that needs the PIN, after a signature with PIN policy always: %v", err)
	}
	if err := sign(); !errors.Is(err, piv.ErrSecurityStatus) {
		t.Errorf("a second signature with PIN policy always: %v, want ErrSecurityStatus", err)
	}
}

// testUnsupportedAlgorithm verifies that GenerateKey wraps errors.ErrUnsupported
// for algorithms unavailable on the firmware and leaves the slot empty.
func testUnsupportedAlgorithm(t *testing.T, tg target) {
	yk := tg.open(t)
	setCredentials(t, yk)
	slot, _ := piv.RetiredKeyManagementSlot(0x82)
	for _, tt := range []struct {
		alg          piv.Algorithm
		major, minor int
	}{
		{piv.AlgorithmEd25519, 5, 7},
		{piv.AlgorithmMLDSA44, 6, 0},
		{piv.AlgorithmMLDSA87, 6, 0},
	} {
		if tg.atLeast(tt.major, tt.minor) {
			continue
		}
		_, err := yk.GenerateKey(testKey, slot, piv.Key{
			Algorithm:   tt.alg,
			PINPolicy:   piv.PINPolicyOnce,
			TouchPolicy: piv.TouchPolicyAlways,
		})
		if !errors.Is(err, errors.ErrUnsupported) {
			t.Errorf("GenerateKey with algorithm %v: %v, want ErrUnsupported", tt.alg, err)
		}
		if tg.atLeast(5, 3) {
			if _, err := yk.KeyInfo(slot); !errors.Is(err, piv.ErrNotFound) {
				t.Errorf("after GenerateKey with algorithm %v, KeyInfo of the slot: %v, want ErrNotFound", tt.alg, err)
			}
		}
	}
	if _, err := yk.GenerateKey(testKey, slot, piv.Key{
		Algorithm:   piv.AlgorithmEC384,
		PINPolicy:   piv.PINPolicyOnce,
		TouchPolicy: piv.TouchPolicyAlways,
	}); err != nil {
		t.Errorf("GenerateKey of a P-384 key: %v", err)
	}
}

func testHasKey(t *testing.T, tg target) {
	yk := tg.open(t)
	setCredentials(t, yk)
	slot, _ := piv.RetiredKeyManagementSlot(0x82)
	for _, s := range []piv.Slot{slot, piv.SlotAuthentication} {
		if has, certain, err := yk.HasKey(s); err != nil || has || certain != tg.atLeast(5, 3) {
			t.Errorf("HasKey of the empty slot %v = %v, %v, %v, want false, %v", s, has, certain, err, tg.atLeast(5, 3))
		}
	}
	if _, err := yk.GenerateKey(testKey, slot, piv.Key{
		Algorithm:   piv.AlgorithmEC384,
		PINPolicy:   piv.PINPolicyOnce,
		TouchPolicy: piv.TouchPolicyAlways,
	}); err != nil {
		t.Fatal(err)
	}
	if has, certain, err := yk.HasKey(slot); err != nil || !has || !certain {
		t.Errorf("HasKey of a slot with a key = %v, %v, %v, want true, true", has, certain, err)
	}
	if has, _, err := yk.HasKey(piv.SlotAuthentication); err != nil || has {
		t.Errorf("HasKey of the empty slot %v = %v, %v, want false", piv.SlotAuthentication, has, err)
	}
}

// cutBackend truncates the response data of the nth GENERAL AUTHENTICATE APDU
// to size bytes and records whether truncation occurred in *cut.
type cutBackend struct {
	piv.Backend
	nth, size int
	seen      *int
	cut       *bool
}

func (b cutBackend) Connect(reader string, mode piv.ShareMode) (piv.Conn, error) {
	c, err := b.Backend.Connect(reader, mode)
	if err != nil {
		return nil, err
	}
	return cutConn{c, b}, nil
}

type cutConn struct {
	piv.Conn
	b cutBackend
}

func (c cutConn) Transmit(cmd []byte) ([]byte, error) {
	resp, err := c.Conn.Transmit(cmd)
	if err != nil || len(cmd) < 2 || cmd[1] != 0x87 {
		return resp, err
	}
	*c.b.seen++
	if *c.b.seen == c.b.nth && len(resp)-2 > c.b.size {
		*c.b.cut = true
		resp = append(resp[:c.b.size:c.b.size], resp[len(resp)-2:]...)
	}
	return resp, nil
}

func TestShortAuthentication(t *testing.T) {
	for _, fw := range fakeyk.Firmwares() {
		for nth := 1; nth <= 2; nth++ {
			for size := 0; size < 24; size++ {
				card := fakeyk.NewTest(t, fw, 12345678)
				var seen int
				var cut bool
				client := piv.Client{Backend: cutBackend{fakeyk.NewBackend(card), nth, size, &seen, &cut}}
				readers, err := client.Cards()
				if err != nil {
					t.Fatal(err)
				}
				yk, err := client.Open(readers[0])
				if err != nil {
					t.Fatal(err)
				}
				err = yk.AuthenticateManagementKey(piv.DefaultManagementKey)
				if cut && err == nil {
					t.Errorf("firmware %v: authentication worked with answer %d cut to %d bytes", fw, nth, size)
				}
				yk.Close()
			}
		}
	}
}

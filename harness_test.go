// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file or at
// https://developers.google.com/open-source/licenses/bsd

package main

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"crypto/mldsa"

	"filippo.io/yubikey-agent/internal/fakeyk"
	"filippo.io/yubikey-agent/internal/hwtest"
	"filippo.io/yubikey-agent/internal/piv"
	"filippo.io/yubikey-agent/internal/pivhybrid"
	"filippo.io/yubikey-agent/internal/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// env is a self-contained test harness pairing a fake YubiKey, an Agent, and a
// simulated user (handling PIN prompts, notifications, and touch/unplug
// events). Tests interact with the agent through the SSH agent protocol rather
// than its internals:
//
//	e := newEnv(t, fakeyk.Firmware571)
//	key := e.setup("hunter22")[0]
//	if err := e.sign(key); err != nil {
//		t.Fatal(err)
//	}
//	if got := e.prompts(); len(got) != 1 {
//		t.Errorf("the user was asked for the PIN %d times, want once", len(got))
//	}
type env struct {
	t *testing.T

	// card is the fake YubiKey in standalone fake tests, exposed for simulating
	// physical actions (Unplug, Plug, SetTouch, Touches). Nil in hardware tests.
	card *fakeyk.Card

	// joined are the envs of the YubiKeys that share the agent, if this env was
	// returned by join.
	joined []*env

	// hw is the hwtest.Card for hardware tests (backed by a physical test key
	// or its paired fake), or the zero value in standalone fake tests.
	hw hwtest.Card

	// agent is the Agent under test; tests talk to it via connect, keys, sign,
	// and login.
	agent *Agent

	version piv.Version
	fips    bool
	serial  uint32

	mu      sync.Mutex
	logs    bytes.Buffer
	pin     string   // PIN configured during setup or by testCredentials
	answers []string // queued responses for upcoming PIN prompts
	saved   string   // keyring-saved PIN returned silently unless wrong is true

	weakKey    bool   // pass -include-weak-compatibility-key to setup
	onSetupPIN func() // called while setup waits for the user to type a PIN
	onPrompt   func() // called while a PIN prompt is open
	prompted   []int  // tries left shown by each PIN prompt
	wrong      []bool // whether each PIN prompt said the last PIN was wrong
	notified   []string
}

// testSerial is the serial number assigned to each env's fake YubiKey.
const testSerial = 12345678

// cancel is a sentinel passed to env.answer to simulate the user cancelling
// the PIN prompt.
const cancel = "\x00cancel"

// newEnv creates a test harness with a freshly reset, plugged-in fake YubiKey.
func newEnv(t *testing.T, fw *fakeyk.Firmware) *env {
	t.Helper()
	return newEnvSerial(t, fw, testSerial)
}

// newEnvSerial is like newEnv, but assigns the given serial number to the fake
// YubiKey.
func newEnvSerial(t *testing.T, fw *fakeyk.Firmware, serial uint32) *env {
	t.Helper()
	e := &env{t: t, card: fakeyk.NewTest(t, fw, serial), version: fw.Version(), fips: fw.FIPS(), serial: serial}
	log.SetOutput(io.MultiWriter(t.Output(), logWriter{e}))
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	e.agent = &Agent{
		client: piv.Client{Backend: fakeyk.NewBackend(e.card)},
		prompt: e.prompt,
		notify: e.notify,
	}
	t.Cleanup(func() { e.agent.Close() })
	return e
}

// eachFirmware runs f as a subtest against every firmware profile in fakeyk.
func eachFirmware(t *testing.T, f func(t *testing.T, e *env)) {
	for _, fw := range fakeyk.Firmwares() {
		t.Run(fw.String(), func(t *testing.T) { f(t, newEnv(t, fw)) })
	}
}

type logWriter struct{ e *env }

func (w logWriter) Write(p []byte) (int, error) {
	w.e.mu.Lock()
	defer w.e.mu.Unlock()
	return w.e.logs.Write(p)
}

func (e *env) logged() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.logs.String()
}

// metadata reports whether the firmware supports GET METADATA (>= 5.3).
func (e *env) metadata() bool {
	v := e.version
	return v.Major > 5 || v.Major == 5 && v.Minor >= 3
}

// otherProgramKey generates a key in slot 9a without a certificate, simulating
// another PIV tool. Requires a fresh card and a closed agent.
func (e *env) otherProgramKey() crypto.PublicKey {
	e.t.Helper()
	yk := e.open()
	defer yk.Close()
	mk := piv.DefaultManagementKey
	if e.fips57() {
		mk = e.otherToolAccess(yk, "hunter22", true)
	}
	pub, err := yk.GenerateKey(mk, piv.SlotAuthentication, piv.Key{
		Algorithm:   piv.AlgorithmEC256,
		PINPolicy:   piv.PINPolicyOnce,
		TouchPolicy: keyTouchPolicy,
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return pub
}

// connBackend captures the most recently opened Conn into *conn.
type connBackend struct {
	piv.Backend
	conn *piv.Conn
}

func (b connBackend) Connect(reader string, mode piv.ShareMode) (piv.Conn, error) {
	c, err := b.Backend.Connect(reader, mode)
	if err == nil {
		*b.conn = c
	}
	return c, err
}

// generateX25519 returns the raw response to GENERATE for an X25519 key
// (internal/piv does not support X25519). Requires a closed agent.
//
// It keeps factory credentials on non-FIPS firmware so TestSetupUnknownKey can
// run a fresh setup afterward. On firmware 5.7 FIPS it changes credentials
// first, otherwise GENERATE returns 6985 before checking the algorithm.
func (e *env) generateX25519(slot piv.Slot) []byte {
	e.t.Helper()
	var conn piv.Conn
	client := piv.Client{Backend: connBackend{e.agent.client.Backend, &conn}}
	yk, err := openYK(&client, piv.Exclusive)
	if err != nil {
		e.t.Fatal(err)
	}
	defer yk.Close()
	mk := piv.DefaultManagementKey
	if e.fips57() {
		e.testCredentials(yk)
		mk = testKey
	}
	if err := yk.AuthenticateManagementKey(mk); err != nil {
		e.t.Fatal(err)
	}
	// GENERATE ASYMMETRIC KEY PAIR: alg 0xe1 (X25519), PIN policy once, touch
	// policy never. Response: 7F49 { 86 <32-byte key> } 9000.
	resp, err := conn.Transmit([]byte{0x00, 0x47, 0x00, byte(slot.Key), 0x0b,
		0xac, 0x09, 0x80, 0x01, 0xe1, 0xaa, 0x01, 0x02, 0xab, 0x01, 0x01})
	if err != nil {
		e.t.Fatalf("generating an X25519 key: %v", err)
	}
	return resp
}

// olderSetup simulates a YubiKey set up by an earlier version of yubikey-agent
// (PIN-protected management key and slot 9a key, without the pivman flag).
func (e *env) olderSetup(pin string) ssh.PublicKey {
	e.t.Helper()
	yk := e.open()
	defer yk.Close()
	key := e.otherToolAccess(yk, pin, false)
	pub, err := yk.GenerateKey(key, piv.SlotAuthentication, piv.Key{
		Algorithm:   piv.AlgorithmEC256,
		PINPolicy:   piv.PINPolicyOnce,
		TouchPolicy: keyTouchPolicy,
	})
	if err != nil {
		e.t.Fatal(err)
	}
	cert, err := newCertificate(pub)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := yk.SetCertificate(key, piv.SlotAuthentication, cert); err != nil {
		e.t.Fatal(err)
	}
	sshKey, err := ssh.NewPublicKey(pub)
	if err != nil {
		e.t.Fatal(err)
	}
	return sshKey
}

// newCertificate builds the signed certificate format used by older versions
// of yubikey-agent.
func newCertificate(pub crypto.PublicKey) (*x509.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("Failed to generate parent key: %w", err)
	}
	parent := &x509.Certificate{
		Subject: pkix.Name{
			Organization:       []string{"yubikey-agent"},
			OrganizationalUnit: []string{"v0.1.6"},
		},
		PublicKey: priv.Public(),
	}
	template := &x509.Certificate{
		Subject: pkix.Name{
			CommonName: "SSH key",
		},
		NotAfter:     time.Now().AddDate(42, 0, 0),
		NotBefore:    time.Now(),
		SerialNumber: randomSerialNumber(),
		KeyUsage:     x509.KeyUsageKeyAgreement | x509.KeyUsageDigitalSignature,
	}
	certBytes, err := x509.CreateCertificate(rand.Reader, template, parent, pub, priv)
	if err != nil {
		return nil, fmt.Errorf("Failed to generate certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(certBytes)
	if err != nil {
		return nil, fmt.Errorf("Failed to parse certificate: %w", err)
	}
	return cert, nil
}

// otherToolSetup simulates a YubiKey configured by another tool such as
// age-plugin-yubikey (PIN-protected management key with pivman flag, and a key
// in retired slot 0x82).
func (e *env) otherToolSetup(pin string) *x509.Certificate {
	e.t.Helper()
	yk := e.open()
	defer yk.Close()
	key := e.otherToolAccess(yk, pin, true)
	slot, _ := piv.RetiredKeyManagementSlot(0x82)
	pub, err := yk.GenerateKey(key, slot, piv.Key{
		Algorithm:   piv.AlgorithmEC256,
		PINPolicy:   piv.PINPolicyOnce,
		TouchPolicy: keyTouchPolicy,
	})
	if err != nil {
		e.t.Fatal(err)
	}
	cert, err := otherToolCertificate(pub)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := yk.SetCertificate(key, slot, cert); err != nil {
		e.t.Fatal(err)
	}
	return cert
}

// otherToolCertificate creates a certificate mimicking age-plugin-yubikey.
func otherToolCertificate(pub crypto.PublicKey) (*x509.Certificate, error) {
	// Sign with a throwaway key to avoid needing a PIN or touch; nothing verifies it.
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization:       []string{"age-plugin-yubikey"},
			OrganizationalUnit: []string{"0.6.0"},
			CommonName:         "age identity",
		},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, signer)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// otherToolAccess rotates the default PIN, PUK, and management key on yk,
// storing the management key in PIN-protected metadata (and setting the pivman
// flag if mark is true).
func (e *env) otherToolAccess(yk *piv.YubiKey, pin string, mark bool) []byte {
	e.t.Helper()
	key := make([]byte, 24)
	rand.Read(key)
	if err := yk.SetManagementKey(piv.DefaultManagementKey, key); err != nil {
		e.t.Fatal(err)
	}
	if err := yk.SetMetadata(key, &piv.Metadata{ManagementKey: &key}); err != nil {
		e.t.Fatal(err)
	}
	if mark {
		if err := yk.SetManagementKeyStored(key); err != nil {
			e.t.Fatal(err)
		}
	}
	if err := yk.SetPIN(piv.DefaultPIN, pin); err != nil {
		e.t.Fatal(err)
	}
	if err := yk.SetPUK(piv.DefaultPUK, pin); err != nil {
		e.t.Fatal(err)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.pin = pin
	return key
}

// otherToolChanges rotates the PIN-protected management key and rewrites the
// pivman data object and CHUID (simulating ykman). Requires a closed agent.
func (e *env) otherToolChanges(pin string) {
	e.t.Helper()
	yk := e.open()
	defer yk.Close()
	m, err := yk.Metadata(pin)
	if err != nil || m.ManagementKey == nil {
		e.t.Fatalf("Metadata() = %+v, %v, want the management key", m, err)
	}
	key := make([]byte, 24)
	rand.Read(key)
	if err := yk.SetManagementKey(*m.ManagementKey, key); err != nil {
		e.t.Fatal(err)
	}
	for _, id := range []uint32{0x5fff00, 0x5fc102} {
		data, err := yk.Object(id)
		if errors.Is(err, piv.ErrNotFound) {
			continue
		}
		if err != nil {
			e.t.Fatalf("Object(%06x): %v", id, err)
		}
		if err := yk.SetObject(key, id, data); err != nil {
			e.t.Fatalf("another tool can't change object %06x: %v", id, err)
		}
	}
	if err := yk.SetMetadata(key, &piv.Metadata{ManagementKey: &key}); err != nil {
		e.t.Fatalf("another tool can't store a new management key: %v", err)
	}

	if m, err := yk.Metadata(pin); err != nil || m.ManagementKey == nil || !bytes.Equal(*m.ManagementKey, key) {
		e.t.Errorf("after the change Metadata() = %+v, %v, want the new management key", m, err)
	}
	if stored, err := yk.ManagementKeyStored(); err != nil || !stored {
		e.t.Errorf("after the change ManagementKeyStored() = %v, %v", stored, err)
	}
	if err := yk.AuthenticateManagementKey(key); err != nil {
		e.t.Errorf("the new management key: %v", err)
	}
}

func (e *env) managementKey(pin string) []byte {
	e.t.Helper()
	yk := e.otherProgram()
	if err := yk.Begin(); err != nil {
		e.t.Fatal(err)
	}
	defer yk.End()
	m, err := yk.Metadata(pin)
	if err != nil || m.ManagementKey == nil {
		e.t.Fatalf("Metadata() = %+v, %v, want the management key", m, err)
	}
	return *m.ManagementKey
}

func (e *env) marked() bool {
	e.t.Helper()
	yk := e.otherProgram()
	if err := yk.Begin(); err != nil {
		e.t.Fatal(err)
	}
	defer yk.End()
	stored, err := yk.ManagementKeyStored()
	if err != nil {
		e.t.Fatal(err)
	}
	return stored
}

// duringPrompt registers f to run inside each PIN prompt before answering.
func (e *env) duringPrompt(f func()) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.onPrompt = f
}

// testPIN and testKey are the credentials configured by testCredentials.
const testPIN = "testtest"

var testKey = bytes.Repeat([]byte{0x42}, 24)

// testCredentials replaces the factory PIN, PUK, and management key with
// testPIN and testKey, and records testPIN for subsequent PIN prompts. It is a
// no-op if the card already uses testKey.
//
// Firmware 5.7 FIPS refuses to generate keys with factory credentials, so
// tests that provision keys directly call this unconditionally on all
// firmware.
func (e *env) testCredentials(yk *piv.YubiKey) {
	e.t.Helper()
	if yk.AuthenticateManagementKey(testKey) == nil {
		return
	}
	if err := yk.SetPIN(piv.DefaultPIN, testPIN); err != nil {
		e.t.Fatal(err)
	}
	if err := yk.SetPUK(piv.DefaultPUK, testPIN); err != nil {
		e.t.Fatal(err)
	}
	if err := yk.SetManagementKey(piv.DefaultManagementKey, testKey); err != nil {
		e.t.Fatal(err)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.pin = testPIN
}

// provision sets test credentials and generates a P-256 key and certificate in
// slot 9a with the given policies. Requires a closed agent.
func (e *env) provision(pin piv.PINPolicy, touch piv.TouchPolicy) ssh.PublicKey {
	e.t.Helper()
	yk := e.open()
	defer yk.Close()
	e.testCredentials(yk)
	pub, err := yk.GenerateKey(testKey, piv.SlotAuthentication, piv.Key{
		Algorithm:   piv.AlgorithmEC256,
		PINPolicy:   pin,
		TouchPolicy: touch,
	})
	if err != nil {
		e.t.Fatal(err)
	}
	cert, err := newCertificate(pub)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := yk.SetCertificate(testKey, piv.SlotAuthentication, cert); err != nil {
		e.t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		e.t.Fatal(err)
	}
	return key
}

// objectFault reports whether this firmware has the < 5.4.3 bug where
// modifying an object written before a large object crashes the card.
func (e *env) objectFault() bool {
	v := e.version
	return v.Major < 5 || v.Major == 5 && (v.Minor < 4 || v.Minor == 4 && v.Patch < 3)
}

func (e *env) ed25519() bool {
	v := e.version
	return v.Major > 5 || v.Major == 5 && v.Minor >= 7
}

func (e *env) fips57() bool {
	return e.fips && e.ed25519()
}

func (e *env) x25519() bool {
	return e.ed25519() && !e.fips57()
}

func (e *env) pinPolicyNever() bool {
	return !e.fips57()
}

func (e *env) tdes() bool {
	return e.version.Major < 6 && !e.fips57()
}

func (e *env) mldsa() bool {
	return e.version.Major >= 6
}

// open opens an exclusive connection to the YubiKey for test setup.
func (e *env) open() *piv.YubiKey {
	e.t.Helper()
	yk, err := openYK(&e.agent.client, piv.Exclusive)
	if err != nil {
		e.t.Fatal(err)
	}
	// Reading the serial satisfies hwtest's write guard on real hardware keys.
	if serial, err := yk.Serial(); err == nil && serial != e.serial {
		e.t.Fatalf("the YubiKey has serial number %d, want %d", serial, e.serial)
	}
	return yk
}

// keyKind describes a key type that addKey can provision.
type keyKind struct {
	sshType string
	alg     piv.Algorithm
	stored  func() (crypto.Signer, error) // nil for non-hybrid keys
	inSlot  string                        // slot algorithm name for test failure messages
}

func storedMLDSA(params mldsa.Parameters) func() (crypto.Signer, error) {
	return func() (crypto.Signer, error) { return mldsa.GenerateKey(params) }
}

func storedEd25519() (crypto.Signer, error) {
	_, key, err := ed25519.GenerateKey(nil)
	return key, err
}

var (
	kindP256    = keyKind{"ecdsa-sha2-nistp256", piv.AlgorithmEC256, nil, "P-256"}
	kindP384    = keyKind{"ecdsa-sha2-nistp384", piv.AlgorithmEC384, nil, "P-384"}
	kindEd25519 = keyKind{"ssh-ed25519", piv.AlgorithmEd25519, nil, "Ed25519"}
	// Hybrids with the traditional key in the slot.
	kindMLDSA87P384    = keyKind{"ssh-mldsa87-p384", piv.AlgorithmEC384, storedMLDSA(mldsa.MLDSA87()), "P-384"}
	kindMLDSA44Ed25519 = keyKind{"ssh-mldsa44-ed25519", piv.AlgorithmEd25519, storedMLDSA(mldsa.MLDSA44()), "Ed25519"}
	// Hybrid with the ML-DSA key in the slot.
	kindMLDSA44Ed25519Card = keyKind{"ssh-mldsa44-ed25519", piv.AlgorithmMLDSA44, storedEd25519, "ML-DSA-44"}
)

// unordered disables APDU exchange comparison for subsequent commands in
// hardware tests, for use before spawning concurrent goroutines. No-op in
// standalone fake tests.
func (e *env) unordered() { e.hw.Unordered() }

// touches returns the fake card's touch count, or 0 in hardware tests.
func (e *env) touches() int {
	if e.card == nil {
		return 0
	}
	return e.card.Touches()
}

// touchCache is how long a touch lasts with [piv.TouchPolicyCached].
const touchCache = 15 * time.Second

// expireTouch advances the clock of the fake cards until any cached touch has
// run out. No-op in hardware tests, which don't use touch.
func (e *env) expireTouch() {
	if e.card != nil {
		e.card.Advance(touchCache)
	}
	for _, j := range e.joined {
		j.expireTouch()
	}
}

// touchesPerSignature returns the expected touch count per signature made
// without a cached touch.
func (e *env) touchesPerSignature() int {
	if e.card == nil || keyTouchPolicy == piv.TouchPolicyNever {
		return 0
	}
	return 1
}

// hybrids returns the hybrid key kinds supported by the YubiKey, with the
// largest certificate last.
func (e *env) hybrids() []keyKind {
	var kinds []keyKind
	if e.mldsa() {
		kinds = append(kinds, kindMLDSA44Ed25519Card)
	}
	if e.ed25519() {
		kinds = append(kinds, kindMLDSA44Ed25519)
	}
	return append(kinds, kindMLDSA87P384)
}

func (e *env) retired(key uint32) piv.Slot {
	e.t.Helper()
	s, ok := piv.RetiredKeyManagementSlot(key)
	if !ok {
		e.t.Fatalf("no slot %#02x", key)
	}
	return s
}

// compositeKey independently encodes an SSH composite public key from a and b
// (one of which must be an ML-DSA public key) per draft-ietf-sshm-composite-sigs.
func compositeKey(t *testing.T, sshType string, a, b crypto.PublicKey) ssh.PublicKey {
	t.Helper()
	pq, other := a, b
	if _, ok := pq.(*mldsa.PublicKey); !ok {
		pq, other = b, a
	}
	raw := pq.(*mldsa.PublicKey).Bytes()
	switch traditional := other.(type) {
	case *ecdsa.PublicKey:
		q, err := traditional.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		raw = append(raw, ssh.Marshal(struct{ Q []byte }{q})...)
	case ed25519.PublicKey:
		raw = append(raw, traditional...)
	default:
		t.Fatalf("no composite with a %T key", other)
	}
	key, err := ssh.ParsePublicKey(ssh.Marshal(struct {
		Algo string
		Key  []byte
	}{sshType, raw}))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// addKey sets test credentials and provisions a key of kind in slot (0x9a or a
// retired slot) with keyTouchPolicy, returning its SSH public key.
func (e *env) addKey(slot uint32, kind keyKind, pin piv.PINPolicy) ssh.PublicKey {
	e.t.Helper()
	yk := e.open()
	// Reset the card to clear any PIN verification used while sealing.
	defer yk.CloseWith(piv.ResetCard)
	s := piv.SlotAuthentication
	if slot != 0x9a {
		s = e.retired(slot)
	}
	e.testCredentials(yk)
	pub, err := yk.GenerateKey(testKey, s, piv.Key{
		Algorithm:   kind.alg,
		PINPolicy:   pin,
		TouchPolicy: keyTouchPolicy,
	})
	if err != nil {
		e.t.Fatal(err)
	}
	if kind.stored == nil {
		cert, err := newUnsignedCertificate(pub)
		if err != nil {
			e.t.Fatal(err)
		}
		if err := yk.SetCertificate(testKey, s, cert); err != nil {
			e.t.Fatal(err)
		}
		key, err := ssh.NewPublicKey(pub)
		if err != nil {
			e.t.Fatal(err)
		}
		return key
	}

	if pin != piv.PINPolicyNever {
		if err := yk.VerifyPIN(testPIN); err != nil {
			e.t.Fatal(err)
		}
	}
	stored, err := kind.stored()
	if err != nil {
		e.t.Fatal(err)
	}
	if err := pivhybrid.SetStoredKey(yk, testKey, s, pub, pin, stored); err != nil {
		e.t.Fatal(err)
	}
	ext, err := pivhybrid.Extension(stored.Public())
	if err != nil {
		e.t.Fatal(err)
	}
	cert, err := newUnsignedCertificate(pub, ext)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := yk.SetCertificate(testKey, s, cert); err != nil {
		e.t.Fatal(err)
	}
	return compositeKey(e.t, kind.sshType, pub, stored.Public())
}

func (e *env) reader() string {
	e.t.Helper()
	readers, err := e.agent.client.Cards()
	if err != nil || len(readers) != 1 {
		e.t.Fatalf("Cards() = %v, %v, want one reader", readers, err)
	}
	return readers[0]
}

// pukTries returns the remaining PUK retry count before the call. It probes
// with a wrong PUK to read the counter from the error, then restores the retry
// counter with a no-op SetPUK using the current puk.
func (e *env) pukTries(puk string) int {
	e.t.Helper()
	yk := e.otherProgram()
	if err := yk.Begin(); err != nil {
		e.t.Fatal(err)
	}
	defer yk.End()
	var wrong piv.AuthErr
	if err := yk.SetPUK("wrongpuk", "wrongpuk"); !errors.As(err, &wrong) {
		e.t.Fatalf("SetPUK with a wrong PUK: %v", err)
	}
	if err := yk.SetPUK(puk, puk); err != nil {
		e.t.Fatalf("SetPUK with the PUK: %v", err)
	}
	return wrong.Retries + 1
}

// otherProgram opens a shared connection to the YubiKey, simulating a
// concurrent tool such as ykman or age-plugin-yubikey.
func (e *env) otherProgram() *piv.YubiKey {
	e.t.Helper()
	yk, err := e.agent.client.OpenShared(e.reader())
	if err != nil {
		e.t.Fatalf("another program can't open the YubiKey: %v", err)
	}
	e.t.Cleanup(func() { yk.Close() })
	return yk
}

// prompt implements Agent.prompt for the test harness.
func (e *env) prompt(serial uint32, retries int, wrong bool) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if serial != e.serial {
		e.t.Errorf("the PIN prompt is for YubiKey #%d, want #%d", serial, e.serial)
	}
	e.prompted = append(e.prompted, retries)
	e.wrong = append(e.wrong, wrong)
	if f := e.onPrompt; f != nil {
		e.mu.Unlock()
		f()
		e.mu.Lock()
	}
	if e.saved != "" && !wrong {
		return e.saved, nil
	}
	answer := e.pin
	if len(e.answers) > 0 {
		answer, e.answers = e.answers[0], e.answers[1:]
	}
	if answer == cancel {
		return "", errors.New("the user closed the PIN prompt")
	}
	return answer, nil
}

func (e *env) notify(message string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.notified = append(e.notified, message)
}

// answer queues responses for upcoming PIN prompts (including the [cancel]
// sentinel). Once exhausted, prompts fall back to the PIN configured by setup.
func (e *env) answer(pins ...string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.answers = pins
}

// save configures the prompt to return pin silently unless wrong is true,
// simulating a PIN cached in the OS keyring by pinentry.
func (e *env) save(pin string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.saved = pin
}

// prompts returns the remaining-retry counts passed to every PIN prompt so far.
func (e *env) prompts() []int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.prompted)
}

// saidWrong returns the wrong-PIN flag passed to every PIN prompt so far.
func (e *env) saidWrong() []bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.wrong)
}

// notifications returns all notification messages displayed so far.
func (e *env) notifications() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.notified)
}

// setup runs "yubikey-agent -setup" with pin, stores pin as the default prompt
// response, and returns the SSH public keys printed by setup.
//
// Because the agent holds the YubiKey exclusively, call e.agent.Close first if
// the agent has already opened the card.
func (e *env) setup(pin string) []ssh.PublicKey {
	e.t.Helper()
	out, err := e.runSetup(pin, pin)
	if err != nil {
		e.t.Fatalf("setup failed: %v\n%s", err, out)
	}
	keys := publicKeys(out)
	if len(keys) == 0 {
		e.t.Fatalf("setup printed no SSH public key:\n%s", out)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.pin = pin
	return keys
}

// defaultTypes returns the SSH key types setup provisions by default for this
// firmware, strongest first.
func (e *env) defaultTypes() []string {
	switch {
	case e.mldsa():
		return []string{ssh.KeyAlgoMLDSA44Ed25519, ssh.KeyAlgoECDSA384}
	case e.ed25519():
		return []string{ssh.KeyAlgoMLDSA87P384, ssh.KeyAlgoMLDSA44Ed25519, ssh.KeyAlgoECDSA384}
	}
	return []string{ssh.KeyAlgoMLDSA87P384, ssh.KeyAlgoECDSA384}
}

// weakType returns the 256-bit compatibility key type setup adds for this
// firmware.
func (e *env) weakType() string {
	if e.ed25519() {
		return ssh.KeyAlgoED25519
	}
	return ssh.KeyAlgoECDSA256
}

func keyTypes(keys []ssh.PublicKey) []string {
	var types []string
	for _, k := range keys {
		types = append(types, k.Type())
	}
	return types
}

// certificates returns all certificates in slot 9a and retired slots, keyed by
// slot ID.
func (e *env) certificates() map[uint32]*x509.Certificate {
	e.t.Helper()
	yk := e.otherProgram()
	if err := yk.Begin(); err != nil {
		e.t.Fatal(err)
	}
	defer yk.End()
	certs := make(map[uint32]*x509.Certificate)
	slots := []piv.Slot{piv.SlotAuthentication}
	for key := uint32(0x82); key <= 0x95; key++ {
		slots = append(slots, e.retired(key))
	}
	for _, slot := range slots {
		cert, err := yk.Certificate(slot)
		if errors.Is(err, piv.ErrNotFound) {
			continue
		}
		if err != nil {
			e.t.Fatalf("the certificate of slot %v: %v", slot, err)
		}
		certs[slot.Key] = cert
	}
	return certs
}

// signEach signs with each key and verifies the expected touch count.
func (e *env) signEach(keys []ssh.PublicKey) {
	e.t.Helper()
	for _, key := range keys {
		touches := e.touches()
		if err := e.sign(key); err != nil {
			e.t.Errorf("signature with the %s key: %v", key.Type(), err)
		}
		if got := e.touches() - touches; got != e.touchesPerSignature() {
			e.t.Errorf("a signature with the %s key took %d touches, want %d", key.Type(), got, e.touchesPerSignature())
		}
	}
}

// loginKey returns the first key supported by x/crypto/ssh's SSH client
// (skipping ssh-mldsa87-p384).
func loginKey(keys []ssh.PublicKey) ssh.PublicKey {
	for _, k := range keys {
		if k.Type() != ssh.KeyAlgoMLDSA87P384 {
			return k
		}
	}
	return nil
}

func samePublicKeys(a, b []ssh.PublicKey) bool {
	return slices.EqualFunc(a, b, func(x, y ssh.PublicKey) bool {
		return bytes.Equal(x.Marshal(), y.Marshal())
	})
}

// runSetup runs "yubikey-agent -setup" with pin and repeat as the two PIN
// inputs, returning the combined stderr and stdout output and any error.
func (e *env) runSetup(pin, repeat string) (output string, err error) {
	e.t.Helper()
	return e.typeSetup(pin, repeat)
}

// typeSetup runs setupYK, feeding pins to consecutive PIN prompts and returning
// an error (simulating Ctrl-C) if setup prompts again after pins are exhausted.
func (e *env) typeSetup(pins ...string) (output string, err error) {
	e.t.Helper()
	readPIN := func() ([]byte, error) {
		if f := e.onSetupPIN; f != nil {
			f()
		}
		if len(pins) == 0 {
			return nil, errors.New("the user pressed Ctrl-C")
		}
		p := pins[0]
		pins = pins[1:]
		return []byte(p), nil
	}
	out := &bytes.Buffer{}
	err = setupYK(&e.agent.client, false, e.weakKey, nil, out, out, readPIN)
	return out.String(), err
}

// runReset executes runReset with answer as the confirmation input.
func (e *env) runReset(answer string) error {
	e.t.Helper()
	yk, err := openYK(&e.agent.client, piv.Shared)
	if err != nil {
		e.t.Fatalf("reset can't open the YubiKey: %v", err)
	}
	defer yk.CloseWith(piv.ResetCard)
	return runReset(yk, strings.NewReader(answer+"\n"), &bytes.Buffer{})
}

// publicKeys parses all authorized_keys-formatted SSH public keys from output.
func publicKeys(output string) []ssh.PublicKey {
	var keys []ssh.PublicKey
	s := bufio.NewScanner(strings.NewReader(output))
	for s.Scan() {
		if key, _, _, _, err := ssh.ParseAuthorizedKey(s.Bytes()); err == nil {
			keys = append(keys, key)
		}
	}
	return keys
}

// closeConn wraps a net.Conn and closes a channel when Close is called.
type closeConn struct {
	net.Conn
	closed chan struct{}
}

func (c *closeConn) Close() error {
	close(c.closed)
	return c.Conn.Close()
}

// dial opens an in-memory connection to the agent and starts serving it.
// It returns the client side and a channel closed when the agent closes its
// side, and registers cleanup to close the client and wait for serveConn.
func (e *env) dial() (conn net.Conn, closed <-chan struct{}) {
	client, server := net.Pipe()
	c := &closeConn{Conn: server, closed: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.agent.serveConn(c)
	}()
	e.t.Cleanup(func() {
		client.Close()
		<-done
	})
	return client, c.closed
}

// connect returns an SSH agent client on a new connection to the agent.
func (e *env) connect() agent.ExtendedAgent {
	conn, _ := e.dial()
	return agent.NewClient(conn)
}

// keys lists the keys exposed by the agent (equivalent to "ssh-add -L").
func (e *env) keys() []*agent.Key {
	e.t.Helper()
	keys, err := e.connect().List()
	if err != nil {
		e.t.Fatalf("the agent failed to list its keys: %v", err)
	}
	return keys
}

// sign requests a signature from the agent using key and verifies it.
//
// It first lets any cached touch run out, so every signature takes a touch. Use
// signCached to sign without waiting.
func (e *env) sign(key ssh.PublicKey) error {
	e.t.Helper()
	e.expireTouch()
	return e.signCached(key)
}

// signCached is like sign, but doesn't wait for a cached touch to run out.
func (e *env) signCached(key ssh.PublicKey) error {
	e.t.Helper()
	data := make([]byte, 32)
	rand.Read(data)
	sig, err := e.connect().Sign(key, data)
	if err != nil {
		return err
	}
	if err := key.Verify(data, sig); err != nil {
		e.t.Errorf("the agent made a signature that doesn't verify: %v", err)
	}
	return nil
}

// login authenticates an SSH client backed solely by the agent against an
// in-process SSH server that accepts authorized. Like sign, it first lets any
// cached touch run out.
func (e *env) login(authorized ...ssh.PublicKey) error {
	e.t.Helper()
	e.expireTouch()
	_, hostKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		e.t.Fatal(err)
	}
	host, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		e.t.Fatal(err)
	}
	server := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			for _, a := range authorized {
				if bytes.Equal(a.Marshal(), key.Marshal()) {
					return nil, nil
				}
			}
			return nil, errors.New("the key is not authorized")
		},
	}
	server.AddHostKey(host)

	// SSH handshakes write simultaneously from both sides, which would deadlock
	// on an unbuffered net.Pipe; use a loopback TCP listener instead.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		e.t.Fatal(err)
	}
	defer l.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		if conn, _, _, err := ssh.NewServerConn(c, server); err == nil {
			conn.Close()
		}
	}()
	defer func() { <-done }()

	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		e.t.Fatal(err)
	}
	defer c.Close()
	conn, _, _, err := ssh.NewClientConn(c, "test", &ssh.ClientConfig{
		User:            "test",
		Auth:            []ssh.AuthMethod{ssh.PublicKeysCallback(e.connect().Signers)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	})
	if err != nil {
		return err
	}
	conn.Close()
	return nil
}

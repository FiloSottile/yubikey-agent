// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package fakeyk implements an in-memory fake YubiKey for testing.
//
// A [Card] emulates a YubiKey running a specific [Firmware] profile. It
// implements the PIV applet and the subset of other applets that a PIV client
// interacts with. Each [Firmware] is modeled on real hardware behavior and
// Yubico's documentation/software.
//
// Fidelity against real hardware is verified by running the PIV client tests
// with the "hardware" build tag, which executes each test against both real
// test keys and the matching fake firmware and compares the APDU exchanges.
//
// Any command whose behavior is not modeled returns an error wrapping
// [ErrNotModeled] instead of guessing.
//
// The fake also models a YubiKey 4 firmware bug that crashes the card (see
// [ErrCrashed]). Use [NewTest] to fail the test automatically if a card
// crashes.
package fakeyk

import (
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"filippo.io/yubikey-agent/internal/piv"
)

// ErrNotModeled is returned when the fake does not model the response to a
// command.
var ErrNotModeled = errors.New("fakeyk: not modeled")

func notModeled(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrNotModeled, fmt.Sprintf(format, args...))
}

// ErrCrashed is returned when a command triggers a modeled firmware crash that
// makes the card unresponsive.
//
// On YubiKey 4 (< 5.0), modifying or deleting an existing data object crashes
// the card and deletes that object if any object written after it exceeds 2805
// bytes. Other objects remain intact. Once crashed, modifying or deleting any
// existing object crashes the card again until PIV is reset, though writing
// new objects still works. YubiKey 5 firmware before 5.4.3 has the same bug
// (see [piv.YubiKey.SetObject]), though fakeyk has no profile for it.
//
// The fake simplifies this behavior in two ways:
//
//   - The current connection fails permanently, while a new connection
//     succeeds immediately (real hardware takes 0.3–4.4s to recover).
//   - Real hardware occasionally hangs on the next command after a crash
//     until replugged; the fake always recovers.
var ErrCrashed = errors.New("fakeyk: the card stopped answering")

// Firmware describes the behavior of a specific YubiKey firmware version,
// modeled on a real device (including its USB interface configuration).
type Firmware struct {
	version [3]byte
	// prerelease reports whether this is pre-release firmware: applets report
	// version 0.0.1 and the real version lives in the management applet's
	// device info.
	prerelease bool
	// fips reports whether this is a FIPS firmware profile.
	fips bool
	// fipsOID is the value of extension 1.3.6.1.4.1.41482.3.10 in the device
	// attestation certificate (5FFF01), or nil for non-FIPS firmware.
	fipsOID []byte

	// formFactor is the form factor byte included in attestation certificates,
	// or 0 if omitted.
	formFactor byte
	// attestationCA reports whether the attestation certificate includes the
	// BasicConstraints CA:TRUE extension.
	attestationCA bool
	// otp reports whether the OTP applet is enabled and selectable.
	otp bool

	// chunk is the maximum response payload size per APDU before chaining.
	chunk int
	// moreZero reports whether SW2 is 0x00 (instead of 0xff) in a 0x61xx
	// status word when more than 255 response bytes remain.
	moreZero bool

	// serialInPIV reports whether the PIV applet supports GET SERIAL;
	// otherwise the serial number must be read from the OTP applet.
	serialInPIV bool
	// metadata reports whether the PIV applet supports GET METADATA.
	metadata bool
	// aesManagementKey reports whether AES management keys are supported.
	aesManagementKey bool
	// tdesManagementKey reports whether 3DES management keys are supported.
	tdesManagementKey bool
	// defaultManagementAlg is the algorithm of the factory default management key.
	defaultManagementAlg byte
	// ed25519 reports whether slots support Ed25519 keys.
	ed25519 bool
	// x25519 reports whether slots support X25519 keys.
	x25519 bool
	// mldsa reports whether slots support ML-DSA keys.
	mldsa bool
	// pinPolicyNever reports whether key generation accepts PINPolicyNever
	// and uses it by default for slot 9e.
	pinPolicyNever bool
	// fipsApprovedGate reports whether PIN-protected GET DATA and GENERATE
	// return SW 6985 until the PIN, PUK, and management key are all non-default.
	fipsApprovedGate bool

	// logout reports whether VERIFY with P1=0xff clears PIN verification.
	logout bool
	// wrongPINForgets reports whether a failed VERIFY clears a previously
	// verified PIN.
	wrongPINForgets bool
	// selectForgets reports whether re-selecting the already active PIV applet
	// clears PIN and management key authentication.
	selectForgets bool
	// failedSelectDeselects reports whether a failed SELECT clears the
	// currently selected applet.
	failedSelectDeselects bool
	// commandsAgePIN reports whether PINPolicyAlways requires VERIFY to be the
	// immediately preceding command. When false, read-only commands and
	// PINPolicyNever signatures may intervene.
	commandsAgePIN bool
	// maxCommand is the maximum total command payload size across chained
	// APDUs (leaving 3063 bytes for a data object's value).
	maxCommand int
	// storage is the total shared data-object storage in bytes. Each stored
	// object consumes 7 bytes of overhead beyond its GET DATA response; the
	// attestation certificate counts toward this limit.
	storage int
	// fragileObject is the size threshold (in bytes) for the [ErrCrashed] bug:
	// modifying or deleting an object crashes if a newer object exceeds this
	// size. Zero disables the bug.
	fragileObject int
	// longPIN requires new PINs and PUKs to be 8 characters.
	longPIN bool
	// pinComplexity reports whether new PINs and PUKs equal to the default
	// PUK or consisting of a single repeated byte are rejected with SW 6985.
	pinComplexity bool
	// functionNotSupported returns SW 6A81 instead of 6D00 when GET METADATA
	// is unsupported.
	functionNotSupported bool
}

// Supported firmware profiles.
var (
	// Firmware437 models a YubiKey 4 with OTP, U2F, and CCID enabled.
	Firmware437 = &Firmware{
		version:               [3]byte{4, 3, 7},
		otp:                   true,
		chunk:                 254,
		tdesManagementKey:     true,
		defaultManagementAlg:  alg3DES,
		pinPolicyNever:        true,
		selectForgets:         true,
		failedSelectDeselects: true,
		commandsAgePIN:        true,
		maxCommand:            3072,
		storage:               51193,
		fragileObject:         2805,
	}
	// Firmware543 models a YubiKey 5 NFC with FIDO and CCID enabled.
	Firmware543 = &Firmware{
		version:              [3]byte{5, 4, 3},
		formFactor:           0x01,
		attestationCA:        true,
		chunk:                256,
		moreZero:             true,
		serialInPIV:          true,
		metadata:             true,
		aesManagementKey:     true,
		tdesManagementKey:    true,
		defaultManagementAlg: alg3DES,
		pinPolicyNever:       true,
		logout:               true,
		wrongPINForgets:      true,
		commandsAgePIN:       true,
		maxCommand:           3072,
		storage:              51193,
	}
	// Firmware543FIPS models a YubiKey 5C Nano FIPS with OTP enabled.
	Firmware543FIPS = &Firmware{
		version:              [3]byte{5, 4, 3},
		fips:                 true,
		fipsOID:              []byte{0x02, 0x01, 0x07},
		formFactor:           0x84,
		attestationCA:        true,
		otp:                  true,
		chunk:                256,
		moreZero:             true,
		serialInPIV:          true,
		metadata:             true,
		aesManagementKey:     true,
		tdesManagementKey:    true,
		defaultManagementAlg: alg3DES,
		pinPolicyNever:       true,
		logout:               true,
		wrongPINForgets:      true,
		commandsAgePIN:       true,
		maxCommand:           3072,
		storage:              51193,
	}
	// Firmware571 models a YubiKey 5Ci with FIDO and CCID enabled.
	Firmware571 = &Firmware{
		version:              [3]byte{5, 7, 1},
		formFactor:           0x05,
		attestationCA:        true,
		chunk:                256,
		moreZero:             true,
		serialInPIV:          true,
		metadata:             true,
		aesManagementKey:     true,
		tdesManagementKey:    true,
		defaultManagementAlg: algAES192,
		ed25519:              true,
		x25519:               true,
		pinPolicyNever:       true,
		logout:               true,
		wrongPINForgets:      true,
		maxCommand:           3072,
		storage:              51193,
	}
	// Firmware574FIPS models a YubiKey 5C Nano FIPS with OTP disabled.
	Firmware574FIPS = &Firmware{
		version:              [3]byte{5, 7, 4},
		fips:                 true,
		fipsOID:              []byte{0x02, 0x01, 0x08},
		formFactor:           0x84,
		attestationCA:        true,
		chunk:                256,
		moreZero:             true,
		serialInPIV:          true,
		metadata:             true,
		aesManagementKey:     true,
		defaultManagementAlg: algAES192,
		ed25519:              true,
		fipsApprovedGate:     true,
		logout:               true,
		wrongPINForgets:      true,
		maxCommand:           3072,
		storage:              51193,
		longPIN:              true,
		pinComplexity:        true,
	}
)

// Firmware600Beta models the 6.0.0 beta 1 firmware: it behaves like
// [Firmware571], except it reports a pre-release version (0.0.1 from applets,
// real version in management device info), rejects 3DES management keys, and
// supports ML-DSA keys.
//
// https://github.com/Yubico/yubikey-manager/blob/release/6.0.0-beta.1/crates/yubikit/src/management.rs
// https://github.com/Yubico/yubikey-manager/blob/release/6.0.0-beta.1/crates/yubikit/src/piv.rs
var Firmware600Beta = func() *Firmware {
	fw := *Firmware571
	fw.version = [3]byte{6, 0, 0}
	fw.prerelease = true
	fw.tdesManagementKey = false
	fw.mldsa = true
	return &fw
}()

// Firmware437NotSupported is [Firmware437] modified to return SW 6A81
// (function not supported) instead of 6D00 for GET METADATA. It is based on
// github.com/igloo22225/lugh rather than direct hardware observation and is
// omitted from [Firmwares].
var Firmware437NotSupported = func() *Firmware {
	fw := *Firmware437
	fw.functionNotSupported = true
	return &fw
}()

// Firmwares returns all supported firmware profiles.
func Firmwares() []*Firmware {
	return []*Firmware{Firmware437, Firmware543, Firmware543FIPS, Firmware571, Firmware574FIPS, Firmware600Beta}
}

// FIPS reports whether this is a FIPS firmware profile.
func (f *Firmware) FIPS() bool { return f.fips }

// String returns the firmware version formatted as "major.minor.patch", with
// ".beta.1" appended for pre-release firmware and " FIPS" for FIPS firmware.
func (f *Firmware) String() string {
	s := fmt.Sprintf("%d.%d.%d", f.version[0], f.version[1], f.version[2])
	if f.prerelease {
		s += ".beta.1"
	}
	if f.fips {
		s += " FIPS"
	}
	return s
}

// Version returns the real firmware version (even for pre-release firmware
// whose applets report 0.0.1).
func (f *Firmware) Version() piv.Version {
	return piv.Version{Major: int(f.version[0]), Minor: int(f.version[1]), Patch: int(f.version[2])}
}

// reported returns the version bytes reported directly by applets (0.0.1 for
// pre-release firmware).
func (f *Firmware) reported() []byte {
	if f.prerelease {
		return []byte{0, 0, 1}
	}
	return f.version[:]
}

// Card is an in-memory fake YubiKey. Its state persists across connections,
// matching a physical YubiKey that stays plugged in.
type Card struct {
	fw     *Firmware
	serial uint32

	mu sync.Mutex
	// released is broadcast when a transaction ends or a connection closes or
	// becomes unusable.
	released *sync.Cond
	conns    []*conn
	// transaction is the connection currently holding a transaction, if any.
	transaction    *conn
	untouched      bool
	unplugged      bool
	touches        int
	crashes        []string
	crashesAllowed bool

	// now is the card's simulated clock, advanced only by Advance.
	now time.Duration
	// idleSince is the timestamp when the last open connection closed.
	idleSince time.Duration

	// attestCert is the device attestation certificate, which survives PIV resets.
	attestCert []byte

	pivState
	session
}

// New returns a Card initialized to factory defaults.
func New(fw *Firmware, serial uint32) *Card {
	c := &Card{fw: fw, serial: serial}
	c.released = sync.NewCond(&c.mu)
	c.initAttestation()
	c.resetPIV()
	return c
}

// Firmware returns the card's firmware profile.
func (c *Card) Firmware() *Firmware { return c.fw }

// Serial returns the card's serial number.
func (c *Card) Serial() uint32 { return c.serial }

// NewTest is like [New], but registers a test cleanup that fails the test if
// the card ever crashes (see [ErrCrashed]), unless the test calls
// [Card.AllowCrashes].
func NewTest(t TB, fw *Firmware, serial uint32) *Card {
	c := New(fw, serial)
	t.Cleanup(func() {
		t.Helper()
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.crashesAllowed {
			return
		}
		for _, crash := range c.crashes {
			t.Errorf("the fake YubiKey crashed: %s", crash)
		}
	})
	return c
}

// AllowCrashes prevents [NewTest] from failing the test if the card crashes.
func (c *Card) AllowCrashes() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.crashesAllowed = true
}

// TB is the subset of [testing.TB] required by [NewTest].
type TB interface {
	Helper()
	Errorf(format string, args ...any)
	Cleanup(func())
}

// Crashes returns descriptions of all crashes recorded on the card.
func (c *Card) Crashes() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.crashes)
}

// crash simulates a power loss on the card, records the crash, and returns an
// error wrapping ErrCrashed.
func (c *Card) crash(format string, args ...any) error {
	what := fmt.Sprintf(format, args...)
	c.crashes = append(c.crashes, what)
	c.session = session{}
	return fmt.Errorf("%w: %s", ErrCrashed, what)
}

// Touches returns the number of touch prompts satisfied on the card.
func (c *Card) Touches() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.touches
}

// SetTouch configures whether future touch-requiring operations are satisfied.
// By default, touch prompts succeed immediately.
//
// When touch is false, touch-requiring operations fail immediately with status
// 6982 (the same status as a missing PIN), without real hardware's ~15s timeout.
func (c *Card) SetTouch(touch bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.untouched = !touch
}

// Advance advances the card's simulated clock by d. The fake never reads the
// system wall clock.
//
// Two behaviors depend on this clock:
//
//   - TouchPolicyCached remains valid for 15 seconds.
//   - Idle power-down (matching macOS PC/SC): when no connections are open,
//     the card keeps volatile state (selected applet and PIN verification) for
//     up to 5 seconds and clears it after 8 seconds. Reconnecting between 5
//     and 8 seconds returns [ErrNotModeled].
func (c *Card) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now += d
}

const (
	idleKeeps = 5 * time.Second
	idleLoses = 8 * time.Second
)

// Unplug simulates physically removing the card: its reader disappears,
// volatile state (selected applet and PIN verification) is cleared, and all
// existing connections fail permanently.
//
// Exact post-removal error behavior is synthetic rather than hardware-verified,
// since hardware tests do not physically unplug test keys.
func (c *Card) Unplug() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.unplugged = true
	c.session = session{}
	for _, cn := range c.conns {
		cn.removed = true
	}
	c.conns = nil
	c.transaction = nil
	c.released.Broadcast()
}

// Plug simulates reinserting the card after [Card.Unplug]. Previously opened
// connections remain invalid.
func (c *Card) Plug() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.unplugged = false
	// Session state is already cleared; mark idle past idleLoses so the next
	// connection does not hit the 5–8s unmodeled idle window.
	c.idleSince = c.now - idleLoses
}

// NewBackend returns a [piv.Backend] exposing one reader per card.
//
// Connection semantics match macOS PC/SC: exclusive connections prevent any
// other concurrent connection, while shared connections share the card's
// session state (selected applet and verified PIN). While one connection holds
// a transaction, Begin and Transmit on other connections block. Closing with
// [piv.ResetCard] or [piv.UnpowerCard] clears volatile state and invalidates
// all other open connections until they close, unless the closing connection
// still holds a transaction (in which case macOS ignores the disposition).
func NewBackend(cards ...*Card) piv.Backend {
	return &backend{cards: cards}
}

type backend struct {
	cards []*Card
}

func (b *backend) readerName(i int) string {
	if i == 0 {
		return "Yubico YubiKey FIDO+CCID"
	}
	return fmt.Sprintf("Yubico YubiKey FIDO+CCID %02d", i)
}

func (b *backend) Readers() ([]string, error) {
	var names []string
	for i, c := range b.cards {
		c.mu.Lock()
		unplugged := c.unplugged
		c.mu.Unlock()
		if !unplugged {
			names = append(names, b.readerName(i))
		}
	}
	return names, nil
}

func (b *backend) Connect(reader string, mode piv.ShareMode) (piv.Conn, error) {
	for i, c := range b.cards {
		if b.readerName(i) != reader {
			continue
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.unplugged {
			break
		}
		for _, other := range c.conns {
			if mode == piv.Exclusive || other.mode == piv.Exclusive {
				return nil, errors.New("fakeyk: the card is in use by another connection")
			}
		}
		if len(c.conns) == 0 {
			switch idle := c.now - c.idleSince; {
			case idle >= idleLoses:
				c.session = session{}
			case idle > idleKeeps:
				return nil, notModeled("a connection %v after the last one closed", idle)
			}
		}
		cn := &conn{card: c, mode: mode}
		c.conns = append(c.conns, cn)
		return cn, nil
	}
	return nil, fmt.Errorf("fakeyk: no reader named %q", reader)
}

type conn struct {
	card    *Card
	mode    piv.ShareMode
	closed  bool
	crashed error // non-nil once a command on this connection crashes the card
	reset   bool  // invalidated because another connection reset the card
	removed bool  // invalidated because the card was unplugged
}

// usable returns an error if the connection is no longer valid. The caller
// must hold c.card.mu.
func (c *conn) usable() error {
	switch {
	case c.closed:
		return errors.New("fakeyk: connection is closed")
	case c.crashed != nil:
		return c.crashed
	case c.reset:
		return errors.New("fakeyk: the card was reset by another connection")
	case c.removed:
		return errors.New("fakeyk: the card was removed")
	}
	return nil
}

// wait blocks while another connection holds a transaction. The caller must
// hold c.card.mu.
func (c *conn) wait() error {
	for {
		if err := c.usable(); err != nil {
			return err
		}
		if c.card.transaction == nil || c.card.transaction == c {
			return nil
		}
		c.card.released.Wait()
	}
}

func (c *conn) Begin() error {
	c.card.mu.Lock()
	defer c.card.mu.Unlock()
	if err := c.wait(); err != nil {
		return err
	}
	c.card.transaction = c
	return nil
}

func (c *conn) End() error {
	c.card.mu.Lock()
	defer c.card.mu.Unlock()
	if err := c.usable(); err != nil {
		return err
	}
	if c.card.transaction == c {
		c.card.transaction = nil
		c.card.released.Broadcast()
	}
	return nil
}

func (c *conn) Transmit(cmd []byte) ([]byte, error) {
	c.card.mu.Lock()
	defer c.card.mu.Unlock()
	if err := c.wait(); err != nil {
		return nil, err
	}
	resp, err := c.card.transmit(cmd)
	if errors.Is(err, ErrCrashed) {
		c.crashed = err
		c.card.released.Broadcast()
	}
	return resp, err
}

func (c *conn) Close(d piv.Disposition) error {
	c.card.mu.Lock()
	defer c.card.mu.Unlock()
	if c.closed {
		return errors.New("fakeyk: connection is closed")
	}
	c.closed = true
	if c.removed {
		return nil
	}
	c.card.conns = slices.DeleteFunc(c.card.conns, func(other *conn) bool { return other == c })
	held := c.card.transaction == c
	if held {
		c.card.transaction = nil
	}
	// macOS PC/SC ignores ResetCard/UnpowerCard if the connection still holds a transaction.
	if d != piv.LeaveCard && !held {
		c.card.session = session{}
		for _, other := range c.card.conns {
			other.reset = true
		}
	}
	if len(c.card.conns) == 0 {
		c.card.idleSince = c.card.now
	}
	c.card.released.Broadcast()
	return nil
}

// session holds volatile state that is cleared on power loss.
type session struct {
	applet applet

	chain   []byte // accumulated payload of an in-progress chained command
	pending []byte // remaining response bytes waiting for GET RESPONSE

	// Touch cache state for TouchPolicyCached: touchSlot is the slot that was
	// touched at touchAt, and touchUsed is the time of the most recent cached
	// signature.
	touchCached        bool
	touchSlot          byte
	touchAt, touchUsed time.Duration

	pivSession
}

type applet int

const (
	appletNone applet = iota
	appletPIV
	appletOTP
	appletManagement
	appletOpenPGP
)

var (
	aidPIV        = []byte{0xa0, 0x00, 0x00, 0x03, 0x08}
	aidOTP        = []byte{0xa0, 0x00, 0x00, 0x05, 0x27, 0x20, 0x01}
	aidManagement = []byte{0xa0, 0x00, 0x00, 0x05, 0x27, 0x47, 0x11, 0x17}
	aidOpenPGP    = []byte{0xd2, 0x76, 0x00, 0x01, 0x24, 0x01}
	// aidNone is an unknown AID used by tests to exercise failed SELECTs.
	aidNone = []byte{0xa0, 0x00, 0x00, 0x03, 0x09}
)

// Status words.
const (
	swOK                   = 0x9000
	swWrongLength          = 0x6700
	swMoreData             = 0x6100 // low byte is remaining response length (0x00 or 0xff if >255)
	swVerifyFailed         = 0x63c0 // low nibble is remaining retry count
	swSecurityStatus       = 0x6982
	swAuthMethodBlocked    = 0x6983
	swConditionsNotMet     = 0x6985
	swIncorrectData        = 0x6a80
	swFunctionNotSupported = 0x6a81
	swFileNotFound         = 0x6a82
	swNotEnoughMemory      = 0x6a84
	swReferenceDataMissing = 0x6a88
	swWrongParameters      = 0x6b00
	swInsNotSupported      = 0x6d00
)

// transmit processes a command APDU. The caller must hold c.mu.
func (c *Card) transmit(cmd []byte) ([]byte, error) {
	if len(cmd) < 4 {
		return nil, notModeled("command APDU of %d bytes", len(cmd))
	}
	cla, ins, p1, p2 := cmd[0], cmd[1], cmd[2], cmd[3]
	var data []byte
	if len(cmd) > 5 {
		lc := int(cmd[4])
		if len(cmd) != 5+lc && len(cmd) != 6+lc {
			return nil, notModeled("command APDU with Lc %d and %d bytes", lc, len(cmd))
		}
		data = cmd[5 : 5+lc]
	}
	if cla != 0x00 && cla != 0x10 {
		return nil, notModeled("class byte %#02x", cla)
	}

	if ins == insGetResponse {
		if c.pending == nil {
			return nil, notModeled("GET RESPONSE with no response left")
		}
		return c.respond(nil, swOK), nil
	}
	c.pending = nil

	if c.chain != nil || cla == 0x10 {
		data = append(c.chain, data...)
		c.chain = nil
	}
	if len(data) > c.fw.maxCommand {
		// Real hardware rejects the chunk that pushes the command past maxCommand.
		if ins != insPutData {
			return nil, notModeled("command %#02x with %d bytes of data", ins, len(data))
		}
		return c.respond(nil, swWrongLength), nil
	}
	if cla == 0x10 {
		c.chain = data
		return c.respond(nil, swOK), nil
	}

	resp, sw, err := c.dispatch(ins, p1, p2, data)
	if err != nil {
		return nil, err
	}
	return c.respond(resp, sw), nil
}

// respond formats a response APDU, buffering any excess bytes in c.pending for
// subsequent GET RESPONSE commands.
func (c *Card) respond(data []byte, sw uint16) []byte {
	if sw == swOK {
		data = append(c.pending, data...)
		c.pending = nil
		if len(data) > c.fw.chunk {
			c.pending = data[c.fw.chunk:]
			data = data[:c.fw.chunk]
			sw = swMoreData | uint16(len(c.pending))
			if len(c.pending) > 0xff {
				sw = swMoreData | 0xff
				if c.fw.moreZero {
					sw = swMoreData
				}
			}
		}
	}
	resp := append([]byte{}, data...)
	return append(resp, byte(sw>>8), byte(sw))
}

func (c *Card) dispatch(ins, p1, p2 byte, data []byte) ([]byte, uint16, error) {
	if ins == insSelect {
		return c.selectApplet(p1, p2, data)
	}
	switch c.applet {
	case appletPIV:
		return c.piv(ins, p1, p2, data)
	case appletOTP:
		switch {
		case ins == 0x01 && p1 == 0x10 && len(data) == 0:
			return be32(c.serial), swOK, nil
		case ins == insVerify, ins == insGenerate:
			return nil, swInsNotSupported, nil
		}
		return nil, 0, notModeled("OTP application instruction %#02x %#02x", ins, p1)
	case appletManagement:
		if ins == insReadConfig && p2 == 0x00 && len(data) == 0 && c.fw.prerelease {
			return c.deviceInfo(p1)
		}
		if ins == insVerify || ins == insGetVersion {
			return nil, swInsNotSupported, nil
		}
		return nil, 0, notModeled("management application instruction %#02x", ins)
	case appletOpenPGP:
		if ins == insGetVersion {
			return nil, swInsNotSupported, nil
		}
		// OpenPGP uses different VERIFY key references than PIV, so PIV's empty
		// VERIFY (P2=0x80) returns 6B00 (wrong P1/P2).
		if ins == insVerify && p1 == 0x00 && p2 == 0x80 && len(data) == 0 {
			return nil, 0x6b00, nil
		}
		return nil, 0, notModeled("OpenPGP application instruction %#02x", ins)
	default:
		if ins == insVerify || ins == insGenerate || ins == insGetVersion {
			return nil, swInsNotSupported, nil
		}
		return nil, 0, notModeled("instruction %#02x with no application selected", ins)
	}
}

func (c *Card) selectApplet(p1, p2 byte, aid []byte) ([]byte, uint16, error) {
	if p1 != 0x04 || p2 != 0x00 {
		return nil, 0, notModeled("SELECT with parameters %#02x %#02x", p1, p2)
	}
	switch {
	case hasPrefix(aid, aidPIV):
		if c.applet != appletPIV || c.fw.selectForgets {
			c.pivSession = pivSession{}
		}
		c.applet = appletPIV
		return []byte{
			0x61, 0x11, 0x4f, 0x06, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00,
			0x79, 0x07, 0x4f, 0x05, 0xa0, 0x00, 0x00, 0x03, 0x08,
		}, swOK, nil
	case hasPrefix(aid, aidOTP) && c.fw.otp:
		c.applet = appletOTP
		c.pivSession = pivSession{}
		// Trailing bytes are the OTP slot status from the reference YubiKey.
		return append(c.fw.reported(), 0x01, 0x05, 0x00, 0x05, 0x0f, 0x00, 0x00), swOK, nil
	case hasPrefix(aid, aidManagement):
		c.applet = appletManagement
		c.pivSession = pivSession{}
		v := c.fw.reported()
		return fmt.Appendf(nil, "Virtual mgr - FW version %d.%d.%d", v[0], v[1], v[2]), swOK, nil
	case hasPrefix(aid, aidOpenPGP):
		c.applet = appletOpenPGP
		c.pivSession = pivSession{}
		return nil, swOK, nil
	case hasPrefix(aid, aidOTP), hasPrefix(aid, aidNone):
		if c.fw.failedSelectDeselects {
			c.applet = appletNone
			c.pivSession = pivSession{}
		}
		return nil, swFileNotFound, nil
	default:
		return nil, 0, notModeled("SELECT of application %x", aid)
	}
}

func hasPrefix(b, prefix []byte) bool {
	return len(b) >= len(prefix) && string(b[:len(prefix)]) == string(prefix)
}

func be32(v uint32) []byte {
	return []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
}

// insReadConfig is the management applet instruction that returns a page of
// device info.
const insReadConfig = 0x1d

// deviceInfo returns a page of management device info for pre-release firmware.
// Page 0 advertises 3 additional pages; page 1 contains the version qualifier
// TLV (version, release type, and iteration). Other fields and pages 2–3 are
// not modeled.
func (c *Card) deviceInfo(page byte) ([]byte, uint16, error) {
	var info []byte
	switch page {
	case 0:
		info = encodeTLV(0x02, be32(c.serial))
		info = append(info, encodeTLV(0x05, c.fw.reported())...)
		info = append(info, encodeTLV(0x10, []byte{3})...)
	case 1:
		const beta = 1
		qualifier := encodeTLV(0x01, c.fw.version[:])
		qualifier = append(qualifier, encodeTLV(0x02, []byte{beta})...)
		qualifier = append(qualifier, encodeTLV(0x03, be32(1))...)
		info = encodeTLV(0x19, qualifier)
	default:
		return nil, 0, notModeled("page %d of the device information", page)
	}
	return append([]byte{byte(len(info))}, info...), swOK, nil
}

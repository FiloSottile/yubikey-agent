// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package hwtest

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"

	"filippo.io/yubikey-agent/internal/fakeyk"
	"filippo.io/yubikey-agent/internal/piv"
)

const (
	testKey  = 11111111
	otherKey = 22222222
)

var testSlotKey = piv.Key{
	Algorithm:   piv.AlgorithmEC256,
	PINPolicy:   piv.PINPolicyNever,
	TouchPolicy: piv.TouchPolicyNever,
}

func eachFirmware(t *testing.T, f func(t *testing.T, fw *fakeyk.Firmware)) {
	for _, fw := range fakeyk.Firmwares() {
		t.Run(fw.String(), func(t *testing.T) { f(t, fw) })
	}
}

func isFIPS57(fw *fakeyk.Firmware) bool {
	v := fw.Version()
	return fw.FIPS() && (v.Major > 5 || v.Major == 5 && v.Minor >= 7)
}

// open connects to the sole card exposed by b and registers cleanup.
func open(t *testing.T, b piv.Backend) *piv.YubiKey {
	t.Helper()
	client := &piv.Client{Backend: b}
	readers, err := client.Cards()
	if err != nil || len(readers) != 1 {
		t.Fatalf("Cards() = %q, %v", readers, err)
	}
	yk, err := client.Open(readers[0])
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { yk.Close() })
	return yk
}

// untouched fails the test if card has been modified from factory defaults.
func untouched(t *testing.T, card *fakeyk.Card) {
	t.Helper()
	yk := open(t, fakeyk.NewBackend(card))
	defer yk.Close()
	if n, err := yk.Retries(); err != nil || n != 3 {
		t.Errorf("the card has %d PIN tries left (%v), want 3", n, err)
	}
	if err := yk.VerifyPIN(piv.DefaultPIN); err != nil {
		t.Errorf("the card doesn't have the default PIN: %v", err)
	}
	checkDefaultPUK(t, yk)
}

func checkDefaultPUK(t *testing.T, yk *piv.YubiKey) {
	t.Helper()
	// Newer FIPS keys won't let us set the PUK to its factory default.
	if isDef, err := yk.PUKDefault(); errors.Is(err, errors.ErrUnsupported) {
		if err := yk.SetPUK(piv.DefaultPUK, piv.DefaultPUK); err != nil {
			t.Errorf("the card doesn't have the default PUK: %v", err)
		}
	} else if err != nil || !isDef {
		t.Errorf("PUKDefault() = %v, %v, want true, nil", isDef, err)
	}
}

func TestGuard(t *testing.T) {
	eachFirmware(t, func(t *testing.T, fw *fakeyk.Firmware) {
		card := fakeyk.NewTest(t, fw, testKey)
		yk := open(t, &guard{b: fakeyk.NewBackend(card), serial: testKey})

		// Before reading the serial number, read-only commands succeed.
		if n, err := yk.Retries(); err != nil || n != 3 {
			t.Errorf("Retries() = %d, %v", n, err)
		}
		if _, err := yk.Certificate(piv.SlotAuthentication); !errors.Is(err, piv.ErrNotFound) {
			t.Errorf("Certificate() of an empty slot: %v", err)
		}
		// Mutating or retry-consuming commands must be blocked.
		if err := yk.VerifyPIN("000000"); err == nil || !strings.Contains(err.Error(), "not sending") {
			t.Errorf("VerifyPIN before the serial number: %v", err)
		}
		if err := yk.Reset(); err == nil || !strings.Contains(err.Error(), "not sending") {
			t.Errorf("Reset before the serial number: %v", err)
		}
		if _, err := yk.GenerateKey(piv.DefaultManagementKey, piv.SlotAuthentication, testSlotKey); err == nil {
			t.Error("GenerateKey before the serial number worked")
		}
		yk.Close()
		untouched(t, card)

		yk = open(t, &guard{b: fakeyk.NewBackend(card), serial: testKey})
		if serial, err := yk.Serial(); err != nil || serial != testKey {
			t.Fatalf("Serial() = %d, %v", serial, err)
		}
		if err := yk.VerifyPIN("000000"); !errors.As(err, new(piv.AuthErr)) {
			t.Errorf("VerifyPIN after the serial number: %v", err)
		}
		if err := yk.Reset(); err != nil {
			t.Errorf("Reset after the serial number: %v", err)
		}
	})
}

func TestGuardOtherCard(t *testing.T) {
	eachFirmware(t, func(t *testing.T, fw *fakeyk.Firmware) {
		card := fakeyk.NewTest(t, fw, otherKey)
		yk := open(t, &guard{b: fakeyk.NewBackend(card), serial: testKey})

		if _, err := yk.Serial(); err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Errorf("Serial() of another card: %v", err)
		}
		// Once poisoned by a wrong serial number, all commands fail—even reads.
		if _, err := yk.Certificate(piv.SlotAuthentication); err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Errorf("Certificate() of another card: %v", err)
		}
		if err := yk.Reset(); err == nil {
			t.Error("Reset of another card worked")
		}
		yk.Close()
		untouched(t, card)
	})
}

func TestGuardReadOnly(t *testing.T) {
	eachFirmware(t, func(t *testing.T, fw *fakeyk.Firmware) {
		card := fakeyk.NewTest(t, fw, testKey)
		yk := open(t, &guard{b: fakeyk.NewBackend(card)})
		if serial, err := yk.Serial(); err != nil || serial != testKey {
			t.Fatalf("Serial() = %d, %v", serial, err)
		}
		if err := yk.VerifyPIN("000000"); err == nil || !strings.Contains(err.Error(), "read-only") {
			t.Errorf("VerifyPIN on a read-only connection: %v", err)
		}
		yk.Close()
		untouched(t, card)
	})
}

// TestReadOnlyCommands verifies the guard's read-only command allowlist.
func TestReadOnlyCommands(t *testing.T) {
	tests := []struct {
		cmd  string
		app  applet
		want bool
	}{
		{"00 a4 04 00 05 a0 00 00 03 08", appletUnknown, true},
		{"00 a4 04 00 08 a0 00 00 05 27 20 01 01", appletPIV, true},
		{"00 c0 00 00 00", appletPIV, true},
		{"00 fd 00 00 00", appletPIV, true},
		{"00 f8 00 00 00", appletPIV, true},
		{"00 f7 00 9a 00", appletPIV, true},
		{"00 cb 3f ff 05 5c 03 5f c1 05", appletPIV, true},
		{"00 20 00 80 00", appletPIV, true},
		{"00 20 00 80", appletPIV, true},
		{"00 01 10 00 00", appletOTP, true},
		{"00 1d 00 00 00", appletManagement, true},
		{"00 1d 01 00 00", appletManagement, true},

		// Same instructions sent to the wrong applet.
		{"00 fd 00 00 00", appletUnknown, false},
		{"00 f8 00 00 00", appletOTP, false},
		{"00 cb 3f ff 05 5c 03 5f c1 05", appletUnknown, false},
		{"00 20 00 80 00", appletOTP, false},
		{"00 01 10 00 00", appletPIV, false},
		{"00 1d 00 00 00", appletPIV, false},
		{"00 1d 00 00 00", appletOTP, false},
		// Management write/reset commands.
		{"00 1c 00 00 03 03 01 00", appletManagement, false},
		{"00 16 11 00 01 02", appletManagement, false},
		{"00 1f 00 00 00", appletManagement, false},
		// OTP slot write commands.
		{"00 01 01 00 00", appletOTP, false},
		{"00 01 03 00 00", appletOTP, false},

		// VERIFY with a PIN consumes a retry on mismatch.
		{"00 20 00 80 08 31 32 33 34 35 36 ff ff", appletPIV, false},
		// Biometric VERIFY.
		{"00 20 00 96 02 03 00", appletPIV, false},
		// VERIFY logout (P1=0xff).
		{"00 20 ff 80 00", appletPIV, false},
		{"00 24 00 80 10 31 32 33 34 35 36 ff ff 31 32 33 34 35 36 ff ff", appletPIV, false},
		{"00 2c 00 80 10 31 32 33 34 35 36 37 38 31 32 33 34 35 36 ff ff", appletPIV, false},
		{"00 47 00 9a 05 ac 03 80 01 11", appletPIV, false},
		{"00 87 03 9b 04 7c 02 80 00", appletPIV, false},
		{"00 87 11 9a 04 7c 02 82 00", appletPIV, false},
		{"00 db 3f ff 07 5c 03 5f c1 05 53 00", appletPIV, false},
		{"00 f6 ff 9a 00", appletPIV, false},
		{"00 f9 9a 00 00", appletPIV, false},
		{"00 fa 03 03 00", appletPIV, false},
		{"00 fb 00 00 00", appletPIV, false},
		{"00 fe 11 9a 02 06 00", appletPIV, false},
		{"00 ff ff ff 1b 03 9b 18 01 02 03 04 05 06 07 08 01 02 03 04 05 06 07 08 01 02 03 04 05 06 07 08", appletPIV, false},
		// Extended APDUs.
		{"00 cb 3f ff 00 00 05 5c 03 5f ff 01 00 00", appletPIV, true},
		{"00 cb 3f ff 00 00 05 5c 03 5f ff 01", appletPIV, true},
		{"00 fd 00 00 00 00 00", appletPIV, true},
		{"00 f8 00 00 00 00 00", appletPIV, true},
		{"00 f8 00 00 00 00 00", appletManagement, false},
		{"00 20 00 80 00 00 00", appletPIV, true},
		{"00 20 00 80 00 00 08 31 32 33 34 35 36 ff ff 00 00", appletPIV, false},
		{"00 47 00 9a 00 00 05 ac 03 80 01 11 00 00", appletPIV, false},
		{"00 db 3f ff 00 00 07 5c 03 5f c1 0d 53 00", appletPIV, false},
		{"00 fb 00 00 00 00 00", appletPIV, false},
		{"00 cb 3f ff 00 00 05 5c 03 5f ff 00 00", appletPIV, false},
		{"00 cb 3f ff 00 00 00 5c 03 5f ff 01 00 00", appletPIV, false},
		{"00 f8 00 00 00 00 01 00", appletPIV, false},
		// Chained commands, non-zero CLA, and malformed APDUs.
		{"10 cb 3f ff 05 5c 03 5f c1 05", appletPIV, false},
		{"80 fd 00 00 00", appletPIV, false},
		{"00 a4 00 00 02 3f 00", appletPIV, false},
		{"00 fd 00", appletPIV, false},
		{"00 cb 3f ff 05 5c 03", appletPIV, false},
	}
	for _, tt := range tests {
		cmd, err := hex.DecodeString(strings.ReplaceAll(tt.cmd, " ", ""))
		if err != nil {
			t.Fatal(err)
		}
		c, ok := parseCommand(cmd)
		if got := ok && c.readOnly(tt.app); got != tt.want {
			t.Errorf("readOnly(%s) with application %d = %v, want %v", tt.cmd, tt.app, got, tt.want)
		}
	}
}

func TestEnumerate(t *testing.T) {
	a := fakeyk.NewTest(t, fakeyk.Firmware437, testKey)
	b := fakeyk.NewTest(t, fakeyk.Firmware571, testKey+1)
	c := fakeyk.NewTest(t, fakeyk.Firmware543FIPS, testKey+2)
	d := fakeyk.NewTest(t, fakeyk.Firmware574FIPS, testKey+3)
	e := fakeyk.NewTest(t, fakeyk.Firmware543, testKey+4)
	other := fakeyk.NewTest(t, fakeyk.Firmware571, otherKey)
	allowed := []uint32{testKey, testKey + 1, testKey + 2, testKey + 3, testKey + 4}

	keys, err := enumerate(fakeyk.NewBackend(a, b, c, d, e), allowed)
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		name string
		fips bool
	}{
		{"4.3.7 #11111111", false},
		{"5.7.1 #11111112", false},
		{"5.4.3 FIPS #11111113", true},
		{"5.7.4 FIPS #11111114", true},
		{"5.4.3 #11111115", false},
	}
	if len(keys) != len(want) {
		t.Fatalf("enumerate() = %v, want %d keys", keys, len(want))
	}
	for i, k := range keys {
		if k.String() != want[i].name || k.FIPS != want[i].fips {
			t.Errorf("key %d = %q, FIPS %v, want %q, FIPS %v", i, k, k.FIPS, want[i].name, want[i].fips)
		}
	}

	// Any non-allowlisted card aborts enumeration regardless of position.
	for _, cards := range [][]*fakeyk.Card{{other}, {a, other}, {other, a, b}} {
		keys, err := enumerate(fakeyk.NewBackend(cards...), allowed)
		if !errors.Is(err, errNotTestKey) || keys != nil {
			t.Errorf("enumerate() with another card = %v, %v", keys, err)
		}
	}
	if keys, err := enumerate(fakeyk.NewBackend(a, b), nil); !errors.Is(err, errNotTestKey) || keys != nil {
		t.Errorf("enumerate() with no test keys = %v, %v", keys, err)
	}
	if keys, err := enumerate(fakeyk.NewBackend(), allowed); err != nil || len(keys) != 0 {
		t.Errorf("enumerate() with no cards = %v, %v", keys, err)
	}
	for _, card := range []*fakeyk.Card{a, b, c, d, e, other} {
		untouched(t, card)
	}
}

// TestKeyBackend verifies that a Key's Backend only exposes that specific key.
func TestKeyBackend(t *testing.T) {
	a := fakeyk.NewTest(t, fakeyk.Firmware437, testKey)
	b := fakeyk.NewTest(t, fakeyk.Firmware571, testKey+1)
	fake := fakeyk.NewBackend(a, b)
	keys, err := enumerate(fake, []uint32{testKey, testKey + 1})
	if err != nil {
		t.Fatal(err)
	}
	readers, _ := keys[1].Backend().Readers()
	if len(readers) != 1 || readers[0] != keys[1].Reader() {
		t.Errorf("Readers() = %q", readers)
	}
	if _, err := keys[1].Backend().Connect(keys[0].Reader(), piv.Exclusive); err == nil {
		t.Error("the Backend of a key connected to another key")
	}
	if serial, err := keys[1].Open(t).Serial(); err != nil || serial != testKey+1 {
		t.Errorf("Serial() = %d, %v", serial, err)
	}
}

func TestReset(t *testing.T) {
	eachFirmware(t, func(t *testing.T, fw *fakeyk.Firmware) {
		card := fakeyk.NewTest(t, fw, testKey)
		keys, err := enumerate(fakeyk.NewBackend(card), []uint32{testKey})
		if err != nil {
			t.Fatal(err)
		}
		k := keys[0]
		credentials := func() string { return k.creds.String() }

		yk := k.Open(t)
		if err := yk.SetPIN(piv.DefaultPIN, "abcdefgh"); err != nil {
			t.Fatal(err)
		}
		slotKey := testSlotKey
		wantPUK := "unknown"
		if isFIPS57(fw) {
			if err := yk.SetPUK(piv.DefaultPUK, "abcdefgh"); err != nil {
				t.Fatal(err)
			}
			slotKey.PINPolicy = piv.PINPolicyOnce
			wantPUK = `"abcdefgh"`
		}
		key := bytes.Repeat([]byte{0x42}, 24)
		if err := yk.SetManagementKey(piv.DefaultManagementKey, key); err != nil {
			t.Fatal(err)
		}
		if _, err := yk.GenerateKey(key, piv.SlotAuthentication, slotKey); err != nil {
			t.Fatal(err)
		}
		yk.Close()

		want := `PIN "abcdefgh", PUK ` + wantPUK + `, management key 424242424242424242424242424242424242424242424242`
		if got := credentials(); got != want {
			t.Errorf("credentials after the changes:\n%s\nwant:\n%s", got, want)
		}

		// On test failure, finish leaves the key untouched and logs its credentials.
		var out strings.Builder
		if err := finish(keys, false, &out); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), want) {
			t.Errorf("finish after a failure printed:\n%s", out.String())
		}
		yk = k.Open(t)
		if err := yk.VerifyPIN("abcdefgh"); err != nil {
			t.Errorf("the PIN after a failure: %v", err)
		}
		yk.Close()

		k.Reset(t)
		untouched(t, card)

		// On test success, finish resets the key to the idle state (PIN/PUK = PIN).
		out.Reset()
		if err := finish(keys, true, &out); err != nil || out.Len() != 0 {
			t.Fatalf("finish after a pass: %v, printed %q", err, out.String())
		}
		yk = k.Open(t)
		if err := yk.VerifyPIN(PIN); err != nil {
			t.Errorf("the PIN of a key at rest: %v", err)
		}
		if err := yk.SetPUK(PIN, PIN); err != nil {
			t.Errorf("the PUK of a key at rest: %v", err)
		}
		if isFIPS57(fw) {
			// A default management key prevents generation on these cards.
			err = yk.AuthenticateManagementKey(piv.DefaultManagementKey)
		} else {
			_, err = yk.GenerateKey(piv.DefaultManagementKey, piv.SlotAuthentication, testSlotKey)
		}
		if err != nil {
			t.Errorf("the management key of a key at rest: %v", err)
		}
		yk.Close()

		want = `PIN "testtest", PUK "testtest", management key 010203040506070801020304050607080102030405060708`
		if got := credentials(); got != want {
			t.Errorf("credentials at rest:\n%s\nwant:\n%s", got, want)
		}
	})
}

// TestFinishUnused verifies that keys untouched during a run are not reset.
func TestFinishUnused(t *testing.T) {
	card := fakeyk.NewTest(t, fakeyk.Firmware571, testKey)
	keys, err := enumerate(fakeyk.NewBackend(card), []uint32{testKey})
	if err != nil {
		t.Fatal(err)
	}
	if err := finish(keys, true, io.Discard); err != nil {
		t.Fatal(err)
	}
	untouched(t, card)
}

// TestResetChecksSerial verifies that reset rejects non-test keys even without
// the APDU guard.
func TestResetChecksSerial(t *testing.T) {
	eachFirmware(t, func(t *testing.T, fw *fakeyk.Firmware) {
		card := fakeyk.NewTest(t, fw, otherKey)
		fake := fakeyk.NewBackend(card)
		readers, _ := fake.Readers()

		for _, k := range []*Key{
			// Card swapped for a different key.
			{Serial: testKey, allowed: []uint32{testKey}, reader: readers[0], backend: fake},
			// Card serial not in allowlist.
			{Serial: otherKey, allowed: []uint32{testKey}, reader: readers[0], backend: fake},
		} {
			if err := k.reset(true); !errors.Is(err, errNotTestKey) {
				t.Errorf("reset of a card that is not a test key: %v", err)
			}
		}
		untouched(t, card)
	})
}

// TestCompare verifies Compare against pairs of fake cards in matching and
// diverging states.
func TestCompare(t *testing.T) {
	run := func(t *testing.T, card *fakeyk.Card, wrongPIN string) *Exchanges {
		t.Helper()
		x := new(Exchanges)
		yk := open(t, x.Record(fakeyk.NewBackend(card)))
		defer yk.Close()
		if _, err := yk.Serial(); err != nil {
			t.Fatal(err)
		}
		if err := yk.VerifyPIN(wrongPIN); err == nil {
			t.Fatal("VerifyPIN with the wrong PIN worked")
		}
		pin, mk, slotKey := piv.DefaultPIN, piv.DefaultManagementKey, testSlotKey
		if isFIPS57(card.Firmware()) {
			pin = PIN
			if err := yk.SetPIN(piv.DefaultPIN, pin); err != nil {
				t.Fatal(err)
			}
			if err := yk.SetPUK(piv.DefaultPUK, PIN); err != nil {
				t.Fatal(err)
			}
			mk = bytes.Repeat([]byte{0x42}, 24)
			if err := yk.SetManagementKey(piv.DefaultManagementKey, mk); err != nil {
				t.Fatal(err)
			}
			slotKey.PINPolicy = piv.PINPolicyOnce
		}
		pub, err := yk.GenerateKey(mk, piv.SlotAuthentication, slotKey)
		if err != nil {
			t.Fatal(err)
		}
		// PINPolicy sends ATTEST on firmware without GET METADATA.
		if _, err := yk.PINPolicy(piv.SlotAuthentication); err != nil {
			t.Fatal(err)
		}
		if err := yk.VerifyPIN(pin); err != nil {
			t.Fatal(err)
		}
		priv, err := yk.PrivateKey(piv.SlotAuthentication, pub)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := priv.(crypto.Signer).Sign(rand.Reader, make([]byte, 32), crypto.SHA256); err != nil {
			t.Fatal(err)
		}
		if _, err := yk.Certificate(piv.SlotSignature); !errors.Is(err, piv.ErrNotFound) {
			t.Fatalf("Certificate() of an empty slot: %v", err)
		}
		return x
	}

	eachFirmware(t, func(t *testing.T, fw *fakeyk.Firmware) {
		key := run(t, fakeyk.NewTest(t, fw, testKey), "000000")

		// Random keys, signatures, and different wrong PINs still match.
		if err := Compare(key, run(t, fakeyk.NewTest(t, fw, testKey), "999999")); err != nil {
			t.Errorf("two cards in the same state: %v", err)
		}

		// Differing serial number causes GET SERIAL payload mismatch.
		err := Compare(key, run(t, fakeyk.NewTest(t, fw, otherKey), "000000"))
		if err == nil || !strings.Contains(err.Error(), "the key answered") {
			t.Errorf("a card with another serial number: %v", err)
		}

		// Differing remaining PIN retries causes VERIFY status word mismatch.
		card := fakeyk.NewTest(t, fw, testKey)
		yk := open(t, fakeyk.NewBackend(card))
		if err := yk.VerifyPIN("000000"); err == nil {
			t.Fatal("VerifyPIN with the wrong PIN worked")
		}
		yk.Close()
		err = Compare(key, run(t, card, "000000"))
		if err == nil || !strings.Contains(err.Error(), "the key answered 63c2, and the fake 63c1") {
			t.Errorf("a card with a PIN try less: %v", err)
		}
	})

	old := run(t, fakeyk.NewTest(t, fakeyk.Firmware437, testKey), "000000")
	if err := Compare(old, run(t, fakeyk.NewTest(t, fakeyk.Firmware571, testKey), "000000")); err == nil {
		t.Error("Compare took a card for one with another firmware")
	}
}

// exchanges builds an Exchanges from alternating hex-encoded command/response
// strings.
func exchanges(t *testing.T, pairs ...string) *Exchanges {
	t.Helper()
	x := new(Exchanges)
	for i := 0; i < len(pairs); i += 2 {
		cmd, err1 := hex.DecodeString(strings.ReplaceAll(pairs[i], " ", ""))
		resp, err2 := hex.DecodeString(strings.ReplaceAll(pairs[i+1], " ", ""))
		if err1 != nil || err2 != nil {
			t.Fatal(err1, err2)
		}
		x.list = append(x.list, exchange{cmd: cmd, resp: resp})
	}
	return x
}

// TestCompareParts verifies that Compare reassembles chained commands and
// chunked responses before comparing.
func TestCompareParts(t *testing.T) {
	parts := exchanges(t,
		"10 db 3f ff 03 5c 01 7e", "90 00",
		"00 db 3f ff 02 53 00", "90 00",
		"00 cb 3f ff 03 5c 01 7e", "53 04 01 02 61 02",
		"00 c0 00 00 02", "03 04 90 00",
		"00 fd 00 00 00", "05 07 01 90 00",
	)
	one := exchanges(t,
		"00 db 3f ff 05 5c 01 7e 53 00", "90 00",
		"00 cb 3f ff 03 5c 01 7e", "53 04 0a 0b 0c 0d 90 00",
		"00 fd 00 00 00", "05 07 01 90 00",
	)
	if err := Compare(parts, one); err != nil {
		t.Errorf("the same commands in parts: %v", err)
	}

	// A failed command chunk terminates the command immediately.
	failed := exchanges(t,
		"10 db 3f ff 03 5c 01 7e", "69 82",
		"00 cb 3f ff 03 5c 01 7e", "53 04 01 02 03 04 90 00",
		"00 fd 00 00 00", "05 07 01 90 00",
	)
	if err := Compare(failed, one); err == nil {
		t.Error("Compare took a command that failed for one that worked")
	}

	// Trailing response continuation bytes are included in the comparison.
	longer := exchanges(t,
		"00 db 3f ff 05 5c 01 7e 53 00", "90 00",
		"00 cb 3f ff 03 5c 01 7e", "53 04 0a 0b 0c 0d 90 00",
		"00 fd 00 00 00", "05 07 01 61 01",
		"00 c0 00 00 01", "00 90 00",
	)
	if err := Compare(longer, one); err == nil {
		t.Error("Compare didn't look at the rest of a response")
	}
	if err := Compare(one, exchanges(t, "00 fd 00 00 00", "05 07 01 90 00")); err == nil {
		t.Error("Compare didn't count the commands")
	}
}

// TestCompareDeviceInfo verifies that Compare allows the fake's device info
// TLVs to be a matching subset of the real key's response.
func TestCompareDeviceInfo(t *testing.T) {
	page := func(resp string) *Exchanges { return exchanges(t, "00 1d 00 00 00", resp) }
	key := page("1b 02 04 00 a9 8a c7 04 01 03 05 03 00 00 01 19 08 01 03 07 08 09 03 01 04 10 01 02 90 00")
	for _, tt := range []struct {
		name, fake string
		ok         bool
	}{
		{"the same", "1b 02 04 00 a9 8a c7 04 01 03 05 03 00 00 01 19 08 01 03 07 08 09 03 01 04 10 01 02 90 00", true},
		{"fewer values", "0e 05 03 00 00 01 02 04 00 a9 8a c7 10 01 02 90 00", true},
		{"nothing", "00 90 00", true},
		{"another version", "05 05 03 00 00 02 90 00", false},
		{"another number of pages", "03 10 01 01 90 00", false},
		{"another version qualifier", "07 19 05 01 03 07 08 09 90 00", false},
		{"a value the key doesn't have", "03 0a 01 00 90 00", false},
		{"another status", "6d 00", false},
	} {
		if err := Compare(key, page(tt.fake)); (err == nil) != tt.ok {
			t.Errorf("%s: %v", tt.name, err)
		}
	}
}

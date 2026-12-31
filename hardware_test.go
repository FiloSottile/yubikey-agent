// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build hardware

package main

import (
	"io"
	"log"
	"os"
	"testing"

	"filippo.io/yubikey-agent/internal/hwtest"
	"filippo.io/yubikey-agent/internal/piv"
)

func TestMain(m *testing.M) {
	hwtest.Main(m)
}

// hardwareTests are the agent and setup tests that also run against real
// YubiKeys. Omitted tests either need fakeyk (unplugs, refused touches, full
// storage, or unavailable firmware) or intentionally crash the card, which can
// wedge a real YubiKey until replugged.
var hardwareTests = []struct {
	name string
	test func(t *testing.T, e *env)
}{
	{"List", testList},
	{"ListNotSetUp", testListNotSetUp},
	{"ListNoCertificate", testListNoCertificate},
	{"LogNoKey", testLogNoKey},
	{"ListBroken", testListBroken},
	{"Sign", testSign},
	{"Login", testLogin},
	{"WrongPIN", testWrongPIN},
	{"RetryPIN", testRetryPIN},
	{"SameWrongPIN", testSameWrongPIN},
	{"SavedWrongPIN", testSavedWrongPIN},
	{"BlockedPIN", testBlockedPIN},
	{"CancelPIN", testCancelPIN},
	{"StaleConnection", testStaleConnection},
	{"UnknownKeyMetadata", testUnknownKeyMetadata},
	{"Forget", testForget},
	{"Concurrent", testConcurrent},
	{"PINPolicy", testPINPolicy},
	{"AlwaysPINTries", testAlwaysPINTries},
	{"OtherProgram", testOtherProgram},
	{"OtherApplication", testOtherApplication},
	{"CardReset", testCardReset},
	{"PromptReleasesCard", testPromptReleasesCard},
	{"HybridKeys", testHybridKeys},
	{"HybridPINPolicies", testHybridPINPolicies},
	{"HybridBroken", testHybridBroken},
	{"OtherSlots", testOtherSlots},
	{"MakeKey", testMakeKey},
	{"SetupKeys", testSetupKeys},
	{"SetupNewWeakKey", testSetupNewWeakKey},
	{"SetupWeakKey", testSetupWeakKey},
	{"SetupAgain", testSetupAgain},
	{"SetupOlderVersion", testSetupOlderVersion},
	{"SetupOtherTool", testSetupOtherTool},
	{"SetupInterrupted", testSetupInterrupted},
	{"SetupKeyNoCertificate", testSetupKeyNoCertificate},
	{"SetupOtherKey", testSetupOtherKey},
	{"SetupChangedPIN", testSetupChangedPIN},
	{"SetupChangedPUK", testSetupChangedPUK},
	{"SetupChangedPINAndPUK", testSetupChangedPINAndPUK},
	{"SetupStoredKey", testSetupStoredKey},
	{"SetupDefaultPIN", testSetupDefaultPIN},
	{"SetupDefaultPUK", testSetupDefaultPUK},
	{"SetupDefaultCredentialsAgain", testSetupDefaultCredentialsAgain},
	{"SetupOtherStoredData", testSetupOtherStoredData},
	{"SetupWrongStoredKey", testSetupWrongStoredKey},
	{"SetupLargeObject", testSetupLargeObject},
	{"SetupLargeOtherObject", func(t *testing.T, e *env) { testSetupLargeOtherObject(t, e, 0x5fff11) }},
	{"SetupLargePIVDataObject", func(t *testing.T, e *env) { testSetupLargeOtherObject(t, e, 0x5fa195) }},
	{"SetupObjects", testSetupObjects},
	{"SetupMediumObject", testSetupMediumObject},
	{"SetupOlderVersionObjects", testSetupOlderVersionObjects},
	{"SetupAgainNextToAgent", testSetupAgainNextToAgent},
	{"SetupPINTries", testSetupPINTries},
	{"SetupOutput", testSetupOutput},
	{"SetupUnknownManagementKey", func(t *testing.T, e *env) { testSetupUnknownManagementKey(t, e, 24) }},
	{"SetupNextToAgent", testSetupNextToAgent},
	{"SetupBadPIN", testSetupBadPIN},
	{"SetupLastTry", testSetupLastTry},
	{"SetupReset", testSetupReset},
	{"SetupUnknownKey", testSetupUnknownKey},
	{"SetupNoRoom", testSetupNoRoom},
	{"SetupManagementKey", testSetupManagementKey},
	{"SetupYubiKeyManager", testSetupYubiKeyManager},
}

// serialBackend reads the YubiKey serial number on every Connect to satisfy
// hwtest's write guard, since setup itself does not query the serial.
type serialBackend struct {
	piv.Backend
}

func (b serialBackend) Connect(reader string, mode piv.ShareMode) (piv.Conn, error) {
	c, err := b.Backend.Connect(reader, mode)
	if err != nil {
		return nil, err
	}
	// Fall back to OTP for firmware before 5.0. Newer keys support PIV GET
	// SERIAL and may have OTP disabled.
	for _, cmd := range [][]byte{
		{0x00, 0xa4, 0x04, 0x00, 0x05, 0xa0, 0x00, 0x00, 0x03, 0x08},
		{0x00, 0xf8, 0x00, 0x00},
		{0x00, 0xa4, 0x04, 0x00, 0x08, 0xa0, 0x00, 0x00, 0x05, 0x27, 0x20, 0x01, 0x01},
		{0x00, 0x01, 0x10, 0x00},
	} {
		resp, err := c.Transmit(cmd)
		if err != nil {
			c.Close(piv.LeaveCard)
			return nil, err
		}
		if cmd[1] == 0xf8 && len(resp) == 6 && resp[4] == 0x90 && resp[5] == 0x00 {
			break
		}
	}
	return c, nil
}

// TestHardwareKeys runs hardwareTests against each connected test key and its
// paired fake card via [hwtest.Key.Pair], overriding keyTouchPolicy to
// TouchPolicyNever so tests run unattended.
func TestHardwareKeys(t *testing.T) {
	defer func(p piv.TouchPolicy) { keyTouchPolicy = p }(keyTouchPolicy)
	keyTouchPolicy = piv.TouchPolicyNever

	for _, k := range hwtest.Keys(t) {
		for _, tt := range hardwareTests {
			t.Run(k.String()+"/"+tt.name, func(t *testing.T) {
				k.Pair(t, func(t *testing.T, c hwtest.Card) {
					tt.test(t, hardwareEnv(t, k, c))
				})
			})
		}
	}
}

// hardwareEnv returns an env backed by c (either k or its paired fake card).
// e.card is left nil on both runs so tests behave identically on hardware and
// on the paired fake.
func hardwareEnv(t *testing.T, k *hwtest.Key, c hwtest.Card) *env {
	e := &env{t: t, version: k.Version, fips: k.FIPS, serial: k.Serial, hw: c}
	log.SetOutput(io.MultiWriter(t.Output(), logWriter{e}))
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	e.agent = &Agent{
		client: piv.Client{Backend: serialBackend{c.Backend}},
		prompt: e.prompt,
		notify: e.notify,
	}
	t.Cleanup(func() { e.agent.Close() })
	return e
}

// TestHardwareMulti runs multiTests with all connected test keys (and their
// paired fake cards via [hwtest.PairAll]) plugged in simultaneously, skipping
// if fewer than two test keys are available.
func TestHardwareMulti(t *testing.T) {
	defer func(p piv.TouchPolicy) { keyTouchPolicy = p }(keyTouchPolicy)
	keyTouchPolicy = piv.TouchPolicyNever

	keys := hwtest.Keys(t)
	if len(keys) < 2 {
		t.Skipf("%d test keys are connected, need two", len(keys))
	}
	for _, tt := range multiTests {
		t.Run(tt.name, func(t *testing.T) {
			hwtest.PairAll(t, keys, func(t *testing.T, cs []hwtest.Card) {
				var es []*env
				for i, k := range keys {
					es = append(es, hardwareEnv(t, k, cs[i]))
				}
				tt.test(t, es)
			})
		})
	}
}

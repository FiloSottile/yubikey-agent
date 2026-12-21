// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package hwtest

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"filippo.io/yubikey-agent/internal/fakeyk"
	"filippo.io/yubikey-agent/internal/piv"
)

// Card represents a single YubiKey passed to a [Key.Pair] or [PairAll] test
// callback—backed by a physical test key on the first run and by a matching
// fake card on the second.
type Card struct {
	// Backend exposes the card under a single PC/SC reader, using the physical
	// key's reader name on both runs.
	Backend piv.Backend

	// Sleep advances time for the card by d (using time.Sleep on hardware and
	// advancing the simulated clock on the fake).
	Sleep func(d time.Duration)

	x *Exchanges
}

// Unordered stops recording subsequent APDU exchanges on c for [Compare].
// Tests should call it before issuing commands concurrently from multiple
// goroutines, where command ordering is nondeterministic across runs.
// Exchanges recorded prior to the call and pass/fail results are still compared.
//
// Calling Unordered on a zero Card is a no-op.
func (c Card) Unordered() {
	if c.x != nil {
		c.x.stop()
	}
}

// Pair runs test in two subtests: first against k (reset to factory defaults),
// then against a fresh fake YubiKey matching k's firmware, FIPS mode, and
// serial number. Touch prompts on the fake are disabled to match unattended
// hardware runs.
//
// Pair fails t if the two runs disagree on pass/fail status or if any recorded
// APDU exchange diverges (see [Compare]).
func (k *Key) Pair(t *testing.T, test func(t *testing.T, c Card)) {
	t.Helper()
	PairAll(t, []*Key{k}, func(t *testing.T, cs []Card) { test(t, cs[0]) })
}

// PairAll is like [Key.Pair] for tests that use multiple keys simultaneously.
// The callback receives one [Card] per key in the same order as keys, backed by
// the physical keys on the first run and matching fake cards on the second.
func PairAll(t *testing.T, keys []*Key, test func(t *testing.T, cs []Card)) {
	t.Helper()
	if err := pair(t, keys, test); err != nil {
		t.Error(err)
	}
}

func pair(t *testing.T, keys []*Key, test func(t *testing.T, cs []Card)) error {
	fws := make([]*fakeyk.Firmware, len(keys))
	for i, k := range keys {
		if fws[i] = k.firmware(); fws[i] == nil {
			return fmt.Errorf("hwtest: no fake has the firmware of key %v", k)
		}
	}
	onKey := make([]Exchanges, len(keys))
	onFake := make([]Exchanges, len(keys))
	keyPassed := t.Run("key", func(t *testing.T) {
		cs := make([]Card, len(keys))
		for i, k := range keys {
			k.Reset(t)
			cs[i] = Card{Backend: onKey[i].Record(k.Backend()), Sleep: time.Sleep, x: &onKey[i]}
		}
		test(t, cs)
	})
	fakePassed := t.Run("fake", func(t *testing.T) {
		cs := make([]Card, len(keys))
		for i, k := range keys {
			card := fakeyk.NewTest(t, fws[i], k.Serial)
			card.SetTouch(false)
			b := newRenamed(fakeyk.NewBackend(card), k.reader)
			cs[i] = Card{Backend: onFake[i].Record(b), Sleep: card.Advance, x: &onFake[i]}
		}
		test(t, cs)
	})
	var errs []error
	switch {
	case keyPassed && !fakePassed:
		errs = append(errs, errors.New("hwtest: the test passed on the key and failed on the fake"))
	case !keyPassed && fakePassed:
		errs = append(errs, errors.New("hwtest: the test failed on the key and passed on the fake"))
	}
	for i, k := range keys {
		if err := Compare(&onKey[i], &onFake[i]); err != nil {
			errs = append(errs, fmt.Errorf("hwtest: the fake doesn't answer like key %v: %w", k, err))
		}
	}
	return errors.Join(errs...)
}

// firmware returns the fakeyk profile matching k's version and FIPS mode,
// or nil if none exists.
func (k *Key) firmware() *fakeyk.Firmware {
	for _, fw := range fakeyk.Firmwares() {
		if fw.Version() == k.Version && fw.FIPS() == k.FIPS {
			return fw
		}
	}
	return nil
}

// renamed wraps a single-reader piv.Backend to present its reader under a
// different name, so fake cards match the physical key's PC/SC reader name.
type renamed struct {
	piv.Backend
	fake, name string
}

func newRenamed(b piv.Backend, name string) renamed {
	readers, _ := b.Readers()
	return renamed{Backend: b, fake: readers[0], name: name}
}

func (r renamed) Readers() ([]string, error) {
	readers, err := r.Backend.Readers()
	for i := range readers {
		if readers[i] == r.fake {
			readers[i] = r.name
		}
	}
	return readers, err
}

func (r renamed) Connect(reader string, mode piv.ShareMode) (piv.Conn, error) {
	if reader != r.name {
		return nil, fmt.Errorf("hwtest: no reader named %q", reader)
	}
	return r.Backend.Connect(r.fake, mode)
}

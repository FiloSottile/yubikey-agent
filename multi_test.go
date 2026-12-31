// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file or at
// https://developers.google.com/open-source/licenses/bsd

package main

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"filippo.io/yubikey-agent/internal/fakeyk"
	"filippo.io/yubikey-agent/internal/piv"
	"filippo.io/yubikey-agent/internal/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// multiTests exercise an Agent with multiple YubiKeys connected simultaneously.
// Each test receives at least two freshly reset envs in reader order, and runs
// against both fake YubiKeys (TestMulti) and real hardware (TestHardwareMulti,
// with the hardware build tag).
var multiTests = []struct {
	name string
	test func(t *testing.T, es []*env)
}{
	{"List", testMultiList},
	{"Sign", testMultiSign},
	{"SignUnlisted", testMultiSignUnlisted},
	{"Blank", testMultiBlank},
	{"OtherReader", testMultiOtherReader},
	{"Setup", testMultiSetup},
}

// TestMulti runs multiTests with one fake YubiKey per supported firmware
// connected simultaneously.
func TestMulti(t *testing.T) {
	for _, tt := range multiTests {
		t.Run(tt.name, func(t *testing.T) { tt.test(t, fakeEnvs(t)) })
	}
}

// fakeEnvs creates one fake YubiKey per firmware profile with descending serial
// numbers so reader order differs from serial-number order.
func fakeEnvs(t *testing.T) []*env {
	var es []*env
	for i, fw := range fakeyk.Firmwares() {
		es = append(es, newEnvSerial(t, fw, testSerial-uint32(i)))
	}
	return es
}

// backends merges multiple piv.Backends into a single Backend.
type backends []piv.Backend

func (bs backends) Readers() ([]string, error) {
	var all []string
	for _, b := range bs {
		readers, err := b.Readers()
		if err != nil {
			return nil, err
		}
		all = append(all, readers...)
	}
	return all, nil
}

func (bs backends) Connect(reader string, mode piv.ShareMode) (piv.Conn, error) {
	for _, b := range bs {
		if readers, err := b.Readers(); err == nil && slices.Contains(readers, reader) {
			return b.Connect(reader, mode)
		}
	}
	return nil, fmt.Errorf("no reader %q", reader)
}

// otherReader simulates an empty smart card reader (e.g. a built-in laptop
// reader) whose Connect always fails.
type otherReader struct{}

func (otherReader) Readers() ([]string, error) { return []string{"Internal Reader"}, nil }

func (otherReader) Connect(reader string, mode piv.ShareMode) (piv.Conn, error) {
	return nil, errors.New("no smart card in the reader")
}

// join returns an env whose Agent can see all YubiKeys in es, dispatching PIN
// prompts to the matching env by serial number. Only Agent-level helpers (like
// keys, sign, and typeSetup) are meaningful on the returned env.
func join(t *testing.T, es []*env) *env {
	t.Helper()
	j := &env{t: t, joined: es}
	var all backends
	if es[0].card != nil {
		// Each single-card fake backend names its reader identically, so
		// combine the cards in one backend to get distinct reader names.
		var cards []*fakeyk.Card
		for _, e := range es {
			cards = append(cards, e.card)
		}
		all = backends{fakeyk.NewBackend(cards...)}
	} else {
		for _, e := range es {
			all = append(all, e.agent.client.Backend)
		}
	}
	j.agent = &Agent{
		client: piv.Client{Backend: all},
		prompt: func(serial uint32, retries int, wrong bool) (string, error) {
			for _, e := range es {
				if e.serial == serial {
					return e.prompt(serial, retries, wrong)
				}
			}
			t.Errorf("the PIN prompt is for YubiKey #%d, which is not plugged in", serial)
			return "", errors.New("no such YubiKey")
		},
		notify: j.notify,
	}
	t.Cleanup(func() { j.agent.Close() })
	return j
}

// multiPIN returns a distinct PIN for YubiKey i.
func multiPIN(i int) string { return fmt.Sprintf("hunter%02d", 22+i) }

// setupAll sets up each YubiKey individually with a distinct PIN, closes its
// per-env agent, and returns the keys listed for each.
func setupAll(t *testing.T, es []*env) [][]*agent.Key {
	t.Helper()
	var listed [][]*agent.Key
	for i, e := range es {
		e.setup(multiPIN(i))
		listed = append(listed, e.keys())
		e.agent.Close()
	}
	return listed
}

// bySerial flattens listed into a single slice ordered by YubiKey serial number.
func bySerial(es []*env, listed [][]*agent.Key) []*agent.Key {
	order := make([]int, len(es))
	for i := range order {
		order[i] = i
	}
	slices.SortFunc(order, func(a, b int) int { return int(es[a].serial) - int(es[b].serial) })
	var all []*agent.Key
	for _, i := range order {
		all = append(all, listed[i]...)
	}
	return all
}

func sameListing(a, b []*agent.Key) bool {
	return slices.EqualFunc(a, b, func(a, b *agent.Key) bool { return a.String() == b.String() && a.Comment == b.Comment })
}

func publicKey(t *testing.T, k *agent.Key) ssh.PublicKey {
	t.Helper()
	pub, err := ssh.ParsePublicKey(k.Blob)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

// ports wraps a piv.Backend and appends suffix to all reader names, simulating
// YubiKeys moving to different USB ports.
type ports struct {
	piv.Backend
	suffix string
}

func (p *ports) Readers() ([]string, error) {
	readers, err := p.Backend.Readers()
	for i := range readers {
		readers[i] += p.suffix
	}
	return readers, err
}

func (p *ports) Connect(reader string, mode piv.ShareMode) (piv.Conn, error) {
	name, ok := strings.CutSuffix(reader, p.suffix)
	if !ok {
		return nil, fmt.Errorf("no reader %q", reader)
	}
	return p.Backend.Connect(name, mode)
}

// testMultiList verifies that List returns keys from all connected YubiKeys,
// sorted by serial number while preserving per-YubiKey key order and serial
// numbers in key comments.
func testMultiList(t *testing.T, es []*env) {
	listed := setupAll(t, es)
	j := join(t, es)
	want := bySerial(es, listed)
	for range 2 {
		if got := j.keys(); !sameListing(got, want) {
			t.Fatalf("the agent lists %v, want %v", got, want)
		}
	}
	for i, e := range es {
		for _, k := range listed[i] {
			if !strings.Contains(k.Comment, fmt.Sprintf("#%d ", e.serial)) {
				t.Errorf("the comment %q doesn't have the serial number %d", k.Comment, e.serial)
			}
		}
	}
}

// testMultiSign verifies that signing can interleave across every key on every
// YubiKey while keeping each YubiKey's PIN cached (prompting once per YubiKey).
func testMultiSign(t *testing.T, es []*env) {
	listed := setupAll(t, es)
	j := join(t, es)
	j.keys()
	for round := range 2 {
		for n := 0; ; n++ {
			more := false
			for i := range es {
				if n >= len(listed[i]) {
					continue
				}
				more = true
				if err := j.sign(publicKey(t, listed[i][n])); err != nil {
					t.Errorf("round %d: signing with %q: %v", round, listed[i][n].Comment, err)
				}
			}
			if !more {
				break
			}
		}
	}
	for _, e := range es {
		// join routes each prompt by serial, so len(e.prompts()) counts prompts for e.
		if got := e.prompts(); len(got) != 1 {
			t.Errorf("the user was asked for the PIN of YubiKey #%d %d times, want once", e.serial, len(got))
		}
	}
}

// testMultiSignUnlisted verifies that Sign finds the right YubiKey even before
// List has been called (when a.owners is empty), without prompting other
// YubiKeys.
func testMultiSignUnlisted(t *testing.T, es []*env) {
	listed := setupAll(t, es)
	for i, e := range es {
		j := join(t, es)
		if err := j.sign(publicKey(t, listed[i][0])); err != nil {
			t.Errorf("signing with %q: %v", listed[i][0].Comment, err)
		}
		if got := e.prompts(); len(got) != 1 {
			t.Errorf("the user was asked for the PIN of YubiKey #%d %d times, want once", e.serial, len(got))
		}
		j.agent.Close()
	}
	for _, e := range es {
		if got := e.prompts(); len(got) != 1 {
			t.Errorf("the user was asked for the PIN of YubiKey #%d %d times, want once", e.serial, len(got))
		}
	}
}

// testMultiBlank verifies that unconfigured YubiKeys preceding a configured
// one do not interfere with listing or signing, and are never prompted for a PIN.
func testMultiBlank(t *testing.T, es []*env) {
	last := es[len(es)-1]
	last.setup("hunter22")
	want := last.keys()
	last.agent.Close()

	j := join(t, es)
	if got := j.keys(); !sameListing(got, want) {
		t.Fatalf("the agent lists %v, want %v", got, want)
	}
	if err := j.sign(publicKey(t, want[0])); err != nil {
		t.Error(err)
	}
	for _, e := range es[:len(es)-1] {
		if got := e.prompts(); len(got) != 0 {
			t.Errorf("the user was asked for the PIN of YubiKey #%d, which has no keys", e.serial)
		}
	}
}

// testMultiOtherReader verifies that an empty smart card reader (whether
// ordered before or after the YubiKeys) does not break listing, signing, or
// setup.
func testMultiOtherReader(t *testing.T, es []*env) {
	listed := setupAll(t, es)
	want := bySerial(es, listed)
	for _, first := range []bool{true, false} {
		j := join(t, es)
		if b := j.agent.client.Backend; first {
			j.agent.client.Backend = backends{otherReader{}, b}
		} else {
			j.agent.client.Backend = backends{b, otherReader{}}
		}
		// Exercise signing both before and after List populates a.owners.
		for range 2 {
			for i := range es {
				if err := j.sign(publicKey(t, listed[i][0])); err != nil {
					t.Errorf("signing with %q: %v", listed[i][0].Comment, err)
				}
			}
			if got := j.keys(); !sameListing(got, want) {
				t.Fatalf("the agent lists %v, want %v", got, want)
			}
		}
		j.agent.Close()
	}

	one := join(t, es[:1])
	one.agent.client.Backend = backends{otherReader{}, one.agent.client.Backend}
	out, err := one.typeSetup()
	if err != nil || !strings.Contains(out, "This YubiKey is already set up") {
		t.Errorf("setup next to a reader with no YubiKey: %v\n%s", err, out)
	}
}

// testMultiSetup verifies that setup fails with errManyYubiKeys when multiple
// YubiKeys are connected and leaves all of them untouched.
func testMultiSetup(t *testing.T, es []*env) {
	j := join(t, es)
	out, err := j.typeSetup("hunter22", "hunter22")
	if !errors.Is(err, errManyYubiKeys) {
		t.Fatalf("setup with %d YubiKeys: %v\n%s", len(es), err, out)
	}
	for _, e := range es {
		e.unchanged(piv.DefaultPIN, piv.DefaultPUK)
	}
}

// TestMultiUnplug verifies that unplugging one YubiKey does not disrupt the
// others, and that replugging it (in the same reader or a different one)
// resumes working without a restart.
func TestMultiUnplug(t *testing.T) {
	es := fakeEnvs(t)
	listed := setupAll(t, es)
	j := join(t, es)
	moved := &ports{Backend: j.agent.client.Backend}
	j.agent.client.Backend = moved
	all := bySerial(es, listed)
	if got := j.keys(); !sameListing(got, all) {
		t.Fatalf("the agent lists %v, want %v", got, all)
	}
	for i := range es {
		if err := j.sign(publicKey(t, listed[i][0])); err != nil {
			t.Fatal(err)
		}
	}

	gone := 1
	es[gone].card.Unplug()
	// Signing with the unplugged YubiKey's key must fail even though a.owners
	// still references it.
	if err := j.sign(publicKey(t, listed[gone][0])); err == nil {
		t.Error("the agent signed with the key of a YubiKey that is unplugged")
	}
	rest := bySerial(slices.Delete(slices.Clone(es), gone, gone+1), slices.Delete(slices.Clone(listed), gone, gone+1))
	if got := j.keys(); !sameListing(got, rest) {
		t.Fatalf("with a YubiKey unplugged, the agent lists %v, want %v", got, rest)
	}
	for i := range es {
		err := j.sign(publicKey(t, listed[i][0]))
		if i == gone && err == nil {
			t.Error("the agent signed with the key of a YubiKey that is unplugged")
		} else if i != gone && err != nil {
			t.Errorf("with another YubiKey unplugged, signing with %q: %v", listed[i][0].Comment, err)
		}
	}

	es[gone].card.Plug()
	// Replugged YubiKey should sign immediately, even before List is called again.
	if err := j.sign(publicKey(t, listed[gone][0])); err != nil {
		t.Errorf("with the YubiKey plugged in again, signing with %q: %v", listed[gone][0].Comment, err)
	}
	if got := j.keys(); !sameListing(got, all) {
		t.Fatalf("with the YubiKey plugged in again, the agent lists %v, want %v", got, all)
	}
	for i, e := range es {
		want := 1
		if i == gone {
			want = 2
		}
		if got := e.prompts(); len(got) != want {
			t.Errorf("the user was asked for the PIN of YubiKey #%d %d times, want %d", e.serial, len(got), want)
		}
	}

	// Move every YubiKey to a new reader name so all cached a.owners entries
	// point to stale readers; signing should still find each key by scanning.
	for _, e := range es {
		e.card.Unplug()
	}
	moved.suffix = " 2"
	for _, e := range es {
		e.card.Plug()
	}
	for i := range es {
		if err := j.sign(publicKey(t, listed[i][0])); err != nil {
			t.Errorf("with the YubiKey in another port, signing with %q: %v", listed[i][0].Comment, err)
		}
	}
	if got := j.keys(); !sameListing(got, all) {
		t.Fatalf("with the YubiKeys in other ports, the agent lists %v, want %v", got, all)
	}
}

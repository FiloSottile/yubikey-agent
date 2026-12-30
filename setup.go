// Copyright 2020 Google LLC
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file or at
// https://developers.google.com/open-source/licenses/bsd

package main

import (
	"bytes"
	"cmp"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"math/big"
	"slices"
	"time"

	"filippo.io/yubikey-agent/internal/piv"
	"filippo.io/yubikey-agent/internal/pivhybrid"
	"filippo.io/yubikey-agent/internal/ssh"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// setupYK implements "yubikey-agent -setup": it connects to the YubiKey (using
// a shared connection so the agent may remain running), optionally resets it,
// and runs runSetup. If weak is true, setup also provisions a 256-bit
// compatibility key. Transactions are released while waiting for user input.
// Returned errors are formatted for direct display to the user.
//
// Public keys in authorized_keys format are written to keyOut (stdout), while
// prompts and status messages go to out (stderr), so the key output can be
// piped without hiding interactive prompts.
func setupYK(client *piv.Client, reset, weak bool, in io.Reader, out, keyOut io.Writer, readPIN func() ([]byte, error)) error {
	yk, err := openYK(client, piv.Shared)
	if errors.Is(err, errManyYubiKeys) {
		return errManyYubiKeys
	} else if err != nil {
		return fmt.Errorf("Failed to connect to the YubiKey: %w", err)
	}
	// Reset the card on exit so PIN and management key authentication do not
	// leak to other connections, unless setup only printed keys without
	// authenticating (preserving a running agent's verified PIN).
	disposition := piv.ResetCard
	defer func() { yk.CloseWith(disposition) }()
	if reset {
		if err := runReset(yk, in, out); err != nil {
			return err
		}
	}
	printed, err := runSetup(yk, weak, out, keyOut, readPIN)
	if printed && !reset {
		disposition = piv.LeaveCard
	}
	return err
}

// runReset reads confirmation from in and resets the YubiKey's PIV applet.
func runReset(yk *piv.YubiKey, in io.Reader, out io.Writer) error {
	fmt.Fprint(out, `Do you want to reset the PIV applet? This will delete all PIV keys. Type "delete": `)
	var res string
	if _, err := fmt.Fscanln(in, &res); err != nil {
		return fmt.Errorf("Failed to read response: %w", err)
	}
	if res != "delete" {
		return errors.New("Aborting...")
	}

	fmt.Fprintln(out, "Resetting YubiKey PIV applet...")
	if _, err := beginYK(yk); err != nil {
		return fmt.Errorf("Failed to reset YubiKey: %w", err)
	}
	defer yk.End()
	if err := yk.Reset(); err != nil {
		return fmt.Errorf("Failed to reset YubiKey: %w", err)
	}
	return nil
}

const wipeAdvice = "If you want to wipe all PIV keys and start fresh,\n" +
	"use --really-delete-all-piv-keys ⚠️"

// errCredential formats a failed PIN or PUK change: non-authentication errors
// mean the card rejected the new value (e.g. FIPS length rules).
func errCredential(what string, err error) error {
	var wrong piv.AuthErr
	if errors.As(err, &wrong) {
		return fmt.Errorf("Failed to change the %s: %w", what, err)
	}
	return fmt.Errorf("‼️  This YubiKey did not accept the new %s\n"+
		"\n"+
		"Some YubiKeys, like the FIPS ones, need 8 characters. (%v)", what, err)
}

var errManagementKey = errors.New("‼️  Setup can't work with this YubiKey: the management key\n" +
	"is not the default and it is not PIN protected.\n" +
	"\n" + wipeAdvice)

var errNoRoom = errors.New("‼️  This YubiKey has no free slots for new keys!\n" +
	"\n" + wipeAdvice)

var errCrashed = errors.New("‼️  The YubiKey stopped answering while setup rearranged its data\n" +
	"\n" +
	"If it wasn't unplugged, it probably hit a bug of firmware before 5.4.3.\n" +
	"We tried working around it, but some other tool must have triggered it in the past.\n" +
	"Setup can't finish without a reset.\n" +
	"\n" + wipeAdvice)

var errNoKeys = errors.New("‼️  This YubiKey doesn't support any of the keys that yubikey-agent uses")

var errBlocked = errors.New("‼️  The PIN of this YubiKey is blocked after too many wrong tries\n" +
	"\n" +
	"Unblock it with the PUK, which setup made the same as the PIN:\n" +
	"\n" +
	"    ykman piv access unblock-pin")

type setupState int

const (
	setupNew     setupState = iota // default PIN; prompt user to choose a new one
	setupDone                      // already configured, nothing to add
	setupPartial                   // existing PIN; prompt user to enter it
)

// inspect determines what setup needs to do and returns any usable keys
// already on the card. retries is the remaining PIN retry count (negative if
// unknown). Must be called inside a transaction.
//
// If nothing needs to be added, inspect returns setupDone without performing
// any authentication. Otherwise it returns setupNew when the card still uses
// DefaultPIN and DefaultManagementKey, or setupPartial otherwise.
func inspect(yk *piv.YubiKey, weak bool, retries int) (setupState, []*cardKey, error) {
	keys, err := cardKeys(yk)
	if err != nil {
		return 0, nil, fmt.Errorf("Failed to read the keys of the YubiKey: %w", err)
	}
	next := newKeySet(keys).next(weak)
	if next == "" {
		return setupDone, keys, nil
	}
	if _, err := freeSlot(yk, next); err != nil {
		return 0, nil, err
	}
	// Check DefaultManagementKey first: it never consumes a retry, and a card
	// with a non-default management key likely has a non-default PIN too
	// (avoiding a PIN probe on firmware < 5.3).
	err = yk.AuthenticateManagementKey(piv.DefaultManagementKey)
	switch {
	case errors.Is(err, piv.ErrSecurityStatus):
		return setupPartial, keys, nil
	case err != nil:
		return 0, nil, fmt.Errorf("Failed to check the Management Key: %w", err)
	}
	isDefault, err := defaultPIN(yk, retries)
	if err != nil {
		return 0, nil, fmt.Errorf("Failed to check the PIN: %w", err)
	}
	if !isDefault {
		return setupPartial, keys, nil
	}
	return setupNew, keys, nil
}

// defaultPIN reports whether the YubiKey's PIN is still the factory default.
// retries is the remaining PIN retry count (negative if unknown).
//
// Firmware >= 5.3.0 answers via GET METADATA without consuming a retry. Older
// firmware falls back to trying DefaultPIN (skipping the probe if only one
// retry remains).
func defaultPIN(yk *piv.YubiKey, retries int) (bool, error) {
	if retries == 0 {
		return false, nil
	}
	isDefault, err := yk.PINDefault()
	if !errors.Is(err, errors.ErrUnsupported) {
		return isDefault, err
	}
	if retries == 1 {
		return false, nil
	}
	err = yk.VerifyPIN(piv.DefaultPIN)
	var wrong piv.AuthErr
	if errors.As(err, &wrong) {
		return false, nil
	}
	return err == nil, err
}

// keySet tracks which SSH key types yubikey-agent has already provisioned on a
// YubiKey and which are known to be unsupported by its firmware.
type keySet struct {
	has         map[string]bool
	unsupported map[string]bool
	mldsa       bool // true if a hybrid key has its ML-DSA component in the slot
}

func newKeySet(keys []*cardKey) *keySet {
	s := &keySet{has: make(map[string]bool), unsupported: make(map[string]bool)}
	made := false
	for _, k := range keys {
		// Ignore third-party keys in slot 9a: the agent serves them, but they
		// may lack touch enforcement or have been imported, so setup still
		// provisions its own.
		if !ownCertificate(k.cert) {
			continue
		}
		s.has[k.public.Type()] = true
		if _, ok := k.cert.PublicKey.(*mldsa.PublicKey); ok {
			s.mldsa = true
		}
		// Retired-slot certificates belong to yubikey-agent (filtered by cardKeys).
		if k.slot != piv.SlotAuthentication {
			made = true
		}
	}
	// Discovering unsupported algorithms requires trying GenerateKey (which
	// needs the PIN). Because setup always attempts ssh-mldsa44-ed25519 first,
	// a card that has other setup keys without it cannot support it.
	if made && !s.has[ssh.KeyAlgoMLDSA44Ed25519] {
		s.unsupported[ssh.KeyAlgoMLDSA44Ed25519] = true
	}
	return s
}

// next returns the next SSH key type for setup to provision, or "" if the
// YubiKey already has every key it can hold (including a 256-bit compatibility
// key when weak is true).
//
// Setup provisions:
//   - ssh-mldsa44-ed25519 (if the YubiKey supports Ed25519 or ML-DSA-44)
//   - ssh-mldsa87-p384 (if the YubiKey supports P384 or ML-DSA-87)
//   - ecdsa-sha2-nistp384
//   - when weak is true: ssh-ed25519, or ecdsa-sha2-nistp256 if Ed25519 is
//     unsupported (an existing slot 9a key from an older setup counts)
func (s *keySet) next(weak bool) string {
	missing := func(keyType string) bool {
		return !s.has[keyType] && !s.unsupported[keyType]
	}
	switch {
	// Attempt ssh-mldsa44-ed25519 first: it detects native ML-DSA support and
	// lets newKeySet infer lack of support without a PIN.
	case missing(ssh.KeyAlgoMLDSA44Ed25519):
		return ssh.KeyAlgoMLDSA44Ed25519
	case missing(ssh.KeyAlgoMLDSA87P384):
		return ssh.KeyAlgoMLDSA87P384
	case missing(ssh.KeyAlgoECDSA384):
		return ssh.KeyAlgoECDSA384
	case !weak || s.has[ssh.KeyAlgoED25519] || s.has[ssh.KeyAlgoECDSA256]:
		return ""
	case missing(ssh.KeyAlgoED25519):
		return ssh.KeyAlgoED25519
	case missing(ssh.KeyAlgoECDSA256):
		return ssh.KeyAlgoECDSA256
	}
	return ""
}

// freeSlot returns the first empty slot suitable for keyType: slot 9a first
// for 256-bit compatibility keys (matching older yubikey-agent versions),
// otherwise retired slots 0x82-0x95. Slots holding an uncertificated key are
// skipped (on firmware < 5.3, only on-card generated keys can be detected, so
// imported uncertificated keys appear empty). Must be called inside a
// transaction.
func freeSlot(yk *piv.YubiKey, keyType string) (piv.Slot, error) {
	var slots []piv.Slot
	if keyType == ssh.KeyAlgoED25519 || keyType == ssh.KeyAlgoECDSA256 {
		slots = append(slots, piv.SlotAuthentication)
	}
	for key := uint32(0x82); key <= 0x95; key++ {
		slot, _ := piv.RetiredKeyManagementSlot(key)
		slots = append(slots, slot)
	}
	for _, slot := range slots {
		_, err := yk.Certificate(slot)
		switch {
		case errors.Is(err, piv.ErrNotFound):
		case err == nil, errors.Is(err, piv.ErrInvalidCertificate):
			continue
		default:
			return piv.Slot{}, fmt.Errorf("Failed to read slot %v: %w", slot, err)
		}
		hasKey, _, err := yk.HasKey(slot)
		if err != nil {
			return piv.Slot{}, fmt.Errorf("Failed to read slot %v: %w", slot, err)
		}
		if hasKey {
			continue
		}
		return slot, nil
	}
	return piv.Slot{}, errNoRoom
}

// addKeys provisions any missing keys on yk and returns all keys served by the
// agent. Must be called inside a transaction with the PIN verified. Warnings
// go to out.
func addKeys(yk *piv.YubiKey, managementKey []byte, weak bool, out io.Writer) ([]*cardKey, error) {
	unsupported := make(map[string]bool)
	made := make(map[string]bool)
	for {
		keys, err := cardKeys(yk)
		if err != nil {
			return nil, fmt.Errorf("Failed to read the keys of the YubiKey: %w", err)
		}
		set := newKeySet(keys)
		maps.Copy(set.unsupported, unsupported)
		keyType := set.next(weak)
		switch {
		case keyType == "" && len(keys) == 0:
			return nil, errNoKeys
		case keyType == "":
			return keys, nil
		case made[keyType]:
			return nil, fmt.Errorf("Failed to read the new %s key", keyType)
		}
		slot, err := freeSlot(yk, keyType)
		if err != nil {
			return nil, err
		}
		_, err = makeKey(yk, managementKey, slot, keyType, out)
		switch {
		case errors.Is(err, errors.ErrUnsupported):
			unsupported[keyType] = true
		case err != nil:
			return nil, err
		default:
			made[keyType] = true
		}
	}
}

// runSetup configures a YubiKey by adding whatever is missing (non-default
// PIN/PUK, PIN-protected management key with pivman flag, and SSH keys)
// without modifying existing credentials or keys, or prints existing public
// keys if nothing is missing (returning printed=true when no authentication
// was performed).
func runSetup(yk *piv.YubiKey, weak bool, out, keyOut io.Writer, readPIN func() ([]byte, error)) (printed bool, err error) {
	st, err := beginYK(yk)
	if err != nil {
		return false, fmt.Errorf("Failed to access the YubiKey: %w", err)
	}
	state, keys, err := inspect(yk, weak, pinRetries(yk, st))
	yk.End()
	if err != nil {
		return false, err
	}

	if state == setupDone {
		fmt.Fprintln(out, "✅ This YubiKey is already set up.")
		fmt.Fprintln(out, "")
		printKeys(out, keyOut, keys)
		return true, nil
	}
	ours := slices.ContainsFunc(keys, func(k *cardKey) bool { return ownCertificate(k.cert) })
	if keys, err = completeSetup(yk, weak, state == setupNew, ours, out, readPIN); err != nil {
		return false, err
	}

	fmt.Fprintln(out, "")
	fmt.Fprintln(out, "✅ Done! This YubiKey is secured and ready to go.")
	fmt.Fprintln(out, "🤏 When the YubiKey blinks, touch it to authorize the login.")
	fmt.Fprintln(out, "")
	printKeys(out, keyOut, keys)
	fmt.Fprintln(out, "")
	fmt.Fprintln(out, "Next steps: ensure yubikey-agent is running via launchd/systemd/...,")
	fmt.Fprintln(out, `set the SSH_AUTH_SOCK environment variable, and test with "ssh-add -L"`)
	return false, nil
}

// printKeys writes keys strongest first (the order to try on a server),
// opposite to the agent's listing order (see [cardKeys]). Key descriptions
// and guidance are written to out, and authorized_keys lines to keyOut.
func printKeys(out, keyOut io.Writer, keys []*cardKey) {
	keys = slices.Clone(keys)
	slices.SortStableFunc(keys, func(a, b *cardKey) int {
		return cmp.Compare(keyRank(a), keyRank(b))
	})
	fmt.Fprintln(out, "🔑 Here are your SSH public keys, strongest first.")
	fmt.Fprintln(out, "")
	fmt.Fprintln(out, "🥲 We have to give you more than one, because many servers")
	fmt.Fprintln(out, "and clients don't support the more secure one(s) yet.")
	fmt.Fprintln(out, "")
	fmt.Fprintln(out, "🪜 Try each one in order until you find one that works.")
	fmt.Fprintln(out, "")
	otherHybrid := slices.ContainsFunc(keys, func(k *cardKey) bool {
		return k.public.Type() == ssh.KeyAlgoMLDSA44Ed25519
	})
	for _, k := range keys {
		keyType := k.public.Type()
		// Use the generic custom-key description for third-party keys.
		if !ownCertificate(k.cert) {
			keyType = ""
		}
		switch keyType {
		case ssh.KeyAlgoMLDSA87P384:
			if _, ok := k.cert.PublicKey.(*mldsa.PublicKey); ok {
				fmt.Fprintln(out, "A post-quantum hybrid key, with a ML-DSA hardware-protected half (OpenSSH 10.7+):")
			} else if otherHybrid {
				fmt.Fprintln(out, "A post-quantum hybrid key, with a P384 hardware-protected half (OpenSSH 10.7+):")
			} else {
				fmt.Fprintln(out, "A post-quantum hybrid key (OpenSSH 10.7+):")
			}
		case ssh.KeyAlgoMLDSA44Ed25519:
			if _, ok := k.cert.PublicKey.(*mldsa.PublicKey); ok {
				fmt.Fprintln(out, "A post-quantum hybrid key, with a ML-DSA hardware-protected half (OpenSSH 10.6+):")
			} else {
				fmt.Fprintln(out, "A post-quantum hybrid key, with a Ed25519 (weak) hardware-protected half (OpenSSH 10.6+):")
			}
		case ssh.KeyAlgoECDSA384:
			fmt.Fprintln(out, "A P-384 key, for servers that don't support post-quantum keys:")
		case ssh.KeyAlgoED25519:
			fmt.Fprintln(out, "A weak Ed25519 compatibility key, which you should avoid:")
		case ssh.KeyAlgoECDSA256:
			fmt.Fprintln(out, "A weak P-256 compatibility key, which you should avoid:")
		default:
			fmt.Fprintf(out, "A custom %s key (you know what you did):\n", k.public.Type())
		}
		keyOut.Write(ssh.MarshalAuthorizedKey(k.public))
		fmt.Fprintln(out, "")
	}
	fmt.Fprintln(out, "🙅 Don't add *all* of them to the same server.")
	fmt.Fprintln(out, "🥇 Only the first that works!")
	fmt.Fprintln(out, "(Note that ssh-copy-id adds all available keys by default.)")
}

// choosePIN prompts the user to enter and confirm a new PIN.
func choosePIN(out io.Writer, readPIN func() ([]byte, error)) ([]byte, error) {
	fmt.Fprintln(out, "🔐 The PIN is up to 8 numbers, letters, or symbols. Not just numbers!")
	fmt.Fprintln(out, "❌ The keys will be lost if the PIN and PUK are locked after 3 incorrect tries.")
	fmt.Fprintln(out, "")
	fmt.Fprint(out, "Choose a new PIN/PUK: ")
	pin, err := readPIN()
	fmt.Fprint(out, "\n")
	if err != nil {
		return nil, fmt.Errorf("Failed to read PIN: %w", err)
	}
	if len(pin) < 6 || len(pin) > 8 {
		return nil, errors.New("The PIN needs to be 6-8 characters.")
	}
	fmt.Fprint(out, "Repeat PIN/PUK: ")
	repeat, err := readPIN()
	fmt.Fprint(out, "\n")
	if err != nil {
		return nil, fmt.Errorf("Failed to read PIN: %w", err)
	} else if !bytes.Equal(repeat, pin) {
		return nil, errors.New("PINs don't match!")
	}
	return pin, nil
}

const pukNotice = "⚠️  The PUK was not the default one, so setup couldn't set it."

// setPUK changes DefaultPUK to pin when firmware supports checking PUKDefault
// (>= 5.3.0), reporting whether the PUK was changed. If the PUK is already
// non-default, it leaves it intact and prints pukNotice to out unless ours is
// true (meaning a previous setup is expected to have already changed the PUK).
//
// On firmware < 5.3.0, detecting DefaultPUK requires trying SetPUK, which
// consumes a retry if the PUK is non-default. In that case setPUK does nothing
// and returns blind=true (unless ours is true) so the caller can defer tryPUK
// until after authenticating the management key. Must be called inside a
// transaction.
func setPUK(yk *piv.YubiKey, pin string, ours bool, out io.Writer) (changed, blind bool, err error) {
	isDefault, err := yk.PUKDefault()
	switch {
	case errors.Is(err, errors.ErrUnsupported):
		return false, !ours, nil
	case err != nil:
		return false, false, fmt.Errorf("Failed to check the PUK: %w", err)
	case !isDefault:
		if !ours {
			fmt.Fprintln(out, pukNotice)
		}
		return false, false, nil
	}
	changed, err = tryPUK(yk, pin, out)
	return changed, false, err
}

// tryPUK attempts to change DefaultPUK to pin and reports whether it succeeded.
// If the PUK is not the default, SetPUK consumes a retry and tryPUK prints
// pukNotice to out. Must be called inside a transaction.
func tryPUK(yk *piv.YubiKey, pin string, out io.Writer) (changed bool, err error) {
	err = yk.SetPUK(piv.DefaultPUK, pin)
	var wrong piv.AuthErr
	if errors.As(err, &wrong) {
		fmt.Fprintln(out, pukNotice)
		return false, nil
	}
	if err != nil {
		return false, errCredential("PUK", err)
	}
	return true, nil
}

// enterPIN prompts for the existing PIN until verified and returns it. On
// success, the PIN is verified and the caller holds an open transaction and
// must call yk.End.
func enterPIN(yk *piv.YubiKey, out io.Writer, readPIN func() ([]byte, error)) ([]byte, error) {
	fmt.Fprintln(out, "🔐 This YubiKey is partially set up.")
	fmt.Fprintln(out, "To complete setup, enter the PIN or Ctrl-C to stop (no keys will be deleted).")
	fmt.Fprintln(out, "")

	st, err := beginYK(yk)
	if err != nil {
		return nil, fmt.Errorf("Failed to access the YubiKey: %w", err)
	}
	retries := pinRetries(yk, st)
	yk.End()
	var rejected []string
	for {
		switch {
		case retries < 0:
			fmt.Fprint(out, "PIN: ")
		case retries == 0:
			return nil, errBlocked
		default:
			fmt.Fprintf(out, "PIN (%d tries left): ", retries)
		}
		pin, err := readPIN()
		fmt.Fprint(out, "\n")
		if err != nil {
			return nil, fmt.Errorf("Failed to read PIN: %w", err)
		}
		if len(pin) < 6 || len(pin) > 8 {
			fmt.Fprintln(out, "The PIN is 6-8 characters, try again.")
			continue
		}
		if slices.Contains(rejected, string(pin)) {
			fmt.Fprintln(out, "That is the same wrong PIN, try again.")
			continue
		}

		if _, err := beginYK(yk); err != nil {
			return nil, fmt.Errorf("Failed to access the YubiKey: %w", err)
		}
		err = yk.VerifyPIN(string(pin))
		var wrong piv.AuthErr
		if errors.As(err, &wrong) {
			yk.End()
			fmt.Fprintln(out, "Wrong PIN, try again.")
			retries = wrong.Retries
			rejected = append(rejected, string(pin))
			continue
		}
		if err != nil {
			yk.End()
			return nil, fmt.Errorf("Failed to verify the PIN: %w", err)
		}
		return pin, nil
	}
}

// completeSetup provisions whatever is missing (non-default PIN and PUK,
// PIN-protected management key with pivman flag, and SSH keys) while leaving
// existing credentials and keys intact. If defaultPIN is true, the card is
// known to use DefaultPIN so no existing-PIN prompt is shown. ours reports
// whether the card already has a yubikey-agent key (see setPUK).
func completeSetup(yk *piv.YubiKey, weak, defaultPIN, ours bool, out io.Writer, readPIN func() ([]byte, error)) ([]*cardKey, error) {
	// Pre-fetch the firmware version before verifying the PIN: setCertificate
	// calls Version, and on pre-release firmware the first call switches
	// applets (clearing PIN verification). Subsequent calls are cached.
	if _, err := beginYK(yk); err != nil {
		return nil, fmt.Errorf("Failed to access the YubiKey: %w", err)
	}
	_, err := yk.Version()
	yk.End()
	if err != nil {
		return nil, fmt.Errorf("Failed to read the firmware version: %w", err)
	}

	pin := []byte(piv.DefaultPIN)
	if defaultPIN {
		if _, err := beginYK(yk); err != nil {
			return nil, fmt.Errorf("Failed to access the YubiKey: %w", err)
		}
	} else {
		var err error
		if pin, err = enterPIN(yk, out, readPIN); err != nil {
			return nil, err
		}
	}

	// Another tool may have stored a management key while leaving the default PIN.
	newPIN := string(pin) == piv.DefaultPIN
	if newPIN {
		yk.End()
		if !defaultPIN {
			fmt.Fprintln(out, "")
			fmt.Fprintln(out, "🙅 This YubiKey still has the default PIN!")
			fmt.Fprintln(out, "")
		}
		var err error
		if pin, err = choosePIN(out, readPIN); err != nil {
			return nil, err
		}
		if _, err := beginYK(yk); err != nil {
			return nil, fmt.Errorf("Failed to access the YubiKey: %w", err)
		}
		// Change the PIN first so a rejected new PIN leaves the card unmodified.
		if err := yk.SetPIN(piv.DefaultPIN, string(pin)); err != nil {
			yk.End()
			return nil, errCredential("PIN", err)
		}
	}
	defer yk.End()

	fmt.Fprintln(out, "")
	fmt.Fprintln(out, "🧪 Reticulating splines...")
	return finishSetup(yk, weak, string(pin), newPIN, ours, out)
}

const pinNotice = "However, updating the PIN or PUK did work."

// finishSetup completes setup after the PIN is non-default: verifying a newly
// chosen PIN, rotating a default PUK, reading or storing a PIN-protected
// management key, setting the pivman flag, and provisioning missing keys. Must
// be called inside a transaction.
//
// PIN and PUK rotation happen before reading PIN-protected metadata because
// firmware 5.7 FIPS refuses to read PIN-protected objects while any of the
// PIN, PUK, or management key is still at its factory default. On firmware
// < 5.3.0 (which lacks GET METADATA), probing DefaultPUK is deferred until
// after authenticating the management key so failing early on an unusable
// management key does not consume a PUK retry.
func finishSetup(yk *piv.YubiKey, weak bool, pin string, newPIN, ours bool, out io.Writer) (keys []*cardKey, err error) {
	changed := newPIN
	defer func() {
		if err != nil && changed {
			err = fmt.Errorf("%w\n\n%s", err, pinNotice)
		}
	}()
	if newPIN {
		// Verify the new PIN so addKeys can seal hybrid stored keys.
		if err := yk.VerifyPIN(pin); err != nil {
			return nil, fmt.Errorf("Failed to verify the new PIN: %w", err)
		}
	}
	// If the PIN was still DefaultPIN, another tool (such as "ykman piv access
	// set-retries") may have reset both PIN and PUK, so don't assume a previous
	// setup's PUK change still holds.
	set, blind, err := setPUK(yk, pin, ours && !newPIN, out)
	if err != nil {
		return nil, err
	}
	changed = changed || set

	m, err := yk.Metadata(pin)
	if errors.Is(err, piv.ErrConditionsNotSatisfied) {
		// The PIN and PUK are already non-default, so on firmware 5.7 FIPS
		// SW 6985 means the management key is still the default. Because we
		// must store the new management key before activating it, we cannot
		// read existing entries from PRINTED first and have to overwrite it.
		m = &piv.Metadata{}
	} else if err != nil {
		return nil, fmt.Errorf("Failed to read the Management Key from the device: %w", err)
	}

	// Use the stored management key if it authenticates (ignoring the pivman
	// flag, which other tools may omit). Otherwise fall back to
	// DefaultManagementKey, which may still be active if no tool rotated it or
	// if an earlier setup was interrupted after storing a key.
	current := piv.DefaultManagementKey
	if m.ManagementKey != nil && yk.AuthenticateManagementKey(*m.ManagementKey) == nil {
		current = *m.ManagementKey
	} else if err := yk.AuthenticateManagementKey(piv.DefaultManagementKey); errors.Is(err, piv.ErrSecurityStatus) {
		return nil, errManagementKey
	} else if err != nil {
		return nil, fmt.Errorf("Failed to check the Management Key: %w", err)
	}

	// Now that the management key is authenticated, probe DefaultPUK on
	// firmware < 5.3.0. This must happen before provisioning any key, since
	// future runs will set ours=true and skip the blind probe.
	if blind {
		set, err := tryPUK(yk, pin, out)
		if err != nil {
			return nil, err
		}
		changed = changed || set
	}

	// Store and flag the management key before activating it so an unplug
	// cannot orphan it.
	if m.ManagementKey == nil {
		key := make([]byte, 24)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		m.ManagementKey = &key
		if err := yk.SetMetadata(current, m); err != nil {
			return nil, fmt.Errorf("Failed to store the Management Key on the device: %w", err)
		}
	}
	key := *m.ManagementKey
	if err := yk.SetManagementKeyStored(current); err != nil {
		return nil, fmt.Errorf("Failed to update the YubiKey Manager data: %w", err)
	}
	if !bytes.Equal(current, key) {
		if err := yk.SetManagementKey(current, key); err != nil {
			return nil, fmt.Errorf("Failed to change the Management Key: %w", err)
		}
	}
	return addKeys(yk, key, weak, out)
}

// keyTouchPolicy is the touch policy for newly generated keys. Hardware tests
// override this to TouchPolicyNever so they can run unattended.
var keyTouchPolicy = piv.TouchPolicyAlways

// keyLayout describes how an SSH key type is represented on a YubiKey.
type keyLayout struct {
	slot   piv.Algorithm
	stored func() (crypto.Signer, error) // nil for non-hybrid keys
}

func newStoredMLDSA(params mldsa.Parameters) func() (crypto.Signer, error) {
	return func() (crypto.Signer, error) { return mldsa.GenerateKey(params) }
}

func newStoredEd25519() (crypto.Signer, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	return key, err
}

func newStoredECDSA384() (crypto.Signer, error) {
	return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
}

// keyLayouts maps each SSH key type supported by setup to its candidate
// layouts in preference order (putting ML-DSA in the slot when the YubiKey
// supports it, and falling back to storing it in piv-data).
var keyLayouts = map[string][]keyLayout{
	ssh.KeyAlgoMLDSA87P384: {
		{piv.AlgorithmMLDSA87, newStoredECDSA384},
		{piv.AlgorithmEC384, newStoredMLDSA(mldsa.MLDSA87())},
	},
	ssh.KeyAlgoMLDSA44Ed25519: {
		{piv.AlgorithmMLDSA44, newStoredEd25519},
		{piv.AlgorithmEd25519, newStoredMLDSA(mldsa.MLDSA44())},
	},
	ssh.KeyAlgoECDSA384: {{slot: piv.AlgorithmEC384}},
	ssh.KeyAlgoED25519:  {{slot: piv.AlgorithmEd25519}},
	ssh.KeyAlgoECDSA256: {{slot: piv.AlgorithmEC256}},
}

// makeKey generates a key of SSH type keyType in an empty slot (PINPolicyOnce,
// keyTouchPolicy) and returns its SSH public key. If the YubiKey does not
// support keyType, the returned error wraps [errors.ErrUnsupported] and
// nothing is written.
//
// Must be called inside a transaction with the PIN verified (needed to seal
// the stored half of a hybrid key). Warnings go to out (see [setCertificate]).
func makeKey(yk *piv.YubiKey, managementKey []byte, slot piv.Slot, keyType string, out io.Writer) (ssh.PublicKey, error) {
	layouts := keyLayouts[keyType]
	if len(layouts) == 0 {
		return nil, fmt.Errorf("Setup doesn't make keys of type %s", keyType)
	}
	const policy = piv.PINPolicyOnce
	var layout keyLayout
	var pub crypto.PublicKey
	var err error
	for _, layout = range layouts {
		pub, err = yk.GenerateKey(managementKey, slot, piv.Key{
			Algorithm:   layout.slot,
			PINPolicy:   policy,
			TouchPolicy: keyTouchPolicy,
		})
		if !errors.Is(err, errors.ErrUnsupported) {
			break
		}
	}
	if err != nil {
		return nil, fmt.Errorf("Failed to generate key: %w", err)
	}

	var sshKey ssh.PublicKey
	var extensions []pkix.Extension
	if layout.stored != nil {
		stored, err := layout.stored()
		if err != nil {
			return nil, fmt.Errorf("Failed to generate key: %w", err)
		}
		if err := pivhybrid.SetStoredKey(yk, managementKey, slot, pub, policy, stored); err != nil {
			return nil, fmt.Errorf("Failed to store key: %w", err)
		}
		ext, err := pivhybrid.Extension(stored.Public())
		if err != nil {
			return nil, err
		}
		extensions = append(extensions, ext)
		sshKey, err = compositePublicKey(pub, stored.Public())
		if err != nil {
			return nil, fmt.Errorf("Failed to generate public key: %w", err)
		}
	} else {
		sshKey, err = ssh.NewPublicKey(pub)
		if err != nil {
			return nil, fmt.Errorf("Failed to generate public key: %w", err)
		}
	}

	// Write the certificate last so the slot is not served before the stored
	// key exists, and because firmware < 5.4.3 cannot safely modify earlier
	// objects after writing a large hybrid certificate (see piv.YubiKey.SetObject).
	cert, err := newUnsignedCertificate(pub, extensions...)
	if err != nil {
		return nil, err
	}
	if err := setCertificate(yk, managementKey, slot, cert, out); errors.Is(err, errCrashed) {
		return nil, err
	} else if err != nil {
		return nil, fmt.Errorf("Failed to store certificate: %w", err)
	}
	return sshKey, nil
}

// largeObject is the object size threshold above which setCertificate works
// around the firmware < 5.4.3 object-deletion bug (see [piv.YubiKey.SetObject]).
// YubiKey 4.3.7 fails above 2805 bytes; 32 bytes are a safety margin.
const largeObject = 2805 - 32

// movedObjects are PIV data objects other tools commonly modify after setup:
// PRINTED (PIN-protected management key), pivman data, and CHUID. Deleted in
// reverse order and restored in forward order so the management key is absent
// for the shortest possible window.
var movedObjects = []uint32{0x5fc109, 0x5fff00, 0x5fc102}

// fragileNotice warns the user when setup could not relocate movedObjects
// after a large certificate on firmware < 5.4.3.
const fragileNotice = "💣  This YubiKey has a firmware bug that can cause data loss.\n" +
	"We tried working around it, but some other tool already triggered it in the past.\n" +
	"If PIV settings are changed in the future, the YubiKey could crash\n" +
	"and the management key might get lost.\n" +
	"\n" + wipeAdvice

// setCertificate writes cert to slot. Must be called inside a transaction with
// the PIN verified.
//
// On firmware < 5.4.3, writing a large certificate leaves earlier objects
// vulnerable to crashing the card when later modified (see
// [piv.YubiKey.SetObject]). To keep common mutable objects safe,
// setCertificate deletes movedObjects before writing a large cert and restores
// them afterward so they live after it in storage. Unplugging during this
// window can lose the stored management key.
//
// If a large object is already on the card, deleting movedObjects would itself
// trigger the crash, so setCertificate skips the move and prints fragileNotice
// to out. If an unchecked large object (or an earlier crash) still crashes the
// card during the delete, setCertificate returns errCrashed immediately.
func setCertificate(yk *piv.YubiKey, managementKey []byte, slot piv.Slot, cert *x509.Certificate, out io.Writer) error {
	if len(cert.Raw) <= largeObject {
		return yk.SetCertificate(managementKey, slot, cert)
	}
	// Cached by completeSetup before PIN verification, avoiding an applet
	// switch on pre-release firmware that would clear the PIN.
	v, err := yk.Version()
	if err != nil {
		return err
	}
	if v.Major > 5 || v.Major == 5 && (v.Minor > 4 || v.Minor == 4 && v.Patch >= 3) {
		return yk.SetCertificate(managementKey, slot, cert)
	}
	// Check for an existing large object before deleting movedObjects, since
	// deleting an object written before a large one triggers the crash. Cover
	// the attestation certificate (5FFF01), Yubico ykpiv MSROOTS (5FFF10-15),
	// standard PIV objects including all slot certificates (5FC101-23), and
	// age-plugin-yubikey piv-data objects (5FA100 | slot).
	ids := []uint32{0x5fff01, 0x5fff10, 0x5fff11, 0x5fff12, 0x5fff13, 0x5fff14, 0x5fff15,
		0x5fa19a, 0x5fa19c, 0x5fa19d, 0x5fa19e}
	for id := uint32(0x5fc101); id <= 0x5fc123; id++ {
		ids = append(ids, id)
	}
	for id := uint32(0x5fa182); id <= 0x5fa195; id++ {
		ids = append(ids, id)
	}
	for _, id := range ids {
		data, err := yk.Object(id)
		if err != nil && !errors.Is(err, piv.ErrNotFound) {
			return fmt.Errorf("reading object %06x: %w", id, err)
		}
		if len(data) > largeObject {
			if err := yk.SetCertificate(managementKey, slot, cert); err != nil {
				return err
			}
			fmt.Fprintln(out, fragileNotice)
			return nil
		}
	}

	type object struct {
		id   uint32
		data []byte
	}
	var objects []object
	for _, id := range movedObjects {
		data, err := yk.Object(id)
		if errors.Is(err, piv.ErrNotFound) || err == nil && len(data) == 0 {
			continue
		}
		if err != nil {
			return fmt.Errorf("reading object %06x: %w", id, err)
		}
		objects = append(objects, object{id, data})
	}
	var deleted []object
	for _, o := range slices.Backward(objects) {
		if err = yk.DeleteObject(managementKey, o.id); err != nil {
			// If the card stopped answering (an unrecognized large object or
			// an earlier crash triggered the firmware bug), the connection is
			// dead so we cannot restore deleted objects.
			if yk.Ping() != nil {
				return errCrashed
			}
			break
		}
		deleted = append(deleted, o)
	}
	written := false
	if err == nil {
		err = yk.SetCertificate(managementKey, slot, cert)
		written = err == nil
	}
	restore := func() error {
		for _, o := range slices.Backward(deleted) {
			if err := yk.SetObject(managementKey, o.id, o.data); err != nil {
				return fmt.Errorf("writing object %06x back: %w", o.id, err)
			}
		}
		return nil
	}
	if rerr := restore(); rerr != nil {
		err = errors.Join(err, rerr)
		// If storage ran out while restoring movedObjects, delete the new
		// certificate and retry restoring them.
		if written && yk.DeleteObject(managementKey, slot.Object) == nil {
			restore()
		}
	}
	return err
}

// newUnsignedCertificate builds an RFC 9925 unsigned X.509 certificate for pub
// with Organization "yubikey-agent" and optional extensions. PIV certificates
// only serve as public key containers, so no signature is needed; the agent
// uses the issuer Organization to recognize its own keys in retired slots.
func newUnsignedCertificate(pub crypto.PublicKey, extensions ...pkix.Extension) (*x509.Certificate, error) {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("Failed to generate certificate: %w", err)
	}
	// Omit Version from the subject/issuer: an ssh-mldsa87-p384 certificate is
	// close to the YubiKey's maximum object size, and a long version string can
	// push it over the limit.
	name, err := asn1.Marshal(pkix.Name{
		Organization: []string{"yubikey-agent"},
		CommonName:   "SSH key",
	}.ToRDNSequence())
	if err != nil {
		return nil, fmt.Errorf("Failed to generate certificate: %w", err)
	}
	// id-alg-unsigned (RFC 9925), with no parameters.
	algorithm := func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1ObjectIdentifier(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 36})
		})
	}
	// DER requires UTC timestamps.
	now := time.Now().UTC()
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.Tag(0).ContextSpecific().Constructed(), func(b *cryptobyte.Builder) {
				b.AddASN1Int64(2) // v3
			})
			b.AddASN1BigInt(randomSerialNumber())
			algorithm(b)
			b.AddBytes(name) // issuer
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
				// RFC 5280 requires UTCTime through 2049 and GeneralizedTime from 2050 on.
				b.AddASN1UTCTime(now)
				b.AddASN1GeneralizedTime(now.AddDate(42, 0, 0))
			})
			b.AddBytes(name) // subject
			b.AddBytes(spki)
			if len(extensions) == 0 {
				return
			}
			b.AddASN1(cbasn1.Tag(3).ContextSpecific().Constructed(), func(b *cryptobyte.Builder) {
				b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
					for _, e := range extensions {
						b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
							b.AddASN1ObjectIdentifier(e.Id)
							if e.Critical {
								b.AddASN1Boolean(true)
							}
							b.AddASN1OctetString(e.Value)
						})
					}
				})
			})
		})
		algorithm(b)
		b.AddASN1BitString(nil) // no signature
	})
	der, err := b.Bytes()
	if err != nil {
		return nil, fmt.Errorf("Failed to generate certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("Failed to parse certificate: %w", err)
	}
	return cert, nil
}

func randomSerialNumber() *big.Int {
	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		log.Fatalln("Failed to generate serial number:", err)
	}
	return serialNumber
}

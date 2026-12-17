// Copyright 2020 Google LLC
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file or at
// https://developers.google.com/open-source/licenses/bsd

package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"runtime/debug"
	"slices"
	"time"

	"filippo.io/yubikey-agent/internal/piv"
	"filippo.io/yubikey-agent/internal/pivhybrid"
	"filippo.io/yubikey-agent/internal/ssh"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// Version can be set at link time to override debug.BuildInfo.Main.Version,
// which is "(devel)" when building from within the module. See
// golang.org/issue/29814 and golang.org/issue/29228.
var Version string

func init() {
	if Version != "" {
		return
	}
	if buildInfo, ok := debug.ReadBuildInfo(); ok {
		Version = buildInfo.Main.Version
		return
	}
	Version = "(unknown version)"
}

// setupYK implements "yubikey-agent -setup": it connects to the YubiKey (using
// a shared connection so the agent may remain running), optionally resets it,
// and runs runSetup. Transactions are released while waiting for user input.
// Returned errors are formatted for direct display to the user.
func setupYK(client *piv.Client, reset bool, in io.Reader, out io.Writer, readPIN func() ([]byte, error)) error {
	yk, err := openYK(client, piv.Shared)
	if err != nil {
		return fmt.Errorf("Failed to connect to the YubiKey: %w", err)
	}
	// Reset the card on exit so PIN and management key authentication do not
	// remain active for other connections.
	defer yk.CloseWith(piv.ResetCard)
	if reset {
		if err := runReset(yk, in, out); err != nil {
			return err
		}
	}
	return runSetup(yk, out, readPIN)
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

// errDefault returns a user-facing error indicating that the default PIN, PUK,
// or management key did not work.
func errDefault(what string) error {
	return errors.New("‼️  The default " + what + " did not work\n" +
		"\n" +
		"If you know what you're doing, reset PIN, PUK, and\n" +
		"Management Key to the defaults before retrying.\n" +
		"\n" + wipeAdvice)
}

var errManagementKey = errors.New("‼️  Setup can't work with this YubiKey: the management key is not the default and is not PIN protected.\n" +
	"\n" + wipeAdvice)

var errBlocked = errors.New("‼️  The PIN of this YubiKey is blocked after too many wrong tries\n" +
	"\n" +
	"Unblock it with the PUK, which setup made the same as the PIN:\n" +
	"\n" +
	"    ykman piv access unblock-pin")

type setupState int

const (
	setupNew     setupState = iota // default management key, empty slot 9a
	setupDone                      // already configured, nothing to add
	setupPartial                   // PIN-protected management key with missing key or pivman flag
)

func getPublicKey(yk *piv.YubiKey, slot piv.Slot) (ssh.PublicKey, error) {
	cert, err := yk.Certificate(slot)
	if err != nil {
		return nil, fmt.Errorf("could not get public key: %w", err)
	}
	switch cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
	case *rsa.PublicKey:
	default:
		return nil, fmt.Errorf("unexpected public key type: %T", cert.PublicKey)
	}
	pk, err := ssh.NewPublicKey(cert.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to process public key: %w", err)
	}
	return pk, nil
}

// inspect determines what setup needs to do using only unauthenticated reads,
// also returning slot 9a's public key if present. Must be called inside a
// transaction.
func inspect(yk *piv.YubiKey) (setupState, ssh.PublicKey, error) {
	marked, err := yk.ManagementKeyStored()
	if err != nil {
		return 0, nil, fmt.Errorf("Failed to read the YubiKey Manager data: %w", err)
	}
	cert, err := yk.Certificate(piv.SlotAuthentication)
	if err == nil {
		key, err := getPublicKey(yk, piv.SlotAuthentication)
		if err != nil {
			return 0, nil, fmt.Errorf("Failed to read the key in the authentication slot: %w", err)
		}
		// Earlier versions of yubikey-agent stored the management key in
		// PIN-protected metadata without setting the pivman flag.
		if !marked && slices.Equal(cert.Issuer.Organization, []string{"yubikey-agent"}) {
			return setupPartial, key, nil
		}
		return setupDone, key, nil
	}
	if !errors.Is(err, piv.ErrNotFound) {
		return 0, nil, fmt.Errorf("Failed to access authentication slot: %w", err)
	}
	if hasKey, _ := slotHasKey(yk, piv.SlotAuthentication); hasKey {
		return 0, nil, errors.New("‼️  This YubiKey already has a key in slot 9a, with no certificate\n" +
			"\n" +
			"yubikey-agent can't use that key, and setup would replace it.\n" +
			"\n" + wipeAdvice)
	}
	// Probing the default management key does not consume any retry counter.
	err = yk.AuthenticateManagementKey(piv.DefaultManagementKey)
	switch {
	case err == nil:
		return setupNew, nil, nil
	case !errors.Is(err, piv.ErrSecurityStatus):
		return 0, nil, fmt.Errorf("Failed to check the Management Key: %w", err)
	case marked:
		return setupPartial, nil, nil
	default:
		return 0, nil, errManagementKey
	}
}

// runSetup configures a new YubiKey, completes a partially set up YubiKey
// (adding only what is missing without changing existing credentials or keys),
// or prints the public key of an already configured YubiKey.
func runSetup(yk *piv.YubiKey, out io.Writer, readPIN func() ([]byte, error)) error {
	if _, err := beginYK(yk); err != nil {
		return fmt.Errorf("Failed to access the YubiKey: %w", err)
	}
	state, sshKey, err := inspect(yk)
	yk.End()
	if err != nil {
		return err
	}

	isNew := sshKey == nil
	switch state {
	case setupDone:
		fmt.Fprintln(out, "✅ This YubiKey is already set up.")
		fmt.Fprintln(out, "")
		fmt.Fprintln(out, "🔑 Here's your SSH public key:")
		out.Write(ssh.MarshalAuthorizedKey(sshKey))
		return nil
	case setupPartial:
		if sshKey, err = completeSetup(yk, out, readPIN, sshKey); err != nil {
			return err
		}
	case setupNew:
		if sshKey, err = newSetup(yk, out, readPIN); err != nil {
			return err
		}
	}

	fmt.Fprintln(out, "")
	fmt.Fprintln(out, "✅ Done! This YubiKey is secured and ready to go.")
	fmt.Fprintln(out, "🤏 When the YubiKey blinks, touch it to authorize the login.")
	fmt.Fprintln(out, "")
	if isNew {
		fmt.Fprintln(out, "🔑 Here's your new shiny SSH public key:")
	} else {
		fmt.Fprintln(out, "🔑 Here's your SSH public key:")
	}
	out.Write(ssh.MarshalAuthorizedKey(sshKey))
	fmt.Fprintln(out, "")
	fmt.Fprintln(out, "Next steps: ensure yubikey-agent is running via launchd/systemd/...,")
	fmt.Fprintln(out, `set the SSH_AUTH_SOCK environment variable, and test with "ssh-add -L"`)
	return nil
}

func newSetup(yk *piv.YubiKey, out io.Writer, readPIN func() ([]byte, error)) (ssh.PublicKey, error) {
	fmt.Fprintln(out, "🔐 The PIN is up to 8 numbers, letters, or symbols. Not just numbers!")
	fmt.Fprintln(out, "❌ The key will be lost if the PIN and PUK are locked after 3 incorrect tries.")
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

	fmt.Fprintln(out, "")
	fmt.Fprintln(out, "🧪 Reticulating splines...")

	key := make([]byte, 24)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}

	if _, err := beginYK(yk); err != nil {
		return nil, fmt.Errorf("Failed to access the YubiKey: %w", err)
	}
	defer yk.End()
	// Mark the management key as PIN-protected for YubiKey Manager before
	// rotating it: if 0x5FFF00 holds unexpected data and fails, we haven't yet
	// replaced the management key with an unstored random value.
	if err := yk.SetManagementKeyStored(piv.DefaultManagementKey); err != nil {
		return nil, errDefault("Management Key")
	}
	if err := yk.SetManagementKey(piv.DefaultManagementKey, key); err != nil {
		return nil, errDefault("Management Key")
	}
	if err := yk.SetMetadata(key, &piv.Metadata{
		ManagementKey: &key,
	}); err != nil {
		return nil, fmt.Errorf("Failed to store the Management Key on the device: %w", err)
	}
	if err := yk.SetPIN(piv.DefaultPIN, string(pin)); err != nil {
		return nil, errDefault("PIN")
	}
	if err := yk.SetPUK(piv.DefaultPUK, string(pin)); err != nil {
		return nil, errDefault("PUK")
	}
	return generateKey(yk, key)
}

// completeSetup prompts for the PIN to read the stored management key and adds
// whatever is missing (the pivman flag and/or the slot 9a key if sshKey is nil).
func completeSetup(yk *piv.YubiKey, out io.Writer, readPIN func() ([]byte, error), sshKey ssh.PublicKey) (ssh.PublicKey, error) {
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
		m, err := yk.Metadata(string(pin))
		var wrong piv.AuthErr
		if errors.As(err, &wrong) {
			yk.End()
			fmt.Fprintln(out, "Wrong PIN, try again.")
			retries = wrong.Retries
			rejected = append(rejected, string(pin))
			continue
		}
		defer yk.End()
		if err != nil {
			return nil, fmt.Errorf("Failed to read the Management Key from the device: %w", err)
		}
		if m.ManagementKey == nil {
			return nil, errManagementKey
		}
		key := *m.ManagementKey

		fmt.Fprintln(out, "")
		fmt.Fprintln(out, "🧪 Reticulating splines...")
		if err := yk.SetManagementKeyStored(key); err != nil {
			return nil, fmt.Errorf("Failed to update the YubiKey Manager data: %w", err)
		}
		if sshKey != nil {
			return sshKey, nil
		}
		return generateKey(yk, key)
	}
}

func generateKey(yk *piv.YubiKey, managementKey []byte) (ssh.PublicKey, error) {
	pub, err := yk.GenerateKey(managementKey, piv.SlotAuthentication, piv.Key{
		Algorithm:   piv.AlgorithmEC256,
		PINPolicy:   piv.PINPolicyOnce,
		TouchPolicy: keyTouchPolicy,
	})
	if err != nil {
		return nil, fmt.Errorf("Failed to generate key: %w", err)
	}
	cert, err := newCertificate(pub)
	if err != nil {
		return nil, err
	}
	if err := yk.SetCertificate(managementKey, piv.SlotAuthentication, cert); err != nil {
		return nil, fmt.Errorf("Failed to store certificate: %w", err)
	}
	sshKey, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("Failed to generate public key: %w", err)
	}
	return sshKey, nil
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

// keyLayouts maps each SSH key type supported by setup to its candidate
// layouts in preference order (putting ML-DSA in the slot when the YubiKey
// supports it, and falling back to storing it in piv-data).
var keyLayouts = map[string][]keyLayout{
	ssh.KeyAlgoMLDSA87P384: {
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
// the stored half of a hybrid key).
func makeKey(yk *piv.YubiKey, managementKey []byte, slot piv.Slot, keyType string) (ssh.PublicKey, error) {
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
	// key exists, and because YubiKey 4 cannot safely modify earlier objects
	// after writing a large hybrid certificate.
	cert, err := newUnsignedCertificate(pub, extensions...)
	if err != nil {
		return nil, err
	}
	if err := yk.SetCertificate(managementKey, slot, cert); err != nil {
		return nil, fmt.Errorf("Failed to store certificate: %w", err)
	}
	return sshKey, nil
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

// newCertificate creates a certificate holding pub, signed by a throwaway key,
// so the agent can read the slot's public key from the YubiKey.
func newCertificate(pub crypto.PublicKey) (*x509.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("Failed to generate parent key: %w", err)
	}
	parent := &x509.Certificate{
		Subject: pkix.Name{
			Organization:       []string{"yubikey-agent"},
			OrganizationalUnit: []string{Version},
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

func randomSerialNumber() *big.Int {
	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		log.Fatalln("Failed to generate serial number:", err)
	}
	return serialNumber
}

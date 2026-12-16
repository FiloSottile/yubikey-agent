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
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"runtime/debug"
	"time"

	"filippo.io/yubikey-agent/internal/piv"
	"golang.org/x/crypto/ssh"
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

// setupYK implements "yubikey-agent -setup": it connects to the YubiKey,
// optionally resets it, and runs runSetup. Returned errors are formatted for
// direct display to the user and may span multiple lines.
func setupYK(client *piv.Client, reset bool, in io.Reader, out io.Writer, readPIN func() ([]byte, error)) error {
	yk, err := openYK(client, piv.Exclusive)
	if err != nil {
		return fmt.Errorf("Failed to connect to the YubiKey: %w", err)
	}
	defer yk.Close()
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

// runSetup initializes an unconfigured YubiKey with a new management key,
// PIN/PUK (read twice via readPIN), and SSH key, writing instructions and the
// resulting public key to out. Returned errors are formatted for direct display
// to the user and may span multiple lines.
func runSetup(yk *piv.YubiKey, out io.Writer, readPIN func() ([]byte, error)) error {
	if _, err := yk.Certificate(piv.SlotAuthentication); err == nil {
		return errors.New("‼️  This YubiKey looks already setup\n\n" + wipeAdvice)
	} else if !errors.Is(err, piv.ErrNotFound) {
		return fmt.Errorf("Failed to access authentication slot: %w", err)
	}
	if hasKey, _ := slotHasKey(yk, piv.SlotAuthentication); hasKey {
		return errors.New("‼️  This YubiKey already has a key in slot 9a, with no certificate\n" +
			"\n" +
			"yubikey-agent can't use that key, and setup would replace it.\n" +
			"\n" + wipeAdvice)
	}

	fmt.Fprintln(out, "🔐 The PIN is up to 8 numbers, letters, or symbols. Not just numbers!")
	fmt.Fprintln(out, "❌ The key will be lost if the PIN and PUK are locked after 3 incorrect tries.")
	fmt.Fprintln(out, "")
	fmt.Fprint(out, "Choose a new PIN/PUK: ")
	pin, err := readPIN()
	fmt.Fprint(out, "\n")
	if err != nil {
		return fmt.Errorf("Failed to read PIN: %w", err)
	}
	if len(pin) < 6 || len(pin) > 8 {
		return errors.New("The PIN needs to be 6-8 characters.")
	}
	fmt.Fprint(out, "Repeat PIN/PUK: ")
	repeat, err := readPIN()
	fmt.Fprint(out, "\n")
	if err != nil {
		return fmt.Errorf("Failed to read PIN: %w", err)
	} else if !bytes.Equal(repeat, pin) {
		return errors.New("PINs don't match!")
	}

	fmt.Fprintln(out, "")
	fmt.Fprintln(out, "🧪 Reticulating splines...")

	key := make([]byte, 24)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	// Mark the management key as PIN-protected for YubiKey Manager before
	// rotating it: if 0x5FFF00 holds unexpected data and fails, we haven't yet
	// replaced the management key with an unstored random value.
	if _, err := yk.ManagementKeyStored(); err != nil {
		return fmt.Errorf("Failed to read the YubiKey Manager data: %w", err)
	}
	if err := yk.SetManagementKeyStored(piv.DefaultManagementKey); err != nil {
		return errDefault("Management Key")
	}
	if err := yk.SetManagementKey(piv.DefaultManagementKey, key); err != nil {
		return errDefault("Management Key")
	}
	if err := yk.SetMetadata(key, &piv.Metadata{
		ManagementKey: &key,
	}); err != nil {
		return fmt.Errorf("Failed to store the Management Key on the device: %w", err)
	}
	if err := yk.SetPIN(piv.DefaultPIN, string(pin)); err != nil {
		return errDefault("PIN")
	}
	if err := yk.SetPUK(piv.DefaultPUK, string(pin)); err != nil {
		return errDefault("PUK")
	}

	pub, err := yk.GenerateKey(key, piv.SlotAuthentication, piv.Key{
		Algorithm:   piv.AlgorithmEC256,
		PINPolicy:   piv.PINPolicyOnce,
		TouchPolicy: piv.TouchPolicyAlways,
	})
	if err != nil {
		return fmt.Errorf("Failed to generate key: %w", err)
	}

	cert, err := newCertificate(pub)
	if err != nil {
		return err
	}
	if err := yk.SetCertificate(key, piv.SlotAuthentication, cert); err != nil {
		return fmt.Errorf("Failed to store certificate: %w", err)
	}

	sshKey, err := ssh.NewPublicKey(pub)
	if err != nil {
		return fmt.Errorf("Failed to generate public key: %w", err)
	}

	fmt.Fprintln(out, "")
	fmt.Fprintln(out, "✅ Done! This YubiKey is secured and ready to go.")
	fmt.Fprintln(out, "🤏 When the YubiKey blinks, touch it to authorize the login.")
	fmt.Fprintln(out, "")
	fmt.Fprintln(out, "🔑 Here's your new shiny SSH public key:")
	out.Write(ssh.MarshalAuthorizedKey(sshKey))
	fmt.Fprintln(out, "")
	fmt.Fprintln(out, "Next steps: ensure yubikey-agent is running via launchd/systemd/...,")
	fmt.Fprintln(out, `set the SSH_AUTH_SOCK environment variable, and test with "ssh-add -L"`)
	fmt.Fprintln(out, "")
	fmt.Fprintln(out, "💭 Remember: everything breaks, have a backup plan for when this YubiKey does.")
	return nil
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

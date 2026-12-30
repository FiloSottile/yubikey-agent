// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package pivhybrid implements c2sp.org/piv-hybrid, storing a hybrid key in a
// single PIV slot. One component (the slot key) is generated and used on the
// token; the other component's private key (the stored key) lives in a
// c2sp.org/piv-data entry, and its public key is embedded in the slot's
// certificate.
//
// It also implements the subset of c2sp.org/piv-data needed by piv-hybrid:
// named entries in a slot's data object, optionally sealed under a
// PIN-protected key.
package pivhybrid

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"

	"filippo.io/yubikey-agent/internal/piv"
)

const entryName = "c2sp.org/piv-hybrid"

var extensionOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 64829, 3, 1}

// Extension returns the critical X.509 extension carrying the stored public key.
func Extension(stored crypto.PublicKey) (pkix.Extension, error) {
	switch stored := stored.(type) {
	case *mldsa.PublicKey, ed25519.PublicKey:
	case *ecdsa.PublicKey:
		if stored.Curve != elliptic.P384() {
			return pkix.Extension{}, fmt.Errorf("pivhybrid: unsupported stored key curve %s", stored.Curve.Params().Name)
		}
	default:
		return pkix.Extension{}, fmt.Errorf("pivhybrid: unsupported stored key type %T", stored)
	}
	spki, err := x509.MarshalPKIXPublicKey(stored)
	if err != nil {
		return pkix.Extension{}, fmt.Errorf("pivhybrid: %w", err)
	}
	return pkix.Extension{Id: extensionOID, Critical: true, Value: spki}, nil
}

// StoredPublicKey extracts the stored public key from cert, or returns
// (nil, nil) if cert is not a hybrid key certificate.
func StoredPublicKey(cert *x509.Certificate) (crypto.PublicKey, error) {
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(extensionOID) {
			continue
		}
		if !ext.Critical {
			return nil, errors.New("pivhybrid: the certificate extension is not critical")
		}
		stored, err := x509.ParsePKIXPublicKey(ext.Value)
		if err != nil {
			return nil, fmt.Errorf("pivhybrid: invalid certificate extension: %w", err)
		}
		switch stored := stored.(type) {
		case *mldsa.PublicKey, ed25519.PublicKey:
			return stored, nil
		case *ecdsa.PublicKey:
			if stored.Curve == elliptic.P384() {
				return stored, nil
			}
		}
		return nil, fmt.Errorf("pivhybrid: unsupported stored key type %T", stored)
	}
	return nil, nil
}

func sealed(policy piv.PINPolicy) bool {
	return policy != piv.PINPolicyNever
}

// SetStoredKey writes key as the stored private key for the hybrid key in slot,
// bound to slotKey. Unless policy is PINPolicyNever, the entry is sealed and
// requires PIN verification. Callers should write the slot certificate after
// SetStoredKey succeeds.
func SetStoredKey(yk *piv.YubiKey, managementKey []byte, slot piv.Slot, slotKey crypto.PublicKey, policy piv.PINPolicy, key crypto.PrivateKey) error {
	switch key := key.(type) {
	case *mldsa.PrivateKey, ed25519.PrivateKey:
	case *ecdsa.PrivateKey:
		if key.Curve != elliptic.P384() {
			return fmt.Errorf("pivhybrid: unsupported stored key curve %s", key.Curve.Params().Name)
		}
	default:
		return fmt.Errorf("pivhybrid: unsupported stored key type %T", key)
	}
	// For ML-DSA and Ed25519, MarshalPKCS8PrivateKey emits a OneAsymmetricKey v1
	// seed with no attributes, matching the piv-hybrid specification. For ECDSA,
	// which has no seed form, the v1 private key is an RFC 5915 ECPrivateKey.
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return fmt.Errorf("pivhybrid: %w", err)
	}
	return writeEntry(yk, managementKey, slot, slotKey, entryName, der, sealed(policy))
}

// StoredKey reads and returns the stored private key for the hybrid key in
// slot, checking that its sealing matches policy and its public key matches
// cert. Unless policy is PINPolicyNever, the PIN must be verified.
func StoredKey(yk *piv.YubiKey, slot piv.Slot, cert *x509.Certificate, policy piv.PINPolicy) (crypto.PrivateKey, error) {
	want, err := StoredPublicKey(cert)
	if err != nil {
		return nil, err
	}
	if want == nil {
		return nil, errors.New("pivhybrid: not the certificate of a hybrid key")
	}
	der, isSealed, err := readEntry(yk, slot, cert.PublicKey, entryName)
	if err != nil {
		return nil, fmt.Errorf("pivhybrid: reading the stored key: %w", err)
	}
	if isSealed != sealed(policy) {
		return nil, errors.New("pivhybrid: the stored key is not protected as the PIN policy of the slot requires")
	}
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("pivhybrid: invalid stored key: %w", err)
	}
	var public crypto.PublicKey
	switch key := key.(type) {
	case *mldsa.PrivateKey:
		public = key.PublicKey()
	case ed25519.PrivateKey:
		public = key.Public()
	case *ecdsa.PrivateKey:
		public = key.Public()
	default:
		return nil, fmt.Errorf("pivhybrid: unsupported stored key type %T", key)
	}
	// Reject non-canonical encodings (e.g. expanded ML-DSA keys or extra attributes).
	if canonical, err := x509.MarshalPKCS8PrivateKey(key); err != nil || !bytes.Equal(canonical, der) {
		return nil, errors.New("pivhybrid: invalid stored key encoding")
	}
	if !public.(interface{ Equal(crypto.PublicKey) bool }).Equal(want) {
		return nil, errors.New("pivhybrid: the stored key doesn't match the certificate")
	}
	return key, nil
}

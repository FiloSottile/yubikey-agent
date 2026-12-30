// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha512"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"

	"filippo.io/yubikey-agent/internal/piv"
	"filippo.io/yubikey-agent/internal/pivhybrid"
	"filippo.io/yubikey-agent/internal/ssh"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/cryptobyte/asn1"
)

// Composite signature labels from draft-ietf-sshm-composite-sigs, used both
// in the message representative M' and as the ML-DSA signing context.
const (
	labelMLDSA44Ed25519 = "COMPSIG-MLDSA44-Ed25519-SHA512"
	labelMLDSA87P384    = "COMPSIG-MLDSA87-ECDSA-P384-SHA512"
)

// compositePublicKey combines slotKey and stored into an SSH composite public
// key (ssh-mldsa87-p384 or ssh-mldsa44-ed25519). Either component may live in
// the slot.
func compositePublicKey(slotKey, stored crypto.PublicKey) (ssh.PublicKey, error) {
	unsupported := fmt.Errorf("unsupported hybrid key: %T in the slot and %T stored", slotKey, stored)
	traditional := slotKey
	pq, ok := stored.(*mldsa.PublicKey)
	if !ok {
		traditional = stored
		if pq, ok = slotKey.(*mldsa.PublicKey); !ok {
			return nil, unsupported
		}
	}
	var algo string
	key := pq.Bytes()
	switch traditional := traditional.(type) {
	case *ecdsa.PublicKey:
		if traditional.Curve != elliptic.P384() || pq.Parameters() != mldsa.MLDSA87() {
			return nil, fmt.Errorf("unsupported hybrid key: %s and %s", traditional.Curve.Params().Name, pq.Parameters())
		}
		q, err := traditional.Bytes()
		if err != nil {
			return nil, err
		}
		algo = ssh.KeyAlgoMLDSA87P384
		key = append(key, ssh.Marshal(struct{ Q []byte }{q})...)
	case ed25519.PublicKey:
		if pq.Parameters() != mldsa.MLDSA44() {
			return nil, fmt.Errorf("unsupported hybrid key: Ed25519 and %s", pq.Parameters())
		}
		algo = ssh.KeyAlgoMLDSA44Ed25519
		key = append(key, traditional...)
	default:
		return nil, unsupported
	}
	return ssh.ParsePublicKey(ssh.Marshal(struct {
		Algo string
		Key  []byte
	}{algo, key}))
}

// compositeMessage builds the message representative M' (with empty context)
// signed by both halves of a composite key.
func compositeMessage(label string, message []byte) []byte {
	h := sha512.Sum512(message)
	m := []byte("CompositeAlgorithmSignatures2025" + label)
	m = append(m, 0) // context length
	return append(m, h[:]...)
}

// hybridSigner signs with a hybrid key: the slot key signs on the YubiKey and
// the stored key signs in software.
type hybridSigner struct {
	yk     *piv.YubiKey
	slot   piv.Slot
	cert   *x509.Certificate
	policy piv.PINPolicy
	public ssh.PublicKey
	priv   crypto.Signer // slot key
}

var _ ssh.AlgorithmSigner = &hybridSigner{}

func (s *hybridSigner) PublicKey() ssh.PublicKey { return s.public }

func (s *hybridSigner) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	return s.SignWithAlgorithm(rand, data, "")
}

// SignWithAlgorithm produces a composite signature. Must be called inside a
// transaction, with the PIN already verified if the slot requires it.
func (s *hybridSigner) SignWithAlgorithm(rand io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	if algorithm != "" && algorithm != s.public.Type() {
		return nil, fmt.Errorf("unsupported signature algorithm %q for a key of type %s", algorithm, s.public.Type())
	}
	var label string
	switch s.public.Type() {
	case ssh.KeyAlgoMLDSA87P384:
		label = labelMLDSA87P384
	case ssh.KeyAlgoMLDSA44Ed25519:
		label = labelMLDSA44Ed25519
	default:
		return nil, fmt.Errorf("unsupported hybrid key type %s", s.public.Type())
	}
	message := compositeMessage(label, data)

	// Sign on the YubiKey first: with PIN policy "always", the card requires
	// the signing APDU immediately after VERIFY PIN, so reading the stored key
	// first would fail.
	var pq, traditional []byte
	var err error
	switch s.priv.Public().(type) {
	case *mldsa.PublicKey:
		pq, err = s.priv.Sign(rand, message, &mldsa.Options{Context: label})
	case *ecdsa.PublicKey:
		h := sha512.Sum384(message)
		var der []byte
		if der, err = s.priv.Sign(rand, h[:], crypto.SHA384); err != nil {
			break
		}
		r, sv := new(big.Int), new(big.Int)
		var inner cryptobyte.String
		in := cryptobyte.String(der)
		if !in.ReadASN1(&inner, asn1.SEQUENCE) || !in.Empty() ||
			!inner.ReadASN1Integer(r) || !inner.ReadASN1Integer(sv) || !inner.Empty() {
			return nil, errors.New("the YubiKey returned an invalid ECDSA signature")
		}
		traditional = ssh.Marshal(struct{ R, S *big.Int }{r, sv})
	case ed25519.PublicKey:
		traditional, err = s.priv.Sign(rand, message, crypto.Hash(0))
	default:
		return nil, fmt.Errorf("unsupported key type %T in the slot", s.priv.Public())
	}
	if err != nil {
		return nil, err
	}

	// Read the stored key fresh for every signature rather than caching it.
	stored, err := pivhybrid.StoredKey(s.yk, s.slot, s.cert, s.policy)
	if err != nil {
		return nil, err
	}
	switch stored := stored.(type) {
	case *mldsa.PrivateKey:
		if pq != nil {
			return nil, errors.New("both keys of the hybrid are ML-DSA keys")
		}
		pq, err = stored.Sign(nil, message, &mldsa.Options{Context: label})
		if err != nil {
			return nil, err
		}
	case ed25519.PrivateKey:
		if traditional != nil {
			return nil, errors.New("neither key of the hybrid is an ML-DSA key")
		}
		traditional = ed25519.Sign(stored, message)
	case *ecdsa.PrivateKey:
		if traditional != nil {
			return nil, errors.New("neither key of the hybrid is an ML-DSA key")
		}
		h := sha512.Sum384(message)
		r, sv, err := ecdsa.Sign(rand, stored, h[:])
		if err != nil {
			return nil, err
		}
		traditional = ssh.Marshal(struct{ R, S *big.Int }{r, sv})
	default:
		return nil, fmt.Errorf("unsupported stored key type %T", stored)
	}
	return &ssh.Signature{Format: s.public.Type(), Blob: append(pq, traditional...)}, nil
}

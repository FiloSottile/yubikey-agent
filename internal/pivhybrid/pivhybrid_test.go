// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package pivhybrid

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"

	"filippo.io/yubikey-agent/internal/fakeyk"
	"filippo.io/yubikey-agent/internal/piv"
)

type testCard struct {
	yk     *piv.YubiKey
	pin    string
	mk     []byte
	fips57 bool
	reopen func()
}

func (c *testCard) approve(t *testing.T) {
	t.Helper()
	if !c.fips57 {
		return
	}
	// FIPS 5.7 gates key generation and Iris reads on all three changes.
	c.pin = "testtest"
	c.mk = bytes.Repeat([]byte{0x42}, 24)
	if err := c.yk.SetPIN(piv.DefaultPIN, c.pin); err != nil {
		t.Fatal(err)
	}
	if err := c.yk.SetPUK(piv.DefaultPUK, "testtest"); err != nil {
		t.Fatal(err)
	}
	if err := c.yk.SetManagementKey(piv.DefaultManagementKey, c.mk); err != nil {
		t.Fatal(err)
	}
}

// eachFirmware runs test against a fresh fake YubiKey for each supported
// firmware. reopen reconnects with a card reset, clearing PIN verification.
func eachFirmware(t *testing.T, test func(t *testing.T, c *testCard)) {
	for _, fw := range fakeyk.Firmwares() {
		t.Run(fw.String(), func(t *testing.T) {
			client := piv.Client{Backend: fakeyk.NewBackend(fakeyk.NewTest(t, fw, 12345678))}
			readers, err := client.Cards()
			if err != nil || len(readers) != 1 {
				t.Fatalf("Cards() = %v, %v, want one reader", readers, err)
			}
			v := fw.Version()
			c := &testCard{
				pin:    piv.DefaultPIN,
				mk:     piv.DefaultManagementKey,
				fips57: fw.FIPS() && v.Major == 5 && v.Minor >= 7,
			}
			c.reopen = func() {
				t.Helper()
				if c.yk != nil {
					if err := c.yk.CloseWith(piv.ResetCard); err != nil {
						t.Fatal(err)
					}
				}
				yk, err := client.Open(readers[0])
				if err != nil {
					t.Fatal(err)
				}
				c.yk = yk
			}
			c.reopen()
			t.Cleanup(func() { c.yk.Close() })
			c.approve(t)
			test(t, c)
		})
	}
}

func slot(t *testing.T, key uint32) piv.Slot {
	t.Helper()
	s, ok := piv.RetiredKeyManagementSlot(key)
	if !ok {
		t.Fatalf("%#02x is not a retired slot", key)
	}
	return s
}

func generate(t *testing.T, c *testCard, s piv.Slot) crypto.PublicKey {
	t.Helper()
	pub, err := c.yk.GenerateKey(c.mk, s, piv.Key{
		Algorithm:   piv.AlgorithmEC384,
		PINPolicy:   piv.PINPolicyOnce,
		TouchPolicy: piv.TouchPolicyAlways,
	})
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func verify(t *testing.T, c *testCard) {
	t.Helper()
	if err := c.yk.VerifyPIN(c.pin); err != nil {
		t.Fatal(err)
	}
}

// certify writes a certificate for slotKey (with the hybrid extension if stored
// is non-nil) and returns it as read back from the slot.
func certify(t *testing.T, c *testCard, s piv.Slot, slotKey, stored crypto.PublicKey) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{Organization: []string{"test"}},
	}
	if stored != nil {
		ext, err := Extension(stored)
		if err != nil {
			t.Fatal(err)
		}
		template.ExtraExtensions = []pkix.Extension{ext}
	}
	return certifyWith(t, c, s, slotKey, template)
}

func certifyWith(t *testing.T, c *testCard, s piv.Slot, slotKey crypto.PublicKey, template *x509.Certificate) *x509.Certificate {
	t.Helper()
	// Readers do not verify certificate signatures, so any issuer key works.
	issuer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, slotKey, issuer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.yk.SetCertificate(c.mk, s, cert); err != nil {
		t.Fatal(err)
	}
	cert, err = c.yk.Certificate(s)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func mldsaKey(t *testing.T, params mldsa.Parameters) *mldsa.PrivateKey {
	t.Helper()
	key, err := mldsa.GenerateKey(params)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestHybrid(t *testing.T) {
	eachFirmware(t, func(t *testing.T, c *testCard) {
		s := slot(t, 0x82)
		slotKey := generate(t, c, s)
		key := mldsaKey(t, mldsa.MLDSA87())
		if err := SetStoredKey(c.yk, c.mk, s, slotKey, piv.PINPolicyOnce, key); !errors.Is(err, piv.ErrSecurityStatus) {
			t.Errorf("SetStoredKey without the PIN: %v, want ErrSecurityStatus", err)
		}
		verify(t, c)
		if err := SetStoredKey(c.yk, c.mk, s, slotKey, piv.PINPolicyOnce, key); err != nil {
			t.Fatal(err)
		}
		cert := certify(t, c, s, slotKey, key.PublicKey())
		if len(cert.UnhandledCriticalExtensions) != 1 {
			t.Errorf("the certificate has %d critical extensions that crypto/x509 doesn't know, want 1", len(cert.UnhandledCriticalExtensions))
		}

		c.reopen()
		cert, err := c.yk.Certificate(s)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := StoredPublicKey(cert); err != nil || !key.PublicKey().Equal(got) {
			t.Errorf("StoredPublicKey = %v, %v, want the public key of the stored key", got, err)
		}
		if got, err := StoredKey(c.yk, s, cert, piv.PINPolicyOnce); !errors.Is(err, piv.ErrSecurityStatus) {
			t.Errorf("StoredKey without the PIN = %v, %v, want ErrSecurityStatus", got, err)
		}
		verify(t, c)
		got, err := StoredKey(c.yk, s, cert, piv.PINPolicyOnce)
		if err != nil || !key.Equal(got) {
			t.Fatalf("StoredKey = %v, %v, want the stored key", got, err)
		}

		// Verify the raw entry is the sealed PKCS #8 seed.
		want, _ := hex.DecodeString("3034020100300b060960864801650304031304228020")
		want = append(want, key.Bytes()...)
		if der, sealed, err := readEntry(c.yk, s, slotKey, "c2sp.org/piv-hybrid"); err != nil || !sealed || !bytes.Equal(der, want) {
			t.Errorf("the entry is %x, sealed %v, %v, want %x, sealed", der, sealed, err, want)
		}

		// Sealing must match the slot's PIN policy.
		if _, err := StoredKey(c.yk, s, cert, piv.PINPolicyNever); err == nil {
			t.Error("StoredKey returned a sealed key for a slot with PIN policy never")
		}
		if got, err := StoredKey(c.yk, s, cert, piv.PINPolicyAlways); err != nil || !key.Equal(got) {
			t.Errorf("StoredKey with PIN policy always = %v, %v", got, err)
		}
	})
}

func TestPlaintext(t *testing.T) {
	eachFirmware(t, func(t *testing.T, c *testCard) {
		s := slot(t, 0x82)
		slotKey, err := c.yk.GenerateKey(c.mk, s, piv.Key{
			Algorithm:   piv.AlgorithmEC384,
			PINPolicy:   piv.PINPolicyNever,
			TouchPolicy: piv.TouchPolicyAlways,
		})
		if c.fips57 {
			if err == nil {
				t.Error("GenerateKey accepted PINPolicyNever on FIPS 5.7")
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		key := mldsaKey(t, mldsa.MLDSA87())
		if err := SetStoredKey(c.yk, c.mk, s, slotKey, piv.PINPolicyNever, key); err != nil {
			t.Fatal(err)
		}
		certify(t, c, s, slotKey, key.PublicKey())

		c.reopen()
		cert, err := c.yk.Certificate(s)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := StoredKey(c.yk, s, cert, piv.PINPolicyNever); err != nil || !key.Equal(got) {
			t.Errorf("StoredKey without the PIN = %v, %v, want the stored key", got, err)
		}
		if _, sealed, err := readEntry(c.yk, s, slotKey, "c2sp.org/piv-hybrid"); err != nil || sealed {
			t.Errorf("the entry is sealed: %v, %v", sealed, err)
		}
		verify(t, c)
		if _, err := StoredKey(c.yk, s, cert, piv.PINPolicyOnce); err == nil {
			t.Error("StoredKey returned a plaintext key for a slot with PIN policy once")
		}
	})
}

func TestStoredKeyTypes(t *testing.T) {
	eachFirmware(t, func(t *testing.T, c *testCard) {
		verify(t, c)
		_, ed, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		type key interface {
			Public() crypto.PublicKey
			Equal(crypto.PrivateKey) bool
		}
		for i, key := range []key{mldsaKey(t, mldsa.MLDSA44()), mldsaKey(t, mldsa.MLDSA65()), mldsaKey(t, mldsa.MLDSA87()), ed} {
			s := slot(t, 0x82+uint32(i))
			slotKey := generate(t, c, s)
			if err := SetStoredKey(c.yk, c.mk, s, slotKey, piv.PINPolicyOnce, key); err != nil {
				t.Fatalf("%T: %v", key, err)
			}
			cert := certify(t, c, s, slotKey, key.Public())
			if got, err := StoredKey(c.yk, s, cert, piv.PINPolicyOnce); err != nil || !key.Equal(got) {
				t.Errorf("StoredKey = %v, %v, want the %T", got, err, key)
			}
		}

		s := slot(t, 0x90)
		slotKey := generate(t, c, s)
		p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if err := SetStoredKey(c.yk, c.mk, s, slotKey, piv.PINPolicyOnce, p256); err == nil {
			t.Error("SetStoredKey stored a P-256 key")
		}
		if _, err := Extension(p256.Public()); err == nil {
			t.Error("Extension worked for a P-256 key")
		}
	})
}

func TestMLDSASlotKey(t *testing.T) {
	eachFirmware(t, func(t *testing.T, c *testCard) {
		s := slot(t, 0x82)
		slotKey, err := c.yk.GenerateKey(c.mk, s, piv.Key{
			Algorithm:   piv.AlgorithmMLDSA44,
			PINPolicy:   piv.PINPolicyOnce,
			TouchPolicy: piv.TouchPolicyAlways,
		})
		if errors.Is(err, errors.ErrUnsupported) {
			t.Skip("no ML-DSA on this firmware")
		}
		if err != nil {
			t.Fatal(err)
		}
		_, stored, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		verify(t, c)
		if err := SetStoredKey(c.yk, c.mk, s, slotKey, piv.PINPolicyOnce, stored); err != nil {
			t.Fatal(err)
		}
		cert := certify(t, c, s, slotKey, stored.Public())
		if got, err := StoredPublicKey(cert); err != nil || !stored.Public().(ed25519.PublicKey).Equal(got) {
			t.Errorf("StoredPublicKey = %v, %v, want the Ed25519 key", got, err)
		}

		c.reopen()
		if _, err := StoredKey(c.yk, s, cert, piv.PINPolicyOnce); !errors.Is(err, piv.ErrSecurityStatus) {
			t.Errorf("without the PIN, StoredKey: %v, want ErrSecurityStatus", err)
		}
		verify(t, c)
		if got, err := StoredKey(c.yk, s, cert, piv.PINPolicyOnce); err != nil || !stored.Equal(got) {
			t.Errorf("StoredKey: %v, want the Ed25519 key", err)
		}

		// The stored key must be bound to the ML-DSA slot key.
		other := slot(t, 0x83)
		otherKey := generate(t, c, other)
		data, err := c.yk.Object(0x5fa182)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.yk.SetObject(c.mk, 0x5fa183, data); err != nil {
			t.Fatal(err)
		}
		otherCert := certify(t, c, other, otherKey, stored.Public())
		if _, err := StoredKey(c.yk, other, otherCert, piv.PINPolicyOnce); !errors.Is(err, ErrNotFound) {
			t.Errorf("StoredKey of a slot with the object of another slot: %v, want ErrNotFound", err)
		}
	})
}

func TestMismatch(t *testing.T) {
	eachFirmware(t, func(t *testing.T, c *testCard) {
		verify(t, c)
		s := slot(t, 0x82)
		slotKey := generate(t, c, s)
		key := mldsaKey(t, mldsa.MLDSA87())
		other := mldsaKey(t, mldsa.MLDSA87())

		// Non-hybrid certificate (no extension).
		cert := certify(t, c, s, slotKey, nil)
		if got, err := StoredPublicKey(cert); err != nil || got != nil {
			t.Errorf("for a certificate with no extension, StoredPublicKey = %v, %v, want nil", got, err)
		}
		if _, err := StoredKey(c.yk, s, cert, piv.PINPolicyOnce); err == nil {
			t.Error("StoredKey worked for a certificate with no extension")
		}

		// Hybrid certificate with no stored key.
		cert = certify(t, c, s, slotKey, key.PublicKey())
		if got, err := StoredKey(c.yk, s, cert, piv.PINPolicyOnce); !errors.Is(err, ErrNotFound) {
			t.Errorf("StoredKey with no entry = %v, %v, want ErrNotFound", got, err)
		}

		// Stored key doesn't match the certificate.
		if err := SetStoredKey(c.yk, c.mk, s, slotKey, piv.PINPolicyOnce, other); err != nil {
			t.Fatal(err)
		}
		if _, err := StoredKey(c.yk, s, cert, piv.PINPolicyOnce); err == nil {
			t.Error("StoredKey returned a key that is not in the certificate")
		}
		if err := SetStoredKey(c.yk, c.mk, s, slotKey, piv.PINPolicyOnce, key); err != nil {
			t.Fatal(err)
		}
		if got, err := StoredKey(c.yk, s, cert, piv.PINPolicyOnce); err != nil || !key.Equal(got) {
			t.Fatalf("StoredKey = %v, %v, want the stored key", got, err)
		}

		// Slot key rotated after the stored key was written.
		slotKey2 := generate(t, c, s)
		cert = certify(t, c, s, slotKey2, key.PublicKey())
		if got, err := StoredKey(c.yk, s, cert, piv.PINPolicyOnce); !errors.Is(err, ErrNotFound) {
			t.Errorf("StoredKey after the slot key changed = %v, %v, want ErrNotFound", got, err)
		}

		// Malformed or non-critical extensions.
		ext, err := Extension(key.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		for what, ext := range map[string]pkix.Extension{
			"an extension that is not critical": {Id: ext.Id, Value: ext.Value},
			"an extension that is not a key":    {Id: ext.Id, Critical: true, Value: []byte{0x30, 0x00}},
			"an extension with trailing data":   {Id: ext.Id, Critical: true, Value: append(bytes.Clone(ext.Value), 0)},
		} {
			cert := certifyWith(t, c, s, slotKey2, &x509.Certificate{
				SerialNumber:    big.NewInt(1),
				Subject:         pkix.Name{Organization: []string{"test"}},
				ExtraExtensions: []pkix.Extension{ext},
			})
			if got, err := StoredPublicKey(cert); err == nil {
				t.Errorf("for a certificate with %s, StoredPublicKey = %v", what, got)
			}
			if _, err := StoredKey(c.yk, s, cert, piv.PINPolicyOnce); err == nil {
				t.Errorf("for a certificate with %s, StoredKey worked", what)
			}
		}
	})
}

func TestEncoding(t *testing.T) {
	eachFirmware(t, func(t *testing.T, c *testCard) {
		verify(t, c)
		s := slot(t, 0x82)
		slotKey := generate(t, c, s)
		key := mldsaKey(t, mldsa.MLDSA87())
		cert := certify(t, c, s, slotKey, key.PublicKey())
		good, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		// Same key with an empty attributes field appended.
		attributes := append(bytes.Clone(good), 0xa0, 0x00)
		attributes[1] += 2
		for what, der := range map[string][]byte{
			"trailing data":       append(bytes.Clone(good), 0),
			"an attributes field": attributes,
			"a truncated key":     good[:len(good)-1],
			"something else":      []byte("not a key"),
		} {
			if err := writeEntry(c.yk, c.mk, s, slotKey, "c2sp.org/piv-hybrid", der, true); err != nil {
				t.Fatal(err)
			}
			if _, err := StoredKey(c.yk, s, cert, piv.PINPolicyOnce); err == nil {
				t.Errorf("StoredKey worked with %s", what)
			}
		}
		if err := writeEntry(c.yk, c.mk, s, slotKey, "c2sp.org/piv-hybrid", good, true); err != nil {
			t.Fatal(err)
		}
		if got, err := StoredKey(c.yk, s, cert, piv.PINPolicyOnce); err != nil || !key.Equal(got) {
			t.Errorf("StoredKey = %v, %v, want the stored key", got, err)
		}
	})
}

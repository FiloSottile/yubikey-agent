// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package pivhybrid

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"testing"

	"filippo.io/yubikey-agent/internal/fakeyk"
	"filippo.io/yubikey-agent/internal/piv"
)

const irisID = 0x5fc121

func binding(t *testing.T, pub crypto.PublicKey) []byte {
	t.Helper()
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(spki)
	return h[:]
}

func rawEntry(name string, typ byte, value []byte) []byte {
	out := append([]byte{byte(len(name))}, name...)
	out = append(out, typ, byte(len(value)>>8), byte(len(value)))
	return append(out, value...)
}

func rawObject(binding []byte, entries ...[]byte) []byte {
	out := append([]byte("c2sp.org/piv-data"), binding...)
	for _, e := range entries {
		out = append(out, e...)
	}
	return out
}

func readObject(t *testing.T, yk *piv.YubiKey, id uint32) []byte {
	t.Helper()
	data, err := yk.Object(id)
	if err != nil {
		t.Fatalf("reading object %06x: %v", id, err)
	}
	return data
}

func wantEntry(t *testing.T, yk *piv.YubiKey, s piv.Slot, pub crypto.PublicKey, name, want string, wantSealed bool) {
	t.Helper()
	got, sealed, err := readEntry(yk, s, pub, name)
	if err != nil || string(got) != want || sealed != wantSealed {
		t.Errorf("Entry(%v, %q) = %q, %v, %v, want %q, %v", s, name, got, sealed, err, want, wantSealed)
	}
}

func wantNoEntry(t *testing.T, yk *piv.YubiKey, s piv.Slot, pub crypto.PublicKey, name string) {
	t.Helper()
	if got, _, err := readEntry(yk, s, pub, name); !errors.Is(err, ErrNotFound) {
		t.Errorf("Entry(%v, %q) = %q, %v, want ErrNotFound", s, name, got, err)
	}
}

func TestEntryPlaintext(t *testing.T) {
	eachFirmware(t, func(t *testing.T, yk *piv.YubiKey, _ func() *piv.YubiKey) {
		s := slot(t, 0x82)
		pub := generate(t, yk, s, piv.PINPolicyOnce)
		wantNoEntry(t, yk, s, pub, "example.com/a")

		if err := writeEntry(yk, mk, s, pub, "example.com/a", []byte("first"), false); err != nil {
			t.Fatal(err)
		}
		want := rawObject(binding(t, pub), rawEntry("example.com/a", 0, []byte("first")))
		if got := readObject(t, yk, 0x5fa182); !bytes.Equal(got, want) {
			t.Errorf("the object is\n%x, want\n%x", got, want)
		}
		wantEntry(t, yk, s, pub, "example.com/a", "first", false)
		wantNoEntry(t, yk, s, pub, "example.com/b")

		if err := writeEntry(yk, mk, s, pub, "example.com/b", []byte("second"), false); err != nil {
			t.Fatal(err)
		}
		if err := writeEntry(yk, mk, s, pub, "example.com/a", []byte("changed"), false); err != nil {
			t.Fatal(err)
		}
		wantEntry(t, yk, s, pub, "example.com/a", "changed", false)
		wantEntry(t, yk, s, pub, "example.com/b", "second", false)

		// Slots have independent data objects.
		s2 := slot(t, 0x95)
		pub2 := generate(t, yk, s2, piv.PINPolicyOnce)
		wantNoEntry(t, yk, s2, pub2, "example.com/a")
		if err := writeEntry(yk, mk, s2, pub2, "example.com/a", []byte("other slot"), false); err != nil {
			t.Fatal(err)
		}
		wantEntry(t, yk, s2, pub2, "example.com/a", "other slot", false)
		wantEntry(t, yk, s, pub, "example.com/a", "changed", false)
		readObject(t, yk, 0x5fa195)

		if err := writeEntry(yk, make([]byte, 24), s, pub, "example.com/a", []byte("x"), false); err == nil {
			t.Error("SetEntry worked with a wrong management key")
		}
		for _, name := range []string{"", "a b", "café", string(make([]byte, 256))} {
			if err := writeEntry(yk, mk, s, pub, name, []byte("x"), false); err == nil {
				t.Errorf("SetEntry worked with the name %q", name)
			}
		}
		if _, _, err := readEntry(yk, piv.Slot{Key: 0x9b}, pub, "example.com/a"); err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("Entry for a slot with no data object: %v", err)
		}
	})
}

func TestEntrySealed(t *testing.T) {
	eachFirmware(t, func(t *testing.T, yk *piv.YubiKey, _ func() *piv.YubiKey) {
		s := slot(t, 0x82)
		pub := generate(t, yk, s, piv.PINPolicyOnce)
		const name = "example.com/secret"
		if err := writeEntry(yk, mk, s, pub, name, []byte("secret"), true); !errors.Is(err, piv.ErrSecurityStatus) {
			t.Errorf("SetEntry of a sealed entry without the PIN: %v, want ErrSecurityStatus", err)
		}
		verify(t, yk)
		if _, err := yk.Object(irisID); !errors.Is(err, piv.ErrNotFound) {
			t.Fatalf("there is an Iris object after a failed SetEntry: %v", err)
		}
		if err := writeEntry(yk, mk, s, pub, name, []byte("secret"), true); err != nil {
			t.Fatal(err)
		}
		wantEntry(t, yk, s, pub, name, "secret", true)

		// Verify wire format and AES-GCM decryption directly.
		iris := readObject(t, yk, irisID)
		if len(iris) != 36 || !bytes.Equal(iris[:4], []byte{0xe1, 0x22, 0xc1, 0x20}) {
			t.Fatalf("the Iris object is %x", iris)
		}
		obj := readObject(t, yk, 0x5fa182)
		sealed := openByHand(t, iris[4:], obj, 0x5fa182, pub, name, "secret")

		// Subsequent sealed entries reuse the sealing key with fresh nonces.
		if err := writeEntry(yk, mk, s, pub, name, []byte("secret"), true); err != nil {
			t.Fatal(err)
		}
		if again := readObject(t, yk, 0x5fa182); bytes.Equal(again, obj) {
			t.Error("sealing the same value twice gives the same object")
		}
		s2 := slot(t, 0x83)
		pub2 := generate(t, yk, s2, piv.PINPolicyOnce)
		if err := writeEntry(yk, mk, s2, pub2, name, []byte("secret 2"), true); err != nil {
			t.Fatal(err)
		}
		if err := writeEntry(yk, mk, s, pub, "example.com/plain", []byte("plain"), false); err != nil {
			t.Fatal(err)
		}
		if got := readObject(t, yk, irisID); !bytes.Equal(got, iris) {
			t.Error("the sealing key changed")
		}
		wantEntry(t, yk, s, pub, name, "secret", true)
		wantEntry(t, yk, s2, pub2, name, "secret 2", true)
		openByHand(t, iris[4:], readObject(t, yk, 0x5fa183), 0x5fa183, pub2, name, "secret 2")

		// Moving or renaming a sealed entry must fail AEAD authentication.
		other := readObject(t, yk, 0x5fa183)
		moved := rawObject(binding(t, pub2), rawEntry(name, 1, sealed))
		if err := yk.SetObject(mk, 0x5fa183, moved); err != nil {
			t.Fatal(err)
		}
		if got, _, err := readEntry(yk, s2, pub2, name); err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("an entry sealed for another slot opens: %q, %v", got, err)
		}
		if err := yk.SetObject(mk, 0x5fa183, other); err != nil {
			t.Fatal(err)
		}
		renamed := rawObject(binding(t, pub), rawEntry("example.com/other", 1, sealed))
		if err := yk.SetObject(mk, 0x5fa182, renamed); err != nil {
			t.Fatal(err)
		}
		if got, _, err := readEntry(yk, s, pub, "example.com/other"); err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("an entry sealed under another name opens: %q, %v", got, err)
		}
		if err := yk.SetObject(mk, 0x5fa182, obj); err != nil {
			t.Fatal(err)
		}
		wantEntry(t, yk, s, pub, name, "secret", true)
	})
}

// openByHand independently parses and decrypts a single-entry sealed object
// and returns the raw sealed entry value.
func openByHand(t *testing.T, sealingKey, obj []byte, id uint32, pub crypto.PublicKey, name, want string) []byte {
	t.Helper()
	header := rawObject(binding(t, pub), rawEntry(name, 1, nil))
	header = header[:len(header)-2] // strip 2-byte value length
	if !bytes.HasPrefix(obj, header) {
		t.Fatalf("the object is\n%x, want it to start with\n%x", obj, header)
	}
	sealed := obj[len(header)+2:]
	if n := 12 + len(want) + 16; len(sealed) != n || int(obj[len(header)])<<8|int(obj[len(header)+1]) != n {
		t.Fatalf("the sealed value is %d bytes, want %d", len(sealed), n)
	}
	block, err := aes.NewCipher(sealingKey)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	ad := append([]byte{byte(id >> 16), byte(id >> 8), byte(id)}, binding(t, pub)...)
	ad = append(ad, name...)
	if got, err := aead.Open(nil, sealed[:12], sealed[12:], ad); err != nil || string(got) != want {
		t.Errorf("decrypting the entry of object %06x by hand: %q, %v", id, got, err)
	}
	return sealed
}

func TestSealedNeedsPIN(t *testing.T) {
	for _, fw := range fakeyk.Firmwares() {
		t.Run(fw.String(), func(t *testing.T) {
			client := piv.Client{Backend: fakeyk.NewBackend(fakeyk.NewTest(t, fw, 12345678))}
			readers, err := client.Cards()
			if err != nil || len(readers) != 1 {
				t.Fatalf("Cards() = %v, %v, want one reader", readers, err)
			}
			yk, err := client.Open(readers[0])
			if err != nil {
				t.Fatal(err)
			}
			s := slot(t, 0x82)
			pub := generate(t, yk, s, piv.PINPolicyOnce)
			verify(t, yk)
			if err := writeEntry(yk, mk, s, pub, "example.com/secret", []byte("secret"), true); err != nil {
				t.Fatal(err)
			}
			if err := writeEntry(yk, mk, s, pub, "example.com/plain", []byte("plain"), false); err != nil {
				t.Fatal(err)
			}
			// Reset the card to clear PIN verification.
			if err := yk.CloseWith(piv.ResetCard); err != nil {
				t.Fatal(err)
			}

			yk, err = client.Open(readers[0])
			if err != nil {
				t.Fatal(err)
			}
			defer yk.Close()
			wantEntry(t, yk, s, pub, "example.com/plain", "plain", false)
			if got, sealed, err := readEntry(yk, s, pub, "example.com/secret"); !errors.Is(err, piv.ErrSecurityStatus) || !sealed {
				t.Errorf("without the PIN, Entry = %q, %v, %v, want ErrSecurityStatus for a sealed entry", got, sealed, err)
			}
			verify(t, yk)
			wantEntry(t, yk, s, pub, "example.com/secret", "secret", true)
		})
	}
}

func TestOtherWriters(t *testing.T) {
	eachFirmware(t, func(t *testing.T, yk *piv.YubiKey, _ func() *piv.YubiKey) {
		s := slot(t, 0x82)
		pub := generate(t, yk, s, piv.PINPolicyOnce)
		verify(t, yk)

		// Iris object using long-form BER length and unknown fields (including
		// a two-byte tag).
		key := bytes.Repeat([]byte{0x42}, 32)
		fields := append([]byte{0xc2, 0x81, 0x80}, make([]byte, 0x80)...)
		fields = append(fields, 0xc1, 0x20)
		fields = append(fields, key...)
		fields = append(fields, 0xdf, 0x21, 0x01, 0xff)
		iris := append([]byte{0xe1, 0x81, byte(len(fields))}, fields...)
		if err := yk.SetObject(mk, irisID, iris); err != nil {
			t.Fatal(err)
		}

		// Data object containing entries from other applications, including a
		// reserved type.
		unknown := rawEntry("example.com/unknown", 0, []byte("keep me"))
		reserved := rawEntry("example.com/reserved", 7, []byte("and me"))
		if err := yk.SetObject(mk, 0x5fa182, rawObject(binding(t, pub), unknown, reserved)); err != nil {
			t.Fatal(err)
		}
		wantEntry(t, yk, s, pub, "example.com/unknown", "keep me", false)
		wantNoEntry(t, yk, s, pub, "example.com/reserved")
		if err := writeEntry(yk, mk, s, pub, "example.com/reserved", []byte("x"), false); err == nil {
			t.Error("SetEntry replaced an entry of a reserved type")
		}

		if err := writeEntry(yk, mk, s, pub, "example.com/secret", []byte("secret"), true); err != nil {
			t.Fatal(err)
		}
		if got := readObject(t, yk, irisID); !bytes.Equal(got, iris) {
			t.Error("SetEntry changed an Iris object that had a sealing key")
		}
		obj := readObject(t, yk, 0x5fa182)
		prefix := rawObject(binding(t, pub), unknown, reserved)
		if !bytes.HasPrefix(obj, prefix) {
			t.Errorf("SetEntry didn't keep the entries it doesn't know:\n%x", obj)
		}
		wantEntry(t, yk, s, pub, "example.com/secret", "secret", true)
		wantEntry(t, yk, s, pub, "example.com/unknown", "keep me", false)
	})
}

func TestSealingKeyAdded(t *testing.T) {
	eachFirmware(t, func(t *testing.T, yk *piv.YubiKey, _ func() *piv.YubiKey) {
		s := slot(t, 0x82)
		pub := generate(t, yk, s, piv.PINPolicyOnce)
		verify(t, yk)
		if err := yk.SetObject(mk, irisID, []byte{0xe1, 0x03, 0xc2, 0x01, 0x07}); err != nil {
			t.Fatal(err)
		}
		if err := writeEntry(yk, mk, s, pub, "example.com/secret", []byte("secret"), true); err != nil {
			t.Fatal(err)
		}
		iris := readObject(t, yk, irisID)
		if len(iris) != 39 || !bytes.Equal(iris[:7], []byte{0xe1, 0x25, 0xc2, 0x01, 0x07, 0xc1, 0x20}) {
			t.Errorf("the Iris object is %x", iris)
		}
		wantEntry(t, yk, s, pub, "example.com/secret", "secret", true)
	})
}

func TestUnusable(t *testing.T) {
	eachFirmware(t, func(t *testing.T, yk *piv.YubiKey, _ func() *piv.YubiKey) {
		s := slot(t, 0x82)
		pub := generate(t, yk, s, piv.PINPolicyOnce)
		verify(t, yk)
		b := binding(t, pub)
		good := rawEntry("example.com/a", 0, []byte("a"))

		// An object bound to another slot key is treated as absent and replaced on write.
		stale := rawObject(make([]byte, 32), good)
		if err := yk.SetObject(mk, 0x5fa182, stale); err != nil {
			t.Fatal(err)
		}
		wantNoEntry(t, yk, s, pub, "example.com/a")
		if err := writeEntry(yk, mk, s, pub, "example.com/b", []byte("b"), false); err != nil {
			t.Fatal(err)
		}
		wantEntry(t, yk, s, pub, "example.com/b", "b", false)
		wantNoEntry(t, yk, s, pub, "example.com/a")

		// Non-piv-data objects must never be overwritten.
		foreign := []byte("something else entirely, of some other tool")
		if err := yk.SetObject(mk, 0x5fa182, foreign); err != nil {
			t.Fatal(err)
		}
		wantNoEntry(t, yk, s, pub, "example.com/a")
		if err := writeEntry(yk, mk, s, pub, "example.com/a", []byte("a"), false); err == nil {
			t.Error("SetEntry replaced an object that is not piv-data")
		}
		if got := readObject(t, yk, 0x5fa182); !bytes.Equal(got, foreign) {
			t.Error("SetEntry changed an object that is not piv-data")
		}

		malformed := map[string][]byte{
			"two entries with one name":   rawObject(b, good, good),
			"no entries":                  rawObject(b),
			"a truncated binding":         rawObject(b[:31]),
			"a truncated entry":           rawObject(b, good[:len(good)-1]),
			"a truncated entry header":    rawObject(b, good, good[:3]),
			"an entry with an empty name": rawObject(b, rawEntry("", 0, []byte("a"))),
			"an entry name with a space":  rawObject(b, rawEntry("a b", 0, []byte("a"))),
			"trailing data":               append(rawObject(b, good), 0),
		}
		for what, data := range malformed {
			if err := yk.SetObject(mk, 0x5fa182, data); err != nil {
				t.Fatal(err)
			}
			if got, _, err := readEntry(yk, s, pub, "example.com/a"); err == nil || errors.Is(err, ErrNotFound) {
				t.Errorf("an object with %s: Entry = %q, %v, want an error", what, got, err)
			}
			if err := writeEntry(yk, mk, s, pub, "example.com/b", []byte("b"), false); err == nil {
				t.Errorf("an object with %s: SetEntry worked", what)
			}
			if got := readObject(t, yk, 0x5fa182); !bytes.Equal(got, data) {
				t.Errorf("an object with %s: SetEntry changed it", what)
			}
		}

		// Malformed or foreign Iris objects must not be modified.
		if err := yk.SetObject(mk, 0x5fa182, rawObject(b, good)); err != nil {
			t.Fatal(err)
		}
		k := make([]byte, 32)
		for what, iris := range map[string][]byte{
			"something else":         []byte("an iris image, maybe"),
			"a short key":            append([]byte{0xe1, 0x21, 0xc1, 0x1f}, k[:31]...),
			"two keys":               append(append([]byte{0xe1, 0x44, 0xc1, 0x20}, k...), append([]byte{0xc1, 0x20}, k...)...),
			"trailing data":          append(append([]byte{0xe1, 0x22, 0xc1, 0x20}, k...), 0),
			"a truncated field":      {0xe1, 0x03, 0xc2, 0x05, 0x00},
			"an indefinite length":   {0xe1, 0x80, 0x00, 0x00},
			"a truncated long tag":   {0xe1, 0x02, 0xdf, 0x81},
			"a wrong length of data": append([]byte{0xe1, 0x23, 0xc1, 0x20}, k...),
		} {
			if err := yk.SetObject(mk, irisID, iris); err != nil {
				t.Fatal(err)
			}
			if err := writeEntry(yk, mk, s, pub, "example.com/secret", []byte("secret"), true); err == nil {
				t.Errorf("an Iris object with %s: SetEntry of a sealed entry worked", what)
			}
			if got := readObject(t, yk, irisID); !bytes.Equal(got, iris) {
				t.Errorf("an Iris object with %s: SetEntry changed it", what)
			}
			wantNoEntry(t, yk, s, pub, "example.com/secret")
		}
		wantEntry(t, yk, s, pub, "example.com/a", "a", false)
	})
}

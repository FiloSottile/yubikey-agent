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
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"

	"filippo.io/yubikey-agent/internal/piv"
)

// ErrNotFound is returned when the slot has no stored key, including when an
// existing data object is bound to a different slot key.
var ErrNotFound = errors.New("pivhybrid: no stored key")

const (
	magic = "c2sp.org/piv-data"

	typePlaintext = 0x00
	typeSealed    = 0x01

	nonceSize = 12
)

type entry struct {
	name  string
	typ   byte
	value []byte
}

// object represents the piv-data object associated with a PIV slot.
type object struct {
	id      uint32
	binding []byte
	// entries is empty if the object does not exist or is bound to another key.
	entries []entry
	// foreign is true if the object exists but does not start with the piv-data magic.
	foreign bool
}

func read(yk *piv.YubiKey, slot piv.Slot, key crypto.PublicKey) (*object, error) {
	switch {
	case slot.Key == 0x9a, slot.Key == 0x9c, slot.Key == 0x9d, slot.Key == 0x9e:
	case slot.Key >= 0x82 && slot.Key <= 0x95:
	default:
		return nil, fmt.Errorf("pivhybrid: slot %v has no data object", slot)
	}
	spki, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return nil, fmt.Errorf("pivhybrid: %w", err)
	}
	binding := sha256.Sum256(spki)
	o := &object{id: 0x5fa100 | slot.Key, binding: binding[:]}
	data, err := yk.Object(o.id)
	if errors.Is(err, piv.ErrNotFound) {
		return o, nil
	}
	if err != nil {
		return nil, fmt.Errorf("pivhybrid: reading object %06x: %w", o.id, err)
	}
	if err := o.parse(data); err != nil {
		return nil, fmt.Errorf("pivhybrid: object %06x: %w", o.id, err)
	}
	return o, nil
}

func (o *object) parse(data []byte) error {
	data, ok := bytes.CutPrefix(data, []byte(magic))
	if !ok {
		o.foreign = true
		return nil
	}
	if len(data) < len(o.binding) {
		return errors.New("invalid object")
	}
	if !bytes.Equal(data[:len(o.binding)], o.binding) {
		return nil
	}
	data = data[len(o.binding):]
	var entries []entry
	for len(data) > 0 {
		n := int(data[0])
		if n == 0 || len(data) < 1+n+3 {
			return errors.New("invalid entry")
		}
		e := entry{name: string(data[1 : 1+n]), typ: data[1+n]}
		if !validName(e.name) {
			return errors.New("invalid entry name")
		}
		for _, other := range entries {
			if other.name == e.name {
				return fmt.Errorf("two entries are named %q", e.name)
			}
		}
		l := int(binary.BigEndian.Uint16(data[1+n+1:]))
		data = data[1+n+3:]
		if len(data) < l {
			return errors.New("invalid entry")
		}
		e.value, data = data[:l], data[l:]
		entries = append(entries, e)
	}
	if len(entries) == 0 {
		return errors.New("no entries")
	}
	o.entries = entries
	return nil
}

func validName(name string) bool {
	if len(name) == 0 || len(name) > 255 {
		return false
	}
	for _, c := range []byte(name) {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

func (o *object) encode() ([]byte, error) {
	out := append([]byte(magic), o.binding...)
	for _, e := range o.entries {
		if len(e.value) > 0xffff {
			return nil, fmt.Errorf("pivhybrid: the value of entry %q is too long", e.name)
		}
		out = append(out, byte(len(e.name)))
		out = append(out, e.name...)
		out = append(out, e.typ)
		out = binary.BigEndian.AppendUint16(out, uint16(len(e.value)))
		out = append(out, e.value...)
	}
	return out, nil
}

// aead returns the AES-GCM cipher and associated data for entry name.
func (o *object) aead(sealingKey []byte, name string) (cipher.AEAD, []byte, error) {
	block, err := aes.NewCipher(sealingKey)
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	ad := []byte{byte(o.id >> 16), byte(o.id >> 8), byte(o.id)}
	ad = append(ad, o.binding...)
	ad = append(ad, name...)
	return aead, ad, nil
}

// readEntry reads entry name from slot's data object (bound to key) and reports
// whether it was sealed. Sealed entries require a verified PIN and return an
// error wrapping [piv.ErrSecurityStatus] otherwise. Missing entries return
// [ErrNotFound].
func readEntry(yk *piv.YubiKey, slot piv.Slot, key crypto.PublicKey, name string) (value []byte, sealed bool, err error) {
	o, err := read(yk, slot, key)
	if err != nil {
		return nil, false, err
	}
	for _, e := range o.entries {
		if e.name != name {
			continue
		}
		switch e.typ {
		case typePlaintext:
			return e.value, false, nil
		case typeSealed:
			sealingKey, err := readSealingKey(yk)
			if err != nil {
				return nil, true, err
			}
			aead, ad, err := o.aead(sealingKey, name)
			if err != nil {
				return nil, true, err
			}
			if len(e.value) < nonceSize {
				return nil, true, fmt.Errorf("pivhybrid: invalid sealed entry %q", name)
			}
			value, err := aead.Open(nil, e.value[:nonceSize], e.value[nonceSize:], ad)
			if err != nil {
				return nil, true, fmt.Errorf("pivhybrid: can't open sealed entry %q", name)
			}
			return value, true, nil
		}
		// Ignore entries with reserved types.
	}
	return nil, false, ErrNotFound
}

// writeEntry creates or replaces entry name in slot's data object (bound to
// key), preserving other entries and overwriting any object bound to a previous
// slot key. Sealed entries require a verified PIN and lazily create the token's
// sealing key.
func writeEntry(yk *piv.YubiKey, managementKey []byte, slot piv.Slot, key crypto.PublicKey, name string, value []byte, sealed bool) error {
	if !validName(name) {
		return fmt.Errorf("pivhybrid: invalid entry name %q", name)
	}
	o, err := read(yk, slot, key)
	if err != nil {
		return err
	}
	if o.foreign {
		return fmt.Errorf("pivhybrid: object %06x holds other data", o.id)
	}
	e := entry{name: name, typ: typePlaintext, value: value}
	if sealed {
		sealingKey, err := ensureSealingKey(yk, managementKey)
		if err != nil {
			return err
		}
		aead, ad, err := o.aead(sealingKey, name)
		if err != nil {
			return err
		}
		nonce := make([]byte, nonceSize)
		rand.Read(nonce)
		e.typ = typeSealed
		e.value = aead.Seal(nonce, nonce, value, ad)
	}
	replaced := false
	for i, old := range o.entries {
		if old.name != name {
			continue
		}
		if old.typ != typePlaintext && old.typ != typeSealed {
			return fmt.Errorf("pivhybrid: entry %q has unknown type %#02x", name, old.typ)
		}
		o.entries[i] = e
		replaced = true
	}
	if !replaced {
		o.entries = append(o.entries, e)
	}
	data, err := o.encode()
	if err != nil {
		return err
	}
	if err := yk.SetObject(managementKey, o.id, data); err != nil {
		return fmt.Errorf("pivhybrid: writing object %06x: %w", o.id, err)
	}
	return nil
}

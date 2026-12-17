// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package pivhybrid

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"

	"filippo.io/yubikey-agent/internal/piv"
)

// irisObject is the PIV Cardholder Iris Images object, used to store the
// piv-data sealing key because PIV requires PIN verification to read it.
const irisObject = 0x5fc121

const (
	tagIris       = 0xe1
	tagSealingKey = 0xc1
	sealingKeyLen = 32
)

func readSealingKey(yk *piv.YubiKey) ([]byte, error) {
	data, err := yk.Object(irisObject)
	if err != nil {
		return nil, fmt.Errorf("pivhybrid: reading the sealing key: %w", err)
	}
	_, key, err := parseIris(data)
	if err != nil {
		return nil, err
	}
	if key == nil {
		return nil, errors.New("pivhybrid: the token has no sealing key")
	}
	return key, nil
}

// ensureSealingKey returns the token's sealing key, generating and storing a
// new one if none exists. An existing sealing key is never overwritten.
func ensureSealingKey(yk *piv.YubiKey, managementKey []byte) ([]byte, error) {
	data, err := yk.Object(irisObject)
	var fields []byte
	switch {
	case errors.Is(err, piv.ErrNotFound):
	case err != nil:
		return nil, fmt.Errorf("pivhybrid: reading the sealing key: %w", err)
	default:
		var key []byte
		fields, key, err = parseIris(data)
		if err != nil {
			return nil, err
		}
		if key != nil {
			return key, nil
		}
	}
	key := make([]byte, sealingKeyLen)
	rand.Read(key)
	fields = append(bytes.Clone(fields), tagSealingKey, sealingKeyLen)
	fields = append(fields, key...)
	data = append([]byte{tagIris}, berLength(len(fields))...)
	data = append(data, fields...)
	if err := yk.SetObject(managementKey, irisObject, data); err != nil {
		return nil, fmt.Errorf("pivhybrid: writing the sealing key: %w", err)
	}
	// Read back to verify the token persisted the key before sealing anything with it.
	if stored, err := yk.Object(irisObject); err != nil || !bytes.Equal(stored, data) {
		return nil, fmt.Errorf("pivhybrid: the sealing key was not stored: %v", err)
	}
	return key, nil
}

// parseIris parses the Iris object, returning the raw TLV fields inside tag E1
// and the sealing key if present.
func parseIris(data []byte) (fields, key []byte, err error) {
	invalid := errors.New("pivhybrid: the Iris object is in use for something else")
	if len(data) == 0 || data[0] != tagIris {
		return nil, nil, invalid
	}
	fields, rest, ok := berValue(data[1:])
	if !ok || len(rest) != 0 {
		return nil, nil, invalid
	}
	for rest = fields; len(rest) > 0; {
		tag := rest[0]
		rest = rest[1:]
		if tag&0x1f == 0x1f {
			// Multi-byte BER tag: continues until a byte with the high bit clear.
			for {
				if len(rest) == 0 {
					return nil, nil, invalid
				}
				b := rest[0]
				rest = rest[1:]
				if b&0x80 == 0 {
					break
				}
			}
			tag = 0
		}
		var value []byte
		value, rest, ok = berValue(rest)
		if !ok {
			return nil, nil, invalid
		}
		if tag == tagSealingKey {
			if key != nil || len(value) != sealingKeyLen {
				return nil, nil, invalid
			}
			key = value
		}
	}
	return fields, key, nil
}

// berValue parses a definite BER length and returns the following value bytes.
func berValue(data []byte) (value, rest []byte, ok bool) {
	if len(data) == 0 {
		return nil, nil, false
	}
	n := int(data[0])
	data = data[1:]
	switch {
	case n < 0x80:
	case n == 0x81 && len(data) >= 1:
		n, data = int(data[0]), data[1:]
	case n == 0x82 && len(data) >= 2:
		n, data = int(data[0])<<8|int(data[1]), data[2:]
	default:
		return nil, nil, false
	}
	if len(data) < n {
		return nil, nil, false
	}
	return data[:n], data[n:], true
}

func berLength(n int) []byte {
	switch {
	case n < 0x80:
		return []byte{byte(n)}
	case n <= 0xff:
		return []byte{0x81, byte(n)}
	default:
		return []byte{0x82, byte(n >> 8), byte(n)}
	}
}

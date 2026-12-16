// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package fakeyk

import "errors"

// tlv is a BER-TLV element.
type tlv struct {
	tag   uint
	value []byte
}

// encodeTLV encodes a single BER-TLV element (supporting 1- and 2-byte tags).
func encodeTLV(tag uint, value []byte) []byte {
	var b []byte
	if tag > 0xff {
		b = append(b, byte(tag>>8))
	}
	b = append(b, byte(tag))
	switch n := len(value); {
	case n < 0x80:
		b = append(b, byte(n))
	case n <= 0xff:
		b = append(b, 0x81, byte(n))
	default:
		b = append(b, 0x82, byte(n>>8), byte(n))
	}
	return append(b, value...)
}

// parseTLVs parses a sequence of BER-TLV elements.
func parseTLVs(b []byte) ([]tlv, error) {
	var out []tlv
	for len(b) > 0 {
		tag := uint(b[0])
		b = b[1:]
		if tag&0x1f == 0x1f {
			if len(b) == 0 {
				return nil, errors.New("truncated tag")
			}
			tag = tag<<8 | uint(b[0])
			b = b[1:]
		}
		if len(b) == 0 {
			return nil, errors.New("truncated length")
		}
		n := int(b[0])
		b = b[1:]
		switch {
		case n == 0x81 && len(b) >= 1:
			n, b = int(b[0]), b[1:]
		case n == 0x82 && len(b) >= 2:
			n, b = int(b[0])<<8|int(b[1]), b[2:]
		case n >= 0x80:
			return nil, errors.New("unsupported length")
		}
		if len(b) < n {
			return nil, errors.New("truncated value")
		}
		out = append(out, tlv{tag: tag, value: b[:n]})
		b = b[n:]
	}
	return out, nil
}

// findTLV returns the value of the first element matching tag.
func findTLV(objs []tlv, tag uint) ([]byte, bool) {
	for _, o := range objs {
		if o.tag == tag {
			return o.value, true
		}
	}
	return nil, false
}

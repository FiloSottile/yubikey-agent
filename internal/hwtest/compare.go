// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package hwtest

import (
	"bytes"
	"crypto/x509"
	"fmt"
	"slices"
	"strings"
	"sync"

	"filippo.io/yubikey-agent/internal/piv"
)

// Exchanges records the command and response APDUs sent to a card.
type Exchanges struct {
	mu      sync.Mutex
	list    []exchange
	stopped bool
}

// stop halts recording of subsequent APDU exchanges.
func (x *Exchanges) stop() {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.stopped = true
}

type exchange struct {
	cmd, resp []byte
	err       error
}

// Record wraps b so that every transmitted APDU and response is recorded in x
// without altering them.
func (x *Exchanges) Record(b piv.Backend) piv.Backend {
	return &recorder{Backend: b, x: x}
}

type recorder struct {
	piv.Backend
	x *Exchanges
}

func (r *recorder) Connect(reader string, mode piv.ShareMode) (piv.Conn, error) {
	c, err := r.Backend.Connect(reader, mode)
	if err != nil {
		return nil, err
	}
	return &recorderConn{Conn: c, x: r.x}, nil
}

type recorderConn struct {
	piv.Conn
	x *Exchanges
}

func (c *recorderConn) Transmit(cmd []byte) ([]byte, error) {
	resp, err := c.Conn.Transmit(cmd)
	c.x.mu.Lock()
	defer c.x.mu.Unlock()
	if !c.x.stopped {
		c.x.list = append(c.x.list, exchange{cmd: bytes.Clone(cmd), resp: bytes.Clone(resp), err: err})
	}
	return resp, err
}

// Compare checks that a fake YubiKey behaved identically to a real YubiKey
// given the APDU exchanges from running the same code against both from the
// same initial state.
//
// Both cards must receive the same instructions in the same order and return
// the same status words and response payloads, with three exceptions:
//
//   - Random or card-specific values (public keys, signatures, challenges,
//     certificates, and stored objects) only need to appear in the same TLV
//     structure, not have identical bytes.
//   - ATTEST certificates are compared by their X.509 extensions (firmware
//     version, serial number, and key policies) rather than raw DER bytes.
//   - Management READ CONFIG (device info) responses only require every TLV
//     present in the fake's response to match the corresponding TLV in the
//     real key's response, since the fake models only a subset of fields.
//
// Chained commands and chunked responses (0x61xx + GET RESPONSE) are
// reassembled before comparison, so differing chunk sizes do not cause
// mismatches.
func Compare(key, fake *Exchanges) error {
	k, f := key.whole(), fake.whole()
	for i := range min(len(k), len(f)) {
		if err := compare(k[i], f[i]); err != nil {
			return fmt.Errorf("command %d: %w", i+1, err)
		}
	}
	if len(k) != len(f) {
		return fmt.Errorf("the key got %d commands, and the fake got %d", len(k), len(f))
	}
	return nil
}

// whole is a logical command/response exchange after reassembling chained
// commands and GET RESPONSE continuations.
type whole struct {
	header []byte // CLA, INS, P1, P2
	data   []byte // reassembled response payload
	status uint16
	err    error
}

func (x *Exchanges) whole() []whole {
	x.mu.Lock()
	defer x.mu.Unlock()
	var out []whole
	for _, e := range x.list {
		w := whole{header: e.cmd[:min(len(e.cmd), 4)], err: e.err}
		if e.err == nil {
			if len(e.resp) < 2 {
				w.err = fmt.Errorf("response of %d bytes", len(e.resp))
			} else {
				w.data = e.resp[:len(e.resp)-2]
				w.status = uint16(e.resp[len(e.resp)-2])<<8 | uint16(e.resp[len(e.resp)-1])
			}
		}
		c, ok := parseCommand(e.cmd)
		switch {
		case !ok || w.err != nil:
		case c.cla&0x10 != 0 && w.status == 0x9000:
			// Command chaining: more chunks follow.
			continue
		case c.cla == 0x00 && c.ins == insGetResponse && len(out) > 0 && out[len(out)-1].status>>8 == 0x61:
			// Response chaining: append to the previous response.
			last := &out[len(out)-1]
			last.data = slices.Concat(last.data, w.data)
			last.status = w.status
			continue
		}
		out = append(out, w)
	}
	return out
}

func compare(key, fake whole) error {
	if !bytes.Equal(key.header, fake.header) {
		return fmt.Errorf("the key got % x, and the fake got % x", key.header, fake.header)
	}
	switch {
	case key.err != nil && fake.err != nil:
		return nil
	case key.err != nil:
		return fmt.Errorf("% x: the fake answered %04x, and the key didn't answer: %v", key.header, fake.status, key.err)
	case fake.err != nil:
		return fmt.Errorf("% x: the key answered %04x, and the fake didn't answer: %v", key.header, key.status, fake.err)
	}
	if key.status != fake.status {
		return fmt.Errorf("% x: the key answered %04x, and the fake %04x", key.header, key.status, fake.status)
	}
	k, f := fmt.Sprintf("%x", key.data), fmt.Sprintf("%x", fake.data)
	tags, ok := differing[key.header[1]]
	switch {
	case key.status != 0x9000:
	case key.header[1] == insAttest:
		k, f = extensions(key.data), extensions(fake.data)
	case key.header[1] == insReadConfig:
		if len(key.data) > 0 && len(fake.data) > 0 && within(key.data[1:], fake.data[1:]) {
			return nil
		}
	case ok:
		k, f = outline(key.data, tags), outline(fake.data, tags)
	}
	if k != f {
		return fmt.Errorf("% x: the key answered\n\t%s\nand the fake\n\t%s", key.header, k, f)
	}
	return nil
}

// differing maps PIV instructions to BER-TLV tags whose values legitimately
// vary between two cards in the same state (keys, nonces, signatures, etc.).
var differing = map[byte][]int{
	insGenerate:     {0x81, 0x86, 0x87}, // RSA modulus, EC or Ed25519 public key, ML-DSA public key
	insAuthenticate: {0x80, 0x81, 0x82}, // witness, challenge, response/signature
	insGetData:      {0x53},             // stored data object
	insGetMetadata:  {0x04},             // public key
}

// outline formats BER-TLV data as a human-readable structural summary,
// redacting values of tags listed in opaque as "[...]".
func outline(data []byte, opaque []int) string {
	var s []string
	for len(data) > 0 {
		tag, constructed, value, rest, ok := readTLV(data)
		if !ok {
			s = append(s, fmt.Sprintf("%x", data))
			break
		}
		switch {
		case slices.Contains(opaque, tag):
			s = append(s, fmt.Sprintf("%02x[...]", tag))
		case constructed:
			s = append(s, fmt.Sprintf("%02x[%s]", tag, outline(value, opaque)))
		default:
			s = append(s, fmt.Sprintf("%02x[%x]", tag, value))
		}
		data = rest
	}
	return strings.Join(s, " ")
}

// readTLV decodes the next BER-TLV element at the start of b.
func readTLV(b []byte) (tag int, constructed bool, value, rest []byte, ok bool) {
	if len(b) < 2 {
		return
	}
	tag, constructed = int(b[0]), b[0]&0x20 != 0
	b = b[1:]
	if tag&0x1f == 0x1f {
		// Two-byte tag; PIV does not use three-byte tags.
		if b[0]&0x80 != 0 {
			return
		}
		tag = tag<<8 | int(b[0])
		b = b[1:]
	}
	if len(b) < 1 {
		return
	}
	n := int(b[0])
	b = b[1:]
	switch {
	case n < 0x80:
	case n == 0x81 && len(b) >= 1:
		n, b = int(b[0]), b[1:]
	case n == 0x82 && len(b) >= 2:
		n, b = int(b[0])<<8|int(b[1]), b[2:]
	default:
		return
	}
	if len(b) < n {
		return
	}
	return tag, constructed, b[:n], b[n:], true
}

// extensions formats the X.509 extensions of a DER-encoded certificate.
func extensions(der []byte) string {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return fmt.Sprintf("%x: %v", der, err)
	}
	var s []string
	for _, e := range cert.Extensions {
		s = append(s, fmt.Sprintf("%v[%x]", e.Id, e.Value))
	}
	return strings.Join(s, " ")
}

// within reports whether every TLV in fake is present with the exact same
// value in key.
func within(key, fake []byte) bool {
	values := make(map[int][]byte)
	for len(key) > 0 {
		tag, _, value, rest, ok := readTLV(key)
		if !ok {
			return false
		}
		values[tag], key = value, rest
	}
	for len(fake) > 0 {
		tag, _, value, rest, ok := readTLV(fake)
		if !ok {
			return false
		}
		fake = rest
		if v, ok := values[tag]; !ok || !bytes.Equal(v, value) {
			return false
		}
	}
	return true
}

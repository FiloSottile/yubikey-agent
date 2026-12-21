// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package hwtest runs destructive integration tests against dedicated hardware
// YubiKeys while preventing accidental writes to non-test keys.
//
// Hardware tests are gated behind the "hardware" build tag and invoked via
// [Main] from TestMain. Because tests wipe the test keys, run them serially
// with no other process accessing the keys:
//
//	go test -tags hardware -count=1 -p 1 ./...
//
// Three independent safeguards protect non-test YubiKeys:
//
//  1. Startup gate: before any test runs, every connected USB YubiKey and
//     smart card reader must match an allowlisted test key serial number, and
//     no yubikey-agent process may be running.
//  2. Per-connection APDU guard: every connection starts read-only and blocks
//     all mutating commands until the card returns the expected serial number
//     on that connection.
//  3. Pre-reset check: resetting a key re-reads and verifies its serial number
//     against the allowlist immediately before wiping it.
//
// Between test runs, test keys are kept in an idle state: PIV reset, PIN and
// PUK set to [PIN], and the default management key. [Main] restores used keys
// to this state if all tests pass; on failure it leaves them untouched and logs
// the last observed PIN, PUK, and management key for debugging.
//
// Tests invoke [Key.Pair] (or [PairAll] for multi-key tests) to run the same
// test against both hardware test keys and matching fake YubiKeys, failing if
// test outcomes or APDU exchanges diverge (see [Compare]).
package hwtest

import (
	"bytes"
	"errors"
	"fmt"
	"slices"

	"filippo.io/yubikey-agent/internal/piv"
)

// guard wraps a [piv.Backend] to block mutating commands until a card's serial
// number is verified.
//
// Each connection starts read-only: only commands known to leave card state
// unchanged are forwarded, and everything else is rejected before reaching the
// card. Once the card responds to a serial-number command with the expected
// serial, writes are unlocked on that connection. (The guard passively watches
// APDUs and never sends commands of its own.)
//
// If the card returns a different serial number, the connection is permanently
// poisoned and rejects all subsequent commands.
type guard struct {
	b piv.Backend

	// reader restricts access to a single reader name, or allows all readers if empty.
	reader string

	// serial is the expected serial number required to unlock writes.
	// If zero, all connections remain permanently read-only.
	serial uint32

	// creds, if non-nil, records PIN, PUK, and management key changes observed
	// on guarded connections.
	creds *credentials
}

func (g *guard) Readers() ([]string, error) {
	readers, err := g.b.Readers()
	if err != nil || g.reader == "" {
		return readers, err
	}
	if slices.Contains(readers, g.reader) {
		return []string{g.reader}, nil
	}
	return nil, nil
}

func (g *guard) Connect(reader string, mode piv.ShareMode) (piv.Conn, error) {
	if g.reader != "" && reader != g.reader {
		return nil, fmt.Errorf("hwtest: reader %q is not the reader of test key %d", reader, g.serial)
	}
	c, err := g.b.Connect(reader, mode)
	if err != nil {
		return nil, err
	}
	return &guardConn{Conn: c, serial: g.serial, creds: g.creds}, nil
}

type guardConn struct {
	piv.Conn
	serial uint32
	creds  *credentials

	applet   applet
	verified bool
	refused  error
}

type applet int

const (
	appletUnknown applet = iota
	appletPIV
	appletOTP
	appletManagement
)

var (
	aidPIV        = []byte{0xa0, 0x00, 0x00, 0x03, 0x08}
	aidOTP        = []byte{0xa0, 0x00, 0x00, 0x05, 0x27, 0x20, 0x01}
	aidManagement = []byte{0xa0, 0x00, 0x00, 0x05, 0x27, 0x47, 0x11, 0x17}
)

func selectedApplet(aid []byte) applet {
	switch {
	case bytes.HasPrefix(aid, aidPIV):
		return appletPIV
	case bytes.HasPrefix(aid, aidOTP):
		return appletOTP
	case bytes.HasPrefix(aid, aidManagement):
		return appletManagement
	}
	return appletUnknown
}

const (
	insSelect           = 0xa4
	insGetResponse      = 0xc0
	insVerify           = 0x20
	insChangeReference  = 0x24
	insResetRetry       = 0x2c
	insGenerate         = 0x47
	insAuthenticate     = 0x87
	insGetData          = 0xcb
	insGetMetadata      = 0xf7
	insGetSerial        = 0xf8
	insAttest           = 0xf9
	insReset            = 0xfb
	insGetVersion       = 0xfd
	insSetManagementKey = 0xff
	insOTPStatus        = 0x01
	insReadConfig       = 0x1d
)

// command is a parsed short or extended command APDU.
type command struct {
	cla, ins, p1, p2 byte
	data             []byte
}

func parseCommand(cmd []byte) (command, bool) {
	if len(cmd) < 4 {
		return command{}, false
	}
	c := command{cla: cmd[0], ins: cmd[1], p1: cmd[2], p2: cmd[3]}
	switch {
	case len(cmd) <= 5:
		// No command data (optional single-byte Le).
	case len(cmd) >= 7 && cmd[4] == 0x00:
		// Extended APDU: leading 0x00 followed by 2-byte Lc/Le fields.
		if len(cmd) == 7 {
			break
		}
		lc := int(cmd[5])<<8 | int(cmd[6])
		if lc == 0 || len(cmd) != 7+lc && len(cmd) != 9+lc {
			return command{}, false
		}
		c.data = cmd[7 : 7+lc]
	default:
		lc := int(cmd[4])
		if len(cmd) != 5+lc && len(cmd) != 6+lc {
			return command{}, false
		}
		c.data = cmd[5 : 5+lc]
	}
	return c, true
}

// isSelect reports whether c is a SELECT-by-AID command.
func (c command) isSelect() bool {
	return c.cla == 0x00 && c.ins == insSelect && c.p1 == 0x04 && c.p2 == 0x00
}

// isSerial reports whether c queries the card's serial number on app.
func (c command) isSerial(app applet) bool {
	if c.cla != 0x00 || len(c.data) != 0 {
		return false
	}
	switch app {
	case appletPIV:
		return c.ins == insGetSerial && c.p1 == 0x00 && c.p2 == 0x00
	case appletOTP:
		return c.ins == insOTPStatus && c.p1 == 0x10 && c.p2 == 0x00
	}
	return false
}

// readOnly reports whether sending c to app is guaranteed not to mutate card
// state, decrement retry counters, or invoke private keys.
func (c command) readOnly(app applet) bool {
	if c.cla != 0x00 {
		return false
	}
	if c.isSelect() || c.isSerial(app) {
		return true
	}
	if c.ins == insGetResponse {
		return true
	}
	if app == appletManagement {
		// READ CONFIG returns a page of device info.
		return c.ins == insReadConfig && c.p2 == 0x00 && len(c.data) == 0
	}
	if app != appletPIV {
		return false
	}
	switch c.ins {
	case insGetData:
		return c.p1 == 0x3f && c.p2 == 0xff
	case insGetVersion, insGetMetadata:
		return len(c.data) == 0
	case insVerify:
		// Empty VERIFY only checks PIN verification status and remaining retries.
		return c.p1 == 0x00 && c.p2 == 0x80 && len(c.data) == 0
	}
	return false
}

func (g *guardConn) Transmit(cmd []byte) ([]byte, error) {
	if g.refused != nil {
		return nil, g.refused
	}
	c, ok := parseCommand(cmd)
	if !ok {
		return nil, fmt.Errorf("hwtest: not sending a command the guard can't parse: %x", cmd)
	}
	if !g.verified && !c.readOnly(g.applet) {
		if g.serial == 0 {
			return nil, fmt.Errorf("hwtest: not sending instruction %#02x on a read-only connection", c.ins)
		}
		return nil, fmt.Errorf("hwtest: not sending instruction %#02x: "+
			"the card has not shown serial number %d on this connection yet", c.ins, g.serial)
	}

	resp, err := g.Conn.Transmit(cmd)
	if err != nil {
		return nil, err
	}
	ok = len(resp) >= 2 && resp[len(resp)-2] == 0x90 && resp[len(resp)-1] == 0x00
	if ok && g.applet == appletPIV && g.creds != nil {
		g.creds.update(c)
	}

	switch {
	case c.isSelect():
		g.applet = appletUnknown
		if ok {
			g.applet = selectedApplet(c.data)
		}
	case c.isSerial(g.applet) && ok && len(resp) == 6 && g.serial != 0:
		serial := uint32(resp[0])<<24 | uint32(resp[1])<<16 | uint32(resp[2])<<8 | uint32(resp[3])
		if serial != g.serial {
			g.verified = false
			g.refused = fmt.Errorf("hwtest: the card has serial number %d, not %d: refusing to use it", serial, g.serial)
			return nil, g.refused
		}
		g.verified = true
	}
	return resp, nil
}

var errNotTestKey = errors.New("not a test key")

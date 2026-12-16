// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package hwtest

import (
	"bytes"
	"fmt"
	"sync"
)

// credentials tracks the last observed PIN, PUK, and management key sent to a
// test key. Empty fields indicate credentials not yet observed during the run.
type credentials struct {
	mu            sync.Mutex
	pin, puk      string
	managementKey []byte
}

func (creds *credentials) String() string {
	creds.mu.Lock()
	defer creds.mu.Unlock()
	show := func(s string) string {
		if s == "" {
			return "unknown"
		}
		return fmt.Sprintf("%q", s)
	}
	key := "unknown"
	if creds.managementKey != nil {
		key = fmt.Sprintf("%x", creds.managementKey)
	}
	return fmt.Sprintf("PIN %s, PUK %s, management key %s", show(creds.pin), show(creds.puk), key)
}

// update records any PIN, PUK, or management key from a successful PIV command.
func (creds *credentials) update(c command) {
	if c.cla != 0x00 {
		return
	}
	creds.mu.Lock()
	defer creds.mu.Unlock()
	unpad := func(b []byte) string { return string(bytes.TrimRight(b, "\xff")) }
	switch {
	case c.ins == insVerify && c.p2 == 0x80 && len(c.data) == 8:
		creds.pin = unpad(c.data)
	case c.ins == insChangeReference && c.p2 == 0x80 && len(c.data) == 16:
		creds.pin = unpad(c.data[8:])
	case c.ins == insChangeReference && c.p2 == 0x81 && len(c.data) == 16:
		creds.puk = unpad(c.data[8:])
	case c.ins == insResetRetry && c.p2 == 0x80 && len(c.data) == 16:
		creds.puk = unpad(c.data[:8])
		creds.pin = unpad(c.data[8:])
	case c.ins == insSetManagementKey && len(c.data) > 3:
		creds.managementKey = bytes.Clone(c.data[3:])
	case c.ins == insReset:
		creds.pin = "123456"
		creds.puk = "12345678"
		creds.managementKey = bytes.Repeat([]byte{1, 2, 3, 4, 5, 6, 7, 8}, 3)
	}
}

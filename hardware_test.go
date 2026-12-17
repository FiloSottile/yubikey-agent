// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build hardware

package main

import (
	"io"
	"log"
	"os"
	"testing"

	"filippo.io/yubikey-agent/internal/hwtest"
	"filippo.io/yubikey-agent/internal/piv"
)

func TestMain(m *testing.M) {
	hwtest.Main(m)
}

// hardwareTests are the agent tests that also run against real hardware keys.
// Other tests require fakeyk to simulate unplugging, refusing touches, or
// counting touches.
var hardwareTests = []struct {
	name string
	test func(t *testing.T, e *env)
}{
	{"HybridKeys", testHybridKeys},
	{"HybridPINPolicies", testHybridPINPolicies},
	{"HybridBroken", testHybridBroken},
	{"OtherSlots", testOtherSlots},
	{"MakeKey", testMakeKey},
}

// TestHardwareKeys runs hardwareTests against each connected test key,
// overriding keyTouchPolicy to TouchPolicyNever so tests run unattended.
func TestHardwareKeys(t *testing.T) {
	keyTouchPolicy = piv.TouchPolicyNever
	defer func() { keyTouchPolicy = piv.TouchPolicyAlways }()

	for _, k := range hwtest.Keys(t) {
		for _, tt := range hardwareTests {
			t.Run(k.String()+"/"+tt.name, func(t *testing.T) {
				k.Reset(t)
				e := &env{t: t, version: k.Version, serial: k.Serial}
				log.SetOutput(io.MultiWriter(t.Output(), logWriter{e}))
				t.Cleanup(func() { log.SetOutput(os.Stderr) })
				e.agent = &Agent{
					client: piv.Client{Backend: k.Backend()},
					prompt: e.prompt,
					notify: e.notify,
				}
				t.Cleanup(func() { e.agent.Close() })
				tt.test(t, e)
			})
		}
	}
}

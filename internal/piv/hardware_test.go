// Copyright 2026 Filippo Valsorda
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build hardware

package piv_test

import (
	"runtime"
	"testing"

	"filippo.io/yubikey-agent/internal/fakeyk"
	"filippo.io/yubikey-agent/internal/hwtest"
)

func TestMain(m *testing.M) {
	hwtest.Main(m)
}

// TestHardwareClient runs clientTests against each connected hardware test key
// and a matching fake card, verifying identical results and APDU exchanges via
// [hwtest.Compare].
func TestHardwareClient(t *testing.T) {
	const macosPCSC = runtime.GOOS == "darwin"
	for _, k := range hwtest.Keys(t) {
		var fw *fakeyk.Firmware
		for _, f := range fakeyk.Firmwares() {
			if f.Version() == k.Version && f.FIPS() == k.FIPS {
				fw = f
			}
		}
		if fw == nil {
			t.Errorf("%v: no fake has the firmware of the key", k)
			continue
		}
		for _, tt := range clientTests {
			t.Run(k.String()+"/"+tt.name, func(t *testing.T) {
				var keyExchanges, fakeExchanges hwtest.Exchanges
				onKey := t.Run("key", func(t *testing.T) {
					k.Reset(t)
					tt.test(t, target{
						backend:   keyExchanges.Record(k.Backend()),
						reader:    k.Reader(),
						version:   k.Version,
						serial:    k.Serial,
						fips:      k.FIPS,
						macosPCSC: macosPCSC,
					})
				})
				onFake := t.Run("fake", func(t *testing.T) {
					tg := fakeTarget(t, fw, k.Serial)
					tg.backend = fakeExchanges.Record(tg.backend)
					tg.fips = k.FIPS
					tg.macosPCSC = macosPCSC
					// Disable touch-policy checks on the fake too so its APDU
					// sequence matches the unattended hardware run.
					tg.touches = nil
					tt.test(t, tg)
				})
				if onKey != onFake {
					t.Error("the fake doesn't behave like the key")
				}
				if err := hwtest.Compare(&keyExchanges, &fakeExchanges); err != nil {
					t.Errorf("the fake doesn't answer like the key: %v", err)
				}
			})
		}
	}
}

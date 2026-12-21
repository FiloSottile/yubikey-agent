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

	"filippo.io/yubikey-agent/internal/hwtest"
)

func TestMain(m *testing.M) {
	hwtest.Main(m)
}

// TestHardwareClient runs clientTests against each connected hardware test key
// and its paired fake card via [hwtest.Key.Pair].
func TestHardwareClient(t *testing.T) {
	const macosPCSC = runtime.GOOS == "darwin"
	for _, k := range hwtest.Keys(t) {
		for _, tt := range clientTests {
			t.Run(k.String()+"/"+tt.name, func(t *testing.T) {
				k.Pair(t, func(t *testing.T, c hwtest.Card) {
					tt.test(t, target{
						backend:   c.Backend,
						reader:    k.Reader(),
						version:   k.Version,
						serial:    k.Serial,
						fips:      k.FIPS,
						macosPCSC: macosPCSC,
						wait:      c.Sleep,
					})
				})
			})
		}
	}
}

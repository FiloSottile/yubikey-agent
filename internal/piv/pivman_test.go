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

package piv

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestPivmanSetStored(t *testing.T) {
	for _, tt := range []struct {
		name     string
		in, want string
		had      bool
	}{
		{"no object", "", "8003810102", false},
		{"empty object", "8000", "8003810102", false},
		{"other flag", "8003810101", "8003810103", false},
		{"flag set", "8003810102", "8003810102", true},
		{"flag set with others", "8009810103830400000001", "8009810103830400000001", true},
		{"salt and timestamp", "800a82021234830400000001", "800d81010282021234830400000001", false},
		{"flags after the salt", "800782021234810101", "800781010382021234", false},
	} {
		in, _ := hex.DecodeString(tt.in)
		want, _ := hex.DecodeString(tt.want)
		got, had, err := pivmanSetStored(in)
		if err != nil || had != tt.had || !bytes.Equal(got, want) {
			t.Errorf("%s: pivmanSetStored(%x) = %x, %v, %v, want %x, %v", tt.name, in, got, had, err, want, tt.had)
		}
	}
	for _, in := range []string{"88021234", "8003810102ff", "80038102", "800481020102", "8002ffff"} {
		b, _ := hex.DecodeString(in)
		if got, _, err := pivmanSetStored(b); err == nil {
			t.Errorf("pivmanSetStored(%x) = %x, want an error", b, got)
		}
	}
}

// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build hardware

package hwtest

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"filippo.io/yubikey-agent/internal/piv"
)

// testKeys lists the serial numbers of dedicated hardware YubiKeys that tests
// are allowed to wipe.
var testKeys = []uint32{
	6645644,  // YubiKey 4, firmware 4.3.7
	17182111, // YubiKey 5C Nano FIPS, firmware 5.4.3 FIPS
	18012697, // YubiKey 5 NFC, firmware 5.4.3
	28457390, // YubiKey 5Ci, firmware 5.7.1
	38156630, // YubiKey 5C Nano FIPS, firmware 5.7.4 FIPS
	60001279, // YubiKey 5 NFC, firmware 6.0.0 beta 1
}

// keys holds the connected test keys verified by Main.
var keys []*Key

// Main validates the connected hardware keys, runs m, and exits. Call it from
// TestMain in packages with hardware tests.
//
// If any connected YubiKey is not in the test allowlist, cannot be identified,
// or yubikey-agent is running, Main aborts without running any tests.
//
// After the tests finish, Main resets any used keys to the idle state (PIV
// reset, PIN and PUK set to [PIN], default management key) if all tests passed.
// On failure, keys are left as-is and their last observed credentials are
// printed to stderr.
func Main(m *testing.M) {
	os.Exit(run(m))
}

func run(m *testing.M) int {
	var err error
	keys, err = gate()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		fmt.Fprintln(os.Stderr, "hwtest: not running any test")
		return 1
	}

	code := m.Run()

	if err := finish(keys, code == 0, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return code
}

// Keys returns the connected test keys verified by [Main].
func Keys(t testing.TB) []*Key {
	t.Helper()
	if keys == nil {
		t.Fatal("hwtest: the tests of this package are not run by hwtest.Main")
	}
	return keys
}

// gate verifies that only allowlisted test keys are connected and no
// yubikey-agent is running, then returns the discovered keys.
func gate() ([]*Key, error) {
	if err := agentNotRunning(); err != nil {
		return nil, err
	}
	usb, err := usbYubiKeys()
	if err != nil {
		return nil, err
	}
	keys, err := enumerate(piv.PCSC(), testKeys)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, errors.New("hwtest: no test key is connected")
	}
	if len(keys) != usb {
		return nil, fmt.Errorf("hwtest: %d YubiKeys are connected over USB, and only %d are test keys with a smart card reader", usb, len(keys))
	}
	return keys, nil
}

// agentNotRunning returns an error if a yubikey-agent process is running, as
// it could claim a test key between tests or hold a non-test key open.
func agentNotRunning() error {
	err := exec.Command("pgrep", "-x", "yubikey-agent").Run()
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		return errors.New("hwtest: a yubikey-agent process is running, stop it first")
	case errors.As(err, &exitErr) && exitErr.ExitCode() == 1:
		return nil
	}
	return fmt.Errorf("hwtest: looking for a yubikey-agent process: %w", err)
}

// usbYubiKeys counts connected USB devices with Yubico's vendor ID (0x1050),
// including keys whose CCID interface is disabled or hidden from PC/SC.
func usbYubiKeys() (int, error) {
	switch runtime.GOOS {
	case "darwin":
		out, err := exec.Command("ioreg", "-p", "IOUSB", "-l", "-w", "0").Output()
		if err != nil {
			return 0, fmt.Errorf("hwtest: listing USB devices: %w", err)
		}
		n := 0
		for line := range bytes.Lines(out) {
			if strings.TrimLeft(string(bytes.TrimSpace(line)), "| ") == `"idVendor" = 4176` {
				n++
			}
		}
		return n, nil
	case "linux":
		files, err := filepath.Glob("/sys/bus/usb/devices/*/idVendor")
		if err != nil {
			return 0, err
		}
		n := 0
		for _, f := range files {
			id, err := os.ReadFile(f)
			if err != nil {
				return 0, fmt.Errorf("hwtest: listing USB devices: %w", err)
			}
			if strings.TrimSpace(string(id)) == "1050" {
				n++
			}
		}
		return n, nil
	}
	return 0, fmt.Errorf("hwtest: listing USB devices is not implemented on %s", runtime.GOOS)
}

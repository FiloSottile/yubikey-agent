// Copyright 2020 Google LLC
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file or at
// https://developers.google.com/open-source/licenses/bsd

//go:build !darwin

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// fakePinentry echoes its display environment variables instead of a PIN.
const fakePinentry = `#!/bin/sh
echo "OK Pleased to meet you"
while read -r command rest; do
	case "$command" in
	GETPIN)
		echo "D display=$DISPLAY wayland=$WAYLAND_DISPLAY xauthority=$XAUTHORITY"
		echo "OK"
		;;
	BYE)
		echo "OK"
		exit 0
		;;
	*)
		echo "OK"
		;;
	esac
done
`

// fakeSystemctl stands in for "systemctl --user show-environment".
const fakeSystemctl = `#!/bin/sh
if [ "$1" = "--user" ] && [ "$2" = "show-environment" ]; then
	exec cat "$SESSION_ENVIRONMENT"
fi
exit 1
`

// TestPinentryDisplay verifies that pinentry inherits display variables from
// the systemd user session when the agent has none in its own environment.
func TestPinentryDisplay(t *testing.T) {
	bin := t.TempDir()
	write := func(name, content string, mode os.FileMode) string {
		t.Helper()
		path := filepath.Join(bin, name)
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	write("pinentry", fakePinentry, 0o755)
	systemctl := write("systemctl", fakeSystemctl, 0o755)
	session := write("session", "", 0o644)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("SESSION_ENVIRONMENT", session)
	t.Setenv("HOME", t.TempDir()) // no gpg-agent.conf
	t.Setenv("GPG_TTY", "")

	start := func(display, wayland, xauthority string) {
		t.Helper()
		t.Setenv("DISPLAY", display)
		t.Setenv("WAYLAND_DISPLAY", wayland)
		t.Setenv("XAUTHORITY", xauthority)
		for name, value := range map[string]string{"DISPLAY": display, "WAYLAND_DISPLAY": wayland, "XAUTHORITY": xauthority} {
			if value == "" {
				os.Unsetenv(name)
			}
		}
	}
	want := func(what, want string) {
		t.Helper()
		got, err := getPIN(nil, 12345678, 3, false)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if got != want {
			t.Errorf("%s, pinentry ran with %q, want %q", what, got, want)
		}
	}

	start("", "", "")
	want("before the desktop starts", "display= wayland= xauthority=")
	write("session", "HOME=/home/user\nDISPLAY=:7\nXAUTHORITY=/run/user/1000/xauth_abc\nLANG=C.UTF-8\n", 0o644)
	want("after an X11 desktop starts", "display=:7 wayland= xauthority=/run/user/1000/xauth_abc")
	write("session", "WAYLAND_DISPLAY=wayland-1\nDISPLAY=:1\n", 0o644)
	want("after a login to a Wayland desktop", "display=:1 wayland=wayland-1 xauthority=")
	write("session", "HOME=/home/user\n", 0o644)
	want("after the desktop is gone", "display= wayland= xauthority=")

	// Skip $'-quoted values rather than passing them unescaped.
	write("session", "DISPLAY=:7\nXAUTHORITY=$'/home/a user/.Xauthority'\n", 0o644)
	want("with a quoted value", "display=:7 wayland= xauthority=")

	// Prefer display variables already set in the agent's own environment.
	write("session", "DISPLAY=:7\nXAUTHORITY=/run/user/1000/xauth_abc\n", 0o644)
	start(":3", "", "/home/user/.Xauthority")
	want("started from a desktop", "display=:3 wayland= xauthority=/home/user/.Xauthority")
	start("", "wayland-0", "")
	want("started from a Wayland desktop", "display= wayland=wayland-0 xauthority=")

	// Fall back gracefully when systemctl is missing or fails.
	if err := os.Remove(systemctl); err != nil {
		t.Fatal(err)
	}
	start("", "", "")
	t.Setenv("PATH", bin)
	want("without systemctl", "display= wayland= xauthority=")
	write("systemctl", "#!/bin/sh\nexit 1\n", 0o755)
	want("with a systemctl that fails", "display= wayland= xauthority=")
}

// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file or at
// https://developers.google.com/open-source/licenses/bsd

package main

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"filippo.io/yubikey-agent/internal/fakeyk"
	"golang.org/x/crypto/ssh/agent"
)

// displayPinentry answers with $DISPLAY as the PIN.
const displayPinentry = `#!/bin/sh
echo OK
while read -r command rest; do
	[ "$command" = GETPIN ] && echo "D $DISPLAY"
	echo OK
done
`

// TestPinentryClientDisplay verifies that pinentry gets the display of the SSH
// client, unless the systemd user session has one.
func TestPinentryClientDisplay(t *testing.T) {
	// The test runs itself as the client process.
	if socket := os.Getenv("TEST_CLIENT_SOCKET"); socket != "" {
		conn, err := net.Dial("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		client := agent.NewClient(conn)
		keys, err := client.List()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.Sign(keys[0], []byte("data")); err != nil {
			t.Fatal(err)
		}
		return
	}

	e := newEnv(t, fakeyk.Firmwares()[0])
	e.setup("hunter22")
	e.agent.prompt = nil // use pinentry

	dir := t.TempDir()
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("pinentry", displayPinentry)
	write("systemctl", fakeSystemctl)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("SESSION_ENVIRONMENT", filepath.Join(dir, "session"))
	t.Setenv("HOME", dir) // no gpg-agent.conf
	t.Setenv("DISPLAY", "")
	t.Setenv("WAYLAND_DISPLAY", "")

	l, err := net.Listen("unix", filepath.Join(dir, "sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	for _, tt := range []struct{ session, client string }{
		{"", "DISPLAY=hunter22"},
		{"DISPLAY=hunter22\n", "DISPLAY=wrong"},
	} {
		e.agent.Close() // forget the verified PIN
		write("session", tt.session)
		go func() {
			if c, err := l.Accept(); err == nil {
				e.agent.serveConn(c)
			}
		}()
		cmd := exec.Command(os.Args[0], "-test.run=^TestPinentryClientDisplay$")
		cmd.Env = []string{"TEST_CLIENT_SOCKET=" + l.Addr().String(), tt.client}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("session %q, client %q: %v\n%s", tt.session, tt.client, err, out)
		}
	}
}

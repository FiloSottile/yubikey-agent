// Copyright 2020 Google LLC
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file or at
// https://developers.google.com/open-source/licenses/bsd

//go:build !darwin
// +build !darwin

package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/twpayne/go-pinentry-minimal/pinentry"
)

func getPIN(serial uint32, retries int, wrong bool) (string, error) {
	desc := fmt.Sprintf("YubiKey serial number: %d", serial)
	if retries >= 0 {
		desc += fmt.Sprintf(" (%d tries remaining)", retries)
	}
	options := []pinentry.ClientOption{
		pinentry.WithBinaryNameFromGnuPGAgentConf(),
		pinentry.WithGPGTTY(),
		pinentry.WithTitle("yubikey-agent PIN Prompt"),
		pinentry.WithDesc(desc),
		pinentry.WithPrompt("Please enter your PIN:"),
		// Enable opt-in external PIN caching (in the OS keychain).
		// https://gist.github.com/mdeguzis/05d1f284f931223624834788da045c65#file-info-pinentry-L324
		pinentry.WithOption(pinentry.OptionAllowExternalPasswordCache),
		pinentry.WithKeyInfo(fmt.Sprintf("--yubikey-id-%d", serial)),
	}
	if wrong {
		options = append(options, pinentry.WithError("Wrong PIN, try again."))
	}
	if env := sessionDisplay(); env != nil {
		options = append(options, pinentry.WithProcess(&pinentryProcess{env: env}))
	}
	client, err := pinentry.NewClient(options...)
	if err != nil {
		return "", err
	}
	defer client.Close()

	pin, _, err := client.GetPIN()
	return pin, err
}

// sessionDisplay fetches DISPLAY, WAYLAND_DISPLAY, and XAUTHORITY from the
// systemd user session when the agent itself was started without a display
// (for example, as a systemd user service started before the desktop session).
// Without them, pinentry falls back to a nonexistent TTY and fails.
func sessionDisplay() []string {
	if os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "systemctl", "--user", "show-environment").Output()
	if err != nil {
		return nil
	}
	var env []string
	for line := range strings.Lines(string(out)) {
		name, value, ok := strings.Cut(strings.TrimSuffix(line, "\n"), "=")
		// Skip ANSI-C quoted values ($'...'), which systemctl emits for
		// special characters and would need shell unescaping.
		if !ok || value == "" || strings.HasPrefix(value, "$'") {
			continue
		}
		switch name {
		case "DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY":
			env = append(env, name+"="+value)
		}
	}
	return env
}

// pinentryProcess implements pinentry.Process with extra environment variables
// appended to the agent's environment.
type pinentryProcess struct {
	env    []string
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Reader
}

func (p *pinentryProcess) Start(name string, args []string) error {
	p.cmd = exec.Command(name, args...)
	p.cmd.Env = append(os.Environ(), p.env...)
	stdin, err := p.cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := p.cmd.StdoutPipe()
	if err != nil {
		return err
	}
	p.stdin, p.stdout = stdin, bufio.NewReader(stdout)
	return p.cmd.Start()
}

func (p *pinentryProcess) Write(data []byte) (int, error) { return p.stdin.Write(data) }

func (p *pinentryProcess) ReadLine() ([]byte, bool, error) { return p.stdout.ReadLine() }

func (p *pinentryProcess) Close() error {
	if err := p.stdin.Close(); err != nil {
		return err
	}
	return p.cmd.Wait()
}

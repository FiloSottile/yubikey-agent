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
	"net"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/twpayne/go-pinentry-minimal/pinentry"
)

func getPIN(conn net.Conn, serial uint32, retries int, wrong bool) (string, error) {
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
	if env := promptDisplay(conn); env != nil {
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

// promptDisplay returns the display variables of the systemd user session, or
// else of the SSH client, if the agent was started without a display.
func promptDisplay(conn net.Conn) []string {
	if displayVars(os.Environ()) != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, "systemctl", "--user", "show-environment").Output()
	if env := displayVars(strings.Split(string(out), "\n")); env != nil {
		return env
	}
	return displayVars(clientEnviron(conn))
}

// displayVars returns the display variables in environ, or nil if it has none.
func displayVars(environ []string) []string {
	var env []string
	var found bool
	for _, kv := range environ {
		name, value, _ := strings.Cut(kv, "=")
		// Skip $'...' values, which systemctl quotes for the shell.
		if value == "" || strings.HasPrefix(value, "$'") {
			continue
		}
		switch name {
		case "DISPLAY", "WAYLAND_DISPLAY":
			found = true
			env = append(env, kv)
		case "XAUTHORITY":
			env = append(env, kv)
		}
	}
	if !found {
		return nil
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

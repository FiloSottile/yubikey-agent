// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file or at
// https://developers.google.com/open-source/licenses/bsd

package main

import (
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
)

// clientEnviron returns the environment of the process at the other end of conn.
func clientEnviron(conn net.Conn) []string {
	c, ok := conn.(*net.UnixConn)
	if !ok {
		return nil
	}
	rc, err := c.SyscallConn()
	if err != nil {
		return nil
	}
	var cred *syscall.Ucred
	rc.Control(func(fd uintptr) {
		cred, _ = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	if cred == nil {
		return nil
	}
	env, _ := os.ReadFile(fmt.Sprintf("/proc/%d/environ", cred.Pid))
	return strings.Split(string(env), "\x00")
}

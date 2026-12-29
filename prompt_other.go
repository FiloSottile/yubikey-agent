// Copyright 2026 Filippo Valsorda
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file or at
// https://developers.google.com/open-source/licenses/bsd

//go:build !linux && !darwin

package main

import "net"

func clientEnviron(net.Conn) []string { return nil }

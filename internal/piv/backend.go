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

import "fmt"

// Backend provides access to smart card readers and connections.
// A [Client] with a nil Backend defaults to [PCSC].
type Backend interface {
	// Readers returns the names of all available smart card readers.
	Readers() ([]string, error)

	// Connect opens an exclusive connection to the card in the named reader.
	Connect(reader string) (Conn, error)
}

// Conn is an active connection to a smart card.
type Conn interface {
	// Begin starts an exclusive transaction on the card until End is called.
	Begin() error

	// End finishes the transaction started by Begin.
	End() error

	// Transmit sends a command APDU and returns the raw response APDU,
	// including the trailing two-byte status word.
	Transmit(cmd []byte) ([]byte, error)

	// Close disconnects from the card without resetting or powering it down,
	// leaving card state intact.
	Close() error
}

// PCSC returns a [Backend] backed by the system PC/SC service.
func PCSC() Backend { return pcsc{} }

type pcsc struct{}

func (pcsc) Readers() ([]string, error) {
	ctx, err := newSCContext()
	if err != nil {
		return nil, fmt.Errorf("connecting to pcsc: %w", err)
	}
	defer ctx.Close()
	return ctx.ListReaders()
}

func (pcsc) Connect(reader string) (Conn, error) {
	ctx, err := newSCContext()
	if err != nil {
		return nil, fmt.Errorf("connecting to smart card daemon: %w", err)
	}
	h, err := ctx.Connect(reader)
	if err != nil {
		ctx.Close()
		return nil, fmt.Errorf("connecting to smart card: %w", err)
	}
	return &pcscConn{ctx: ctx, h: h}, nil
}

type pcscConn struct {
	ctx *scContext
	h   *scHandle
}

func (c *pcscConn) Begin() error { return c.h.Begin() }

func (c *pcscConn) End() error { return c.h.End() }

func (c *pcscConn) Transmit(cmd []byte) ([]byte, error) { return c.h.Transmit(cmd) }

func (c *pcscConn) Close() error {
	err1 := c.h.Close()
	err2 := c.ctx.Close()
	if err1 == nil {
		return err2
	}
	return err1
}

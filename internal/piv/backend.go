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

	// Connect opens a connection to the card in the named reader.
	Connect(reader string, mode ShareMode) (Conn, error)
}

// ShareMode controls whether a card connection may be shared with other
// connections (corresponding to PC/SC SCardConnect share modes).
type ShareMode int

const (
	// Exclusive requires sole access to the card; connecting fails if any other
	// connection is open, and subsequent connections fail until this one closes.
	Exclusive ShareMode = iota
	// Shared allows concurrent shared connections from this or other processes.
	// All connections share the card's single session state.
	Shared
)

// Disposition specifies the action taken on the card when closing a connection
// (corresponding to PC/SC SCardDisconnect dispositions).
type Disposition int

const (
	// LeaveCard leaves the card powered and unmodified, preserving the selected
	// applet and PIN verification state for subsequent connections.
	LeaveCard Disposition = iota
	// ResetCard performs a warm reset of the card, clearing session state.
	ResetCard
	// UnpowerCard powers the card down (cold reset), clearing session state.
	UnpowerCard
)

// Conn is an active connection to a smart card.
type Conn interface {
	// Begin starts a card transaction until End is called, blocking commands
	// from other connections in the meantime.
	Begin() error

	// End finishes the transaction started by Begin.
	End() error

	// Transmit sends a command APDU and returns the raw response APDU,
	// including the trailing two-byte status word.
	Transmit(cmd []byte) ([]byte, error)

	// Close disconnects from the card and applies the given [Disposition].
	Close(d Disposition) error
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

func (pcsc) Connect(reader string, mode ShareMode) (Conn, error) {
	ctx, err := newSCContext()
	if err != nil {
		return nil, fmt.Errorf("connecting to smart card daemon: %w", err)
	}
	h, err := ctx.Connect(reader, mode)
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

func (c *pcscConn) Close(d Disposition) error {
	err1 := c.h.Close(d)
	err2 := c.ctx.Close()
	if err1 == nil {
		return err2
	}
	return err1
}

// Copyright 2020 Google LLC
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
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/rand"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"slices"
)

var (
	// DefaultPIN for the PIV applet. The PIN is used to change the Management Key,
	// and slots can optionally require it to perform signing operations.
	DefaultPIN = "123456"
	// DefaultPUK for the PIV applet. The PUK is only used to reset the PIN when
	// the card's PIN retries have been exhausted.
	DefaultPUK = "12345678"
	// DefaultManagementKey for the PIV applet. The Management Key is a Triple-DES
	// key required for slot actions such as generating keys, setting certificates,
	// and signing.
	DefaultManagementKey = []byte{
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
	}
)

// Cards lists all smart cards available via PC/SC interface. Card names are
// strings describing the key, such as "Yubico Yubikey NEO OTP+U2F+CCID 00 00".
//
// Card names depend on the operating system and what port a card is plugged
// into. To uniquely identify a card, use its serial number.
//
// See: https://ludovicrousseau.blogspot.com/2010/05/what-is-in-pcsc-reader-name.html
func Cards() ([]string, error) {
	var c Client
	return c.Cards()
}

const (
	// https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-78-4.pdf#page=17
	algTag     = 0x80
	alg3DES    = 0x03
	algAES128  = 0x08
	algAES192  = 0x0a
	algAES256  = 0x0c
	algRSA1024 = 0x06
	algRSA2048 = 0x07
	algRSA3072 = 0x05
	algRSA4096 = 0x16
	algECCP256 = 0x11
	algECCP384 = 0x14
	// non-standard; implemented by YubiKey 5.7.x. Previous versions supported
	// Ed25519 on SoloKeys with the value 0x22
	algEd25519 = 0xE0
	// ML-DSA, on YubiKey firmware 6.0 and later.
	// https://github.com/Yubico/yubikey-manager/blob/release/6.0.0-beta.1/crates/yubikit/src/piv.rs
	algMLDSA44 = 0xE2
	algMLDSA65 = 0xE3
	algMLDSA87 = 0xE4

	// https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-78-4.pdf#page=16
	keyAuthentication     = 0x9a
	keyCardManagement     = 0x9b
	keySignature          = 0x9c
	keyKeyManagement      = 0x9d
	keyCardAuthentication = 0x9e

	insVerify             = 0x20
	insChangeReference    = 0x24
	insResetRetry         = 0x2c
	insGenerateAsymmetric = 0x47
	insAuthenticate       = 0x87
	insGetData            = 0xcb
	insPutData            = 0xdb
	insSelectApplication  = 0xa4
	insGetResponseAPDU    = 0xc0

	// https://github.com/Yubico/yubico-piv-tool/blob/yubico-piv-tool-1.7.0/lib/ykpiv.h#L656
	insSetMGMKey     = 0xff
	insGetVersion    = 0xfd
	insReset         = 0xfb
	insSetPINRetries = 0xfa
	insAttest        = 0xf9
	insGetSerial     = 0xf8
	insGetMetadata   = 0xf7
)

// YubiKey is an open connection to a YubiKey smart card.
//
// Connections from [Client.Open] are exclusive and hold a transaction until
// Close. Connections from [Client.OpenShared] allow other processes to access
// the card between transactions started with [YubiKey.Begin].
//
// Call Close or CloseWith when done to release the connection.
type YubiKey struct {
	conn Conn
	tx   *scTx

	held bool // whether a transaction is currently active

	rand io.Reader

	// Used to determine how to access certain functionality.
	//
	// TODO: It's not clear what this actually communicates. Is this the
	// YubiKey's version or PIV version? A NEO reports v1.0.4. Figure this out
	// before exposing an API.
	version *version
}

// Close disconnects from the smart card with [LeaveCard], preserving card
// state (including PIN verification on YubiKey 5 until the card powers down).
func (yk *YubiKey) Close() error {
	return yk.CloseWith(LeaveCard)
}

// CloseWith ends the active transaction and disconnects from the smart card
// with the given [Disposition]. Passing [ResetCard] or [UnpowerCard] clears
// PIN verification and other volatile session state.
func (yk *YubiKey) CloseWith(d Disposition) error {
	// End the transaction first because macOS PC/SC ignores Close dispositions
	// while a transaction is still active.
	var endErr error
	if yk.held {
		endErr = yk.conn.End()
		yk.held = false
	}
	if err := yk.conn.Close(d); err != nil {
		return err
	}
	return endErr
}

// Begin starts a transaction on a shared connection from [Client.OpenShared].
// Until [YubiKey.End] is called, other connections block, preventing card state
// (selected applet and PIN verification) from changing mid-operation.
func (yk *YubiKey) Begin() error {
	if yk.held {
		return errors.New("piv: the connection already holds a transaction")
	}
	if err := yk.conn.Begin(); err != nil {
		return fmt.Errorf("beginning smart card transaction: %w", err)
	}
	yk.held = true
	return nil
}

// End ends the transaction started by [YubiKey.Begin].
func (yk *YubiKey) End() error {
	if !yk.held {
		return errors.New("piv: the connection holds no transaction")
	}
	yk.held = false
	if err := yk.conn.End(); err != nil {
		return fmt.Errorf("ending smart card transaction: %w", err)
	}
	return nil
}

// Select selects the PIV applet. Call this only when another connection has
// switched applets (see [ErrNotSelected]), because on firmware < 5.0.0
// re-selecting PIV clears PIN and management key authentication.
func (yk *YubiKey) Select() error {
	if err := ykSelectApplication(yk.tx, aidPIV[:]); err != nil {
		return fmt.Errorf("selecting piv applet: %w", err)
	}
	return nil
}

// Open connects to a YubiKey smart card.
func Open(card string) (*YubiKey, error) {
	var c Client
	return c.Open(card)
}

// Client lists and opens YubiKeys. The zero value uses [PCSC] and
// [crypto/rand.Reader], matching the top-level [Cards] and [Open] functions.
type Client struct {
	// Backend is the smart card transport. If nil, [PCSC] is used.
	Backend Backend

	// Rand is a cryptographic source of randomness used for card challenges.
	//
	// If nil, defaults to crypto.Rand.
	Rand io.Reader
}

func (c *Client) backend() Backend {
	if c.Backend != nil {
		return c.Backend
	}
	return PCSC()
}

// Cards lists available smart card readers from the client's backend.
func (c *Client) Cards() ([]string, error) {
	return c.backend().Readers()
}

// Open opens an exclusive connection to the YubiKey in the named reader and
// holds a transaction until Close.
func (c *Client) Open(card string) (*YubiKey, error) {
	return c.open(card, Exclusive)
}

// OpenShared opens a shared connection to the YubiKey in the named reader,
// selects the PIV applet, and releases the initial transaction. Callers should
// bracket command sequences with [YubiKey.Begin] and [YubiKey.End].
func (c *Client) OpenShared(card string) (*YubiKey, error) {
	yk, err := c.open(card, Shared)
	if err != nil {
		return nil, err
	}
	if err := yk.End(); err != nil {
		yk.Close()
		return nil, err
	}
	return yk, nil
}

func (c *Client) open(card string, mode ShareMode) (*YubiKey, error) {
	conn, err := c.backend().Connect(card, mode)
	if err != nil {
		return nil, err
	}
	if err := conn.Begin(); err != nil {
		conn.Close(LeaveCard)
		return nil, fmt.Errorf("beginning smart card transaction: %w", err)
	}
	tx := &scTx{conn}
	if err := ykSelectApplication(tx, aidPIV[:]); err != nil {
		conn.Close(LeaveCard)
		return nil, fmt.Errorf("selecting piv applet: %w", err)
	}

	yk := &YubiKey{conn: conn, tx: tx, held: true}
	v, err := ykVersion(yk.tx)
	if err != nil {
		yk.Close()
		return nil, fmt.Errorf("getting yubikey version: %w", err)
	}
	yk.version = v
	if c.Rand != nil {
		yk.rand = c.Rand
	} else {
		yk.rand = rand.Reader
	}
	return yk, nil
}

// Version returns the firmware version of the YubiKey. For YubiKeys >= 4.0.0,
// this is reported by the PIV applet.
//
// Older YubiKeys return values that aren't directly related to the YubiKey
// version. For example, 3rd generation YubiKeys report 1.0.X.
//
// On pre-release firmware, the PIV applet reports 0.0.1, so the first call to
// Version queries the management applet instead. Switching applets clears any
// active PIN verification and management key authentication.
func (yk *YubiKey) Version() (Version, error) {
	if *yk.version == prereleaseVersion {
		v, err := ykPrereleaseVersion(yk.tx)
		if err != nil {
			return Version{}, fmt.Errorf("getting yubikey version: %w", err)
		}
		yk.version = v
	}
	return Version{
		Major: int(yk.version.major),
		Minor: int(yk.version.minor),
		Patch: int(yk.version.patch),
	}, nil
}

// PINDefault reports whether the PIN is still set to its factory default,
// without consuming a retry. Returns an error wrapping [errors.ErrUnsupported]
// on firmware < 5.3.0.
func (yk *YubiKey) PINDefault() (bool, error) {
	return ykDefault(yk.tx, 0x80)
}

// PUKDefault reports whether the PUK is still set to its factory default,
// without consuming a retry. Returns an error wrapping [errors.ErrUnsupported]
// on firmware < 5.3.0.
func (yk *YubiKey) PUKDefault() (bool, error) {
	return ykDefault(yk.tx, 0x81)
}

// ykDefault queries GET METADATA for PIN (0x80) or PUK (0x81) default status.
func ykDefault(tx *scTx, reference byte) (bool, error) {
	// https://developers.yubico.com/PIV/Introduction/Yubico_extensions.html#_get_metadata
	resp, err := tx.Transmit(apdu{instruction: insGetMetadata, param2: reference})
	if noMetadata(err) {
		return false, fmt.Errorf("PIN metadata: %w", errors.ErrUnsupported)
	}
	if err != nil {
		return false, fmt.Errorf("command failed: %w", err)
	}
	// Tag 0x05: 0x01 = default, 0x00 = changed.
	isDefault, err := findTLVTag(resp, 0x05)
	if err != nil || len(isDefault) != 1 {
		return false, errors.New("unexpected PIN metadata")
	}
	return isDefault[0] != 0, nil
}

// Ping checks that the card is still reachable on this connection by sending
// GET VERSION, which does not alter card state or PIN verification.
func (yk *YubiKey) Ping() error {
	_, err := ykVersion(yk.tx)
	return err
}

// Serial returns the YubiKey's serial number.
//
// On YubiKeys older than 5.0.0, this temporarily switches to the OTP applet,
// which clears any active PIN verification and management key authentication.
func (yk *YubiKey) Serial() (uint32, error) {
	return ykSerial(yk.tx)
}

func encodePIN(pin string) ([]byte, error) {
	data := []byte(pin)
	if len(data) == 0 {
		return nil, fmt.Errorf("pin cannot be empty")
	}
	if len(data) > 8 {
		return nil, fmt.Errorf("pin longer than 8 bytes")
	}

	// apply padding
	// 2.4 Security Architecture
	// 2.4.3 Authentication of an Individual
	// https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-73-4.pdf#page=88
	for i := len(data); i < 8; i++ {
		data = append(data, 0xff)
	}
	return data, nil
}

// VerifyPIN attempts to authenticate against the card with the provided PIN.
//
// PIN authentication for other operations are handled separately, and VerifyPIN
// does not need to be called before those methods.
//
// After a specific number of authentication attemps with an invalid PIN,
// usually 3, the PIN will become block and refuse further attempts. At that
// point the PUK must be used to unblock the PIN.
//
// Use DefaultPIN if the PIN hasn't been set.
func (yk *YubiKey) VerifyPIN(pin string) error {
	return ykLogin(yk.tx, pin)
}

// VerifyBiometrics performs biometric user verification (YubiKey Bio) for PIV.
// When using PINPolicyMatchOnce, call this once per session before signing or
// decrypting. When using PINPolicyMatchAlways, call this before every signing
// or decrypting operation.
func (yk *YubiKey) VerifyBiometrics() error {
	return ykVerifyUV(yk.tx)
}

func ykLogin(tx *scTx, pin string) error {
	data, err := encodePIN(pin)
	if err != nil {
		return err
	}

	// 3.2 PIV Card Application Card Commands for Authentication
	// 3.2.1 VERIFY Card Command
	// https://csrc.nist.gov/CSRC/media/Publications/sp/800-73/4/archive/2015-05-29/documents/sp800_73-4_pt2_draft.pdf#page=20
	// https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-73-4.pdf#page=86
	cmd := apdu{instruction: insVerify, param2: 0x80, data: data}
	if _, err := tx.Transmit(cmd); err != nil {
		return fmt.Errorf("verify pin: %w", err)
	}
	return nil
}

func ykVerifyUV(tx *scTx) error {
	// 6.4.4 VERIFY UV Command
	// https://docs.yubico.com/yesdk/users-manual/application-piv/apdu/verify-uv.html
	cmd := apdu{instruction: insVerify, param2: 0x96, data: []byte{0x03, 0x00}}
	if _, err := tx.Transmit(cmd); err != nil {
		return fmt.Errorf("verify uv: %w", err)
	}
	return nil
}

// PINStatus describes the card's current PIN verification state.
type PINStatus struct {
	// Verified reports whether the PIN is currently verified. Note that keys
	// with [PINPolicyAlways] still require a fresh VerifyPIN before each use.
	Verified bool
	// Retries is the remaining PIN retry count when Verified is false (0 if
	// blocked).
	Retries int
}

// ErrNotSelected is returned by [YubiKey.PINStatus] when another connection
// has selected a non-PIV applet.
var ErrNotSelected = errors.New("the PIV application is not selected")

// PINStatus queries PIN verification state without modifying card state.
// If the error wraps [ErrNotSelected], call [YubiKey.Select] and retry.
func (yk *YubiKey) PINStatus() (PINStatus, error) {
	_, err := yk.tx.Transmit(apdu{instruction: insVerify, param2: 0x80})
	if err == nil {
		return PINStatus{Verified: true}, nil
	}
	var auth AuthErr
	if errors.As(err, &auth) {
		return PINStatus{Retries: auth.Retries}, nil
	}
	// Non-PIV applets reject PIV's empty VERIFY with 6D00, 6B00, or 6982.
	var status *apduErr
	if errors.As(err, &status) {
		return PINStatus{}, fmt.Errorf("%w: %w", ErrNotSelected, err)
	}
	return PINStatus{}, err
}

// PINRetries reads the remaining PIN retry count from PIN metadata. Unlike
// [YubiKey.PINStatus], this works even while the PIN is verified. Returns an
// error wrapping [errors.ErrUnsupported] on firmware < 5.3.0 (no GET METADATA).
func (yk *YubiKey) PINRetries() (int, error) {
	// https://developers.yubico.com/PIV/Introduction/Yubico_extensions.html#_get_metadata
	resp, err := yk.tx.Transmit(apdu{instruction: insGetMetadata, param2: 0x80})
	if noMetadata(err) {
		return 0, fmt.Errorf("PIN metadata: %w", errors.ErrUnsupported)
	}
	if err != nil {
		return 0, fmt.Errorf("command failed: %w", err)
	}
	// Tag 0x06 encodes [totalTries, remainingTries].
	retries, err := findTLVTag(resp, 0x06)
	if err != nil || len(retries) != 2 {
		return 0, errors.New("unexpected PIN metadata")
	}
	return int(retries[1]), nil
}

// Retries returns the number of attempts remaining to enter the correct PIN.
func (yk *YubiKey) Retries() (int, error) {
	return ykPINRetries(yk.tx)
}

func ykPINRetries(tx *scTx) (int, error) {
	cmd := apdu{instruction: insVerify, param2: 0x80}
	_, err := tx.Transmit(cmd)
	if err == nil {
		return 0, fmt.Errorf("expected error code from empty pin")
	}
	var e AuthErr
	if errors.As(err, &e) {
		return e.Retries, nil
	}
	return 0, fmt.Errorf("invalid response: %w", err)
}

// Reset resets the YubiKey PIV applet to its factory settings, wiping all slots
// and resetting the PIN, PUK, and Management Key to their default values. This
// does NOT affect data on other applets, such as GPG or U2F.
func (yk *YubiKey) Reset() error {
	return ykReset(yk.tx, yk.rand)
}

func ykReset(tx *scTx, r io.Reader) error {
	// Reset only works if both the PIN and PUK are blocked. Before resetting,
	// try the wrong PIN and PUK multiple times to block them.

	maxPIN := big.NewInt(100_000_000)
	pinInt, err := rand.Int(r, maxPIN)
	if err != nil {
		return fmt.Errorf("generating random pin: %v", err)
	}
	pukInt, err := rand.Int(r, maxPIN)
	if err != nil {
		return fmt.Errorf("generating random puk: %v", err)
	}

	pin := fmt.Sprintf("%08d", pinInt)
	puk := fmt.Sprintf("%08d", pukInt)

	for {
		err := ykLogin(tx, pin)
		if err == nil {
			// TODO: do we care about a 1/100million chance?
			return fmt.Errorf("expected error with random pin")
		}
		var e AuthErr
		if !errors.As(err, &e) {
			return fmt.Errorf("blocking pin: %w", err)
		}
		if e.Retries == 0 {
			break
		}
	}

	for {
		err := ykChangePUK(tx, puk, puk)
		if err == nil {
			// TODO: do we care about a 1/100million chance?
			return fmt.Errorf("expected error with random puk")
		}
		var e AuthErr
		if !errors.As(err, &e) {
			return fmt.Errorf("blocking puk: %w", err)
		}
		if e.Retries == 0 {
			break
		}
	}

	cmd := apdu{instruction: insReset}
	if _, err := tx.Transmit(cmd); err != nil {
		return fmt.Errorf("reseting yubikey: %w", err)
	}
	return nil
}

type version struct {
	major byte
	minor byte
	patch byte
}

// AuthenticateManagementKey authenticates with key without modifying card
// state. Methods that require management key access authenticate automatically;
// this method lets callers probe whether key is valid (there is no retry limit).
//
// A wrong key returns an error wrapping [ErrSecurityStatus] and clears any
// previous management key authentication.
func (yk *YubiKey) AuthenticateManagementKey(key []byte) error {
	return ykAuthenticate(yk.tx, key, yk.rand)
}

var (
	// Smartcard Application IDs for YubiKeys.
	//
	// https://github.com/Yubico/yubico-piv-tool/blob/yubico-piv-tool-1.7.0/lib/ykpiv.c#L1877
	// https://github.com/Yubico/yubico-piv-tool/blob/yubico-piv-tool-1.7.0/lib/ykpiv.c#L108-L110
	// https://github.com/Yubico/yubico-piv-tool/blob/yubico-piv-tool-1.7.0/lib/ykpiv.c#L1117

	aidManagement = [...]byte{0xa0, 0x00, 0x00, 0x05, 0x27, 0x47, 0x11, 0x17}
	aidPIV        = [...]byte{0xa0, 0x00, 0x00, 0x03, 0x08}
	aidYubiKey    = [...]byte{0xa0, 0x00, 0x00, 0x05, 0x27, 0x20, 0x01, 0x01}
)

var managementKeyLengthMap = map[byte]int{
	alg3DES:   24,
	algAES128: 16,
	algAES192: 24,
	algAES256: 32,
}

func ykAuthenticate(tx *scTx, key []byte, rand io.Reader) error {
	// https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-73-4.pdf#page=92
	// https://tsapps.nist.gov/publication/get_pdf.cfm?pub_id=918402#page=114

	// Query slot metadata for the management key algorithm (>= 5.3.0), falling
	// back to 3DES if GET METADATA is unsupported (6D00).
	var managementKeyType byte
	cmd := apdu{
		instruction: insGetMetadata,
		param1:      0x00,
		param2:      keyCardManagement,
	}
	resp, err := tx.Transmit(cmd)
	switch {
	case noMetadata(err):
		managementKeyType = alg3DES
	case err != nil:
		return fmt.Errorf("determining key management type: %w", err)
	case len(resp) < 3:
		return fmt.Errorf("determining key management type: metadata of %d bytes", len(resp))
	default:
		managementKeyType = resp[2]
	}

	// set challengeLength based on managementKeyType
	var challengeLength byte
	switch managementKeyType {
	case algAES128, algAES192, algAES256:
		challengeLength = 16
	default:
		// default fallback to 3DES
		managementKeyType = alg3DES
		challengeLength = 8
	}
	// Treat a length mismatch as an authentication failure, matching a wrong
	// key of the expected length.
	if len(key) != managementKeyLengthMap[managementKeyType] {
		return fmt.Errorf("%w: invalid management key length: %d bytes (expected %d)", ErrSecurityStatus, len(key), managementKeyLengthMap[managementKeyType])
	}

	// request a witness
	cmd = apdu{
		instruction: insAuthenticate,
		param1:      managementKeyType,
		param2:      keyCardManagement,
		data: []byte{
			0x7c, // Dynamic Authentication Template tag
			0x02, // Length of object
			0x80, // 'Witness'
			0x00, // Return encrypted random
		},
	}
	resp, err = tx.Transmit(cmd)
	if err != nil {
		return fmt.Errorf("get auth challenge: %w", err)
	}
	if n := len(resp); n < 4+int(challengeLength) {
		return fmt.Errorf("challenge didn't return enough bytes: %d", n)
	}
	if !bytes.Equal(resp[:4], []byte{
		0x7c,
		challengeLength + 2,
		0x80,            // 'Witness'
		challengeLength, // Tag length
	}) {
		return fmt.Errorf("invalid authentication object header: %x", resp[:4])
	}

	var block cipher.Block
	switch managementKeyType {
	case algAES128, algAES192, algAES256:
		block, err = aes.NewCipher(key[:])
		if err != nil {
			return fmt.Errorf("creating aes block cipher: %v", err)
		}
	default:
		block, err = des.NewTripleDESCipher(key[:])
		if err != nil {
			return fmt.Errorf("creating des block cipher: %v", err)
		}
	}

	cardChallenge := resp[4 : 4+challengeLength]
	cardResponse := make([]byte, challengeLength)

	block.Decrypt(cardResponse, cardChallenge)

	challenge := make([]byte, challengeLength)
	if _, err := io.ReadFull(rand, challenge); err != nil {
		return fmt.Errorf("reading rand data: %v", err)
	}
	response := make([]byte, challengeLength)
	block.Encrypt(response, challenge)

	data := []byte{
		0x7c, // Dynamic Authentication Template tag
		(challengeLength + 2) * 2,
		0x80,            // 'Witness'
		challengeLength, // Tag length
	}
	data = append(data, cardResponse...)
	data = append(data,
		0x81,            // 'Challenge'
		challengeLength, // Tag length
	)
	data = append(data, challenge...)

	cmd = apdu{
		instruction: insAuthenticate,
		param1:      managementKeyType,
		param2:      keyCardManagement,
		data:        data,
	}
	resp, err = tx.Transmit(cmd)
	if err != nil {
		return fmt.Errorf("auth challenge: %w", err)
	}
	if n := len(resp); n < 4+int(challengeLength) {
		return fmt.Errorf("challenge response didn't return enough bytes: %d", n)
	}
	if !bytes.Equal(resp[:4], []byte{
		0x7c,
		challengeLength + 2,
		0x82, // 'Response'
		challengeLength,
	}) {
		return fmt.Errorf("response invalid authentication object header: %x", resp[:4])
	}
	if !bytes.Equal(resp[4:4+challengeLength], response) {
		return fmt.Errorf("challenge failed")
	}

	return nil
}

// SetManagementKey updates the management key to newKey.
//
// A 24-byte key is stored as 3DES (parity bits are ignored) for compatibility
// with tools like age-plugin-yubikey, falling back to AES-192 on firmware
// without 3DES (such as YubiKey 6). 16- and 32-byte keys use AES-128 and
// AES-256 (requiring firmware >= 5.4.0).
//
//	var newKey [24]byte
//	if _, err := io.ReadFull(rand.Reader, newKey[:]); err != nil {
//		// ...
//	}
//	if err := yk.SetManagementKey(piv.DefaultManagementKey, newKey[:]); err != nil {
//		// ...
//	}
func (yk *YubiKey) SetManagementKey(oldKey, newKey []byte) error {
	if err := ykAuthenticate(yk.tx, oldKey, yk.rand); err != nil {
		return fmt.Errorf("authenticating with old key: %w", err)
	}
	if err := ykSetManagementKey(yk.tx, newKey, false); err != nil {
		return err
	}
	return nil
}

// ykSetManagementKey updates the management key to a new key. This requires
// authenticating with the existing management key.
func ykSetManagementKey(tx *scTx, key []byte, touch bool) error {
	// Unsupported algorithms fail with SW 6A80 (incorrect data): AES on
	// firmware < 5.4.0, and 3DES on YubiKey 6.
	var managementKeyTypes []byte
	switch len(key) {
	case 16:
		managementKeyTypes = []byte{algAES128}
	case 24:
		managementKeyTypes = []byte{alg3DES, algAES192}
	case 32:
		managementKeyTypes = []byte{algAES256}
	default:
		return fmt.Errorf("invalid new management key length: %d bytes (expected 16, 24, or 32)", len(key))
	}
	var err error
	for _, managementKeyType := range managementKeyTypes {
		cmd := apdu{
			instruction: insSetMGMKey,
			param1:      0xff,
			param2:      0xff,
			data: append([]byte{
				managementKeyType, keyCardManagement, byte(len(key)),
			}, key[:]...),
		}
		if touch {
			cmd.param2 = 0xfe
		}
		if _, err = tx.Transmit(cmd); !isStatus(err, 0x6a, 0x80) {
			break
		}
	}
	if err != nil {
		return fmt.Errorf("command failed: %w", err)
	}
	return nil
}

// noMetadata reports whether err indicates that the card does not support
// GET METADATA: SW 6D00 (instruction not supported, as on firmware < 5.3.0)
// or SW 6A81 (function not supported, per github.com/igloo22225/lugh).
func noMetadata(err error) bool {
	return isStatus(err, 0x6d, 0x00) || isStatus(err, 0x6a, 0x81)
}

// isStatus reports whether err wraps an apduErr with status word sw1/sw2.
func isStatus(err error, sw1, sw2 byte) bool {
	var e *apduErr
	return errors.As(err, &e) && e.sw1 == sw1 && e.sw2 == sw2
}

// SetPIN updates the PIN to a new value. For compatibility, PINs should be 1-8
// numeric characters.
//
// To generate a new PIN, use the crypto/rand package.
//
//	// Generate a 6 character PIN.
//	newPINInt, err := rand.Int(rand.Reader, bit.NewInt(1_000_000))
//	if err != nil {
//		// ...
//	}
//	// Format with leading zeros.
//	newPIN := fmt.Sprintf("%06d", newPINInt)
//	if err := yk.SetPIN(piv.DefaultPIN, newPIN); err != nil {
//		// ...
//	}
func (yk *YubiKey) SetPIN(oldPIN, newPIN string) error {
	return ykChangePIN(yk.tx, oldPIN, newPIN)
}

func ykChangePIN(tx *scTx, oldPIN, newPIN string) error {
	oldPINData, err := encodePIN(oldPIN)
	if err != nil {
		return fmt.Errorf("encoding old pin: %v", err)
	}
	newPINData, err := encodePIN(newPIN)
	if err != nil {
		return fmt.Errorf("encoding new pin: %v", err)
	}
	cmd := apdu{
		instruction: insChangeReference,
		param2:      0x80,
		data:        append(oldPINData, newPINData...),
	}
	_, err = tx.Transmit(cmd)
	return err
}

// Unblock unblocks the PIN, setting it to a new value.
func (yk *YubiKey) Unblock(puk, newPIN string) error {
	return ykUnblockPIN(yk.tx, puk, newPIN)
}

func ykUnblockPIN(tx *scTx, puk, newPIN string) error {
	pukData, err := encodePIN(puk)
	if err != nil {
		return fmt.Errorf("encoding puk: %v", err)
	}
	newPINData, err := encodePIN(newPIN)
	if err != nil {
		return fmt.Errorf("encoding new pin: %v", err)
	}
	cmd := apdu{
		instruction: insResetRetry,
		param2:      0x80,
		data:        append(pukData, newPINData...),
	}
	_, err = tx.Transmit(cmd)
	return err
}

// SetPUK updates the PUK to a new value. For compatibility, PUKs should be 1-8
// numeric characters.
//
// To generate a new PUK, use the crypto/rand package.
//
//	// Generate a 8 character PUK.
//	newPUKInt, err := rand.Int(rand.Reader, big.NewInt(100_000_000))
//	if err != nil {
//		// ...
//	}
//	// Format with leading zeros.
//	newPUK := fmt.Sprintf("%08d", newPUKInt)
//	if err := yk.SetPUK(piv.DefaultPUK, newPUK); err != nil {
//		// ...
//	}
func (yk *YubiKey) SetPUK(oldPUK, newPUK string) error {
	return ykChangePUK(yk.tx, oldPUK, newPUK)
}

func ykChangePUK(tx *scTx, oldPUK, newPUK string) error {
	oldPUKData, err := encodePIN(oldPUK)
	if err != nil {
		return fmt.Errorf("encoding old puk: %v", err)
	}
	newPUKData, err := encodePIN(newPUK)
	if err != nil {
		return fmt.Errorf("encoding new puk: %v", err)
	}
	cmd := apdu{
		instruction: insChangeReference,
		param2:      0x81,
		data:        append(oldPUKData, newPUKData...),
	}
	_, err = tx.Transmit(cmd)
	return err
}

// SetRetries sets the allowed retry count for the PIN and the PUK.
//
// Yubikeys allows one byte for storing each, allowed values are 1-255. In instances of greater
// than 15 retries remaining, the remaining count will show 15 as Yubikeys only have 4 bits in
// the response for remaining retries.
//
// IMPORTANT NOTE: Changing the retries on Yubikeys RESETS THE PIN AND PUK TO THEIR DEFAULTS!
// If you use SetRetries, it is *highly* recommended that you follow it with SetPIN and SetPUK.
// https://docs.yubico.com/yesdk/users-manual/application-piv/commands.html#set-pin-retries
//
//	if err := yk.SetRetries(piv.DefaultManagementKey, piv.DefaultPIN, 5, 4); err != nil {
//		// ...
//	}
func (yk *YubiKey) SetRetries(managementKey []byte, pin string, pinRetries int, pukRetries int) error {
	return ykSetRetries(yk.tx, managementKey, pin, pinRetries, pukRetries, yk.rand)
}

func ykSetRetries(tx *scTx, managementKey []byte, pin string, pinRetries int, pukRetries int, rand io.Reader) error {
	if pinRetries < 1 || pukRetries < 1 || pinRetries > 255 || pukRetries > 255 {
		return fmt.Errorf("pinRetries and pukRetries must both be in range 1 - 255")
	}

	// NOTE: this action requires the management key AND PIN to be authenticated on
	// the same transaction. It doesn't work otherwise.
	if err := ykAuthenticate(tx, managementKey, rand); err != nil {
		return fmt.Errorf("authenticating with management key: %w", err)
	}
	if err := ykLogin(tx, pin); err != nil {
		return fmt.Errorf("authenticating with pin: %w", err)
	}
	cmd := apdu{
		instruction: insSetPINRetries,
		param1:      byte(pinRetries),
		param2:      byte(pukRetries),
	}
	if _, err := tx.Transmit(cmd); err != nil {
		return fmt.Errorf("command failed: %w", err)
	}
	return nil
}

func ykSelectApplication(tx *scTx, id []byte) error {
	cmd := apdu{
		instruction: insSelectApplication,
		param1:      0x04,
		data:        id[:],
	}
	if _, err := tx.Transmit(cmd); err != nil {
		return fmt.Errorf("command failed: %w", err)
	}
	return nil
}

func ykVersion(tx *scTx) (*version, error) {
	cmd := apdu{
		instruction: insGetVersion,
	}
	resp, err := tx.Transmit(cmd)
	if err != nil {
		return nil, fmt.Errorf("command failed: %w", err)
	}
	if n := len(resp); n != 3 {
		return nil, fmt.Errorf("expected response to have 3 bytes, got: %d", n)
	}
	return &version{resp[0], resp[1], resp[2]}, nil
}

// prereleaseVersion is the sentinel version reported by applets on pre-release
// YubiKey firmware.
var prereleaseVersion = version{0, 0, 1}

// ykPrereleaseVersion reads the real firmware version from the management
// applet's device info, matching resolve_dev_version in yubikey-manager.
//
// https://github.com/Yubico/yubikey-manager/blob/release/6.0.0-beta.1/crates/yubikit/src/management.rs
func ykPrereleaseVersion(tx *scTx) (v *version, err error) {
	const (
		insReadConfig       = 0x1d
		tagMoreData         = 0x10
		tagVersionQualifier = 0x19
		tagQualifierVersion = 0x01
	)
	if err := ykSelectApplication(tx, aidManagement[:]); err != nil {
		return nil, fmt.Errorf("selecting management applet: %w", err)
	}
	defer func() {
		if selErr := ykSelectApplication(tx, aidPIV[:]); selErr != nil && err == nil {
			v, err = nil, fmt.Errorf("selecting piv applet: %w", selErr)
		}
	}()
	// Device info is paginated; tagMoreData reports how many pages remain.
	for page, more := 0, 1; more > 0 && page <= 0xff; page++ {
		more--
		resp, err := tx.Transmit(apdu{instruction: insReadConfig, param1: byte(page)})
		if err != nil {
			return nil, fmt.Errorf("reading device info: %w", err)
		}
		if len(resp) < 1 || int(resp[0]) != len(resp)-1 {
			return nil, errors.New("invalid device info length")
		}
		info := resp[1:]
		if m, err := findTLVTag(info, tagMoreData); err == nil && len(m) > 0 {
			more = int(m[len(m)-1])
		}
		qualifier, err := findTLVTag(info, tagVersionQualifier)
		if err == errTagNotFound {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("parsing device info: %w", err)
		}
		b, err := findTLVTag(qualifier, tagQualifierVersion)
		if err != nil || len(b) != 3 {
			return nil, errors.New("invalid version qualifier in device info")
		}
		if v := (version{b[0], b[1], b[2]}); v != prereleaseVersion {
			return &v, nil
		}
		break
	}
	return nil, errors.New("device info doesn't have the version of the pre-release firmware")
}

func ykSerial(tx *scTx) (uint32, error) {
	resp, err := tx.Transmit(apdu{instruction: insGetSerial})
	if isStatus(err, 0x6d, 0x00) {
		// Firmware < 5.0 lacks GET SERIAL in the PIV applet; fall back to the
		// YubiKey/OTP applet.
		if err := ykSelectApplication(tx, aidYubiKey[:]); err != nil {
			return 0, fmt.Errorf("selecting yubikey applet: %w", err)
		}
		defer ykSelectApplication(tx, aidPIV[:])
		resp, err = tx.Transmit(apdu{instruction: 0x01, param1: 0x10})
	}
	if err != nil {
		return 0, fmt.Errorf("smart card command: %w", err)
	}
	if n := len(resp); n != 4 {
		return 0, fmt.Errorf("expected 4 byte serial number, got %d", n)
	}
	return binary.BigEndian.Uint32(resp), nil
}

// Metadata returns protected data stored on the card. This can be used to
// retrieve PIN protected management keys.
func (yk *YubiKey) Metadata(pin string) (*Metadata, error) {
	m, err := ykGetProtectedMetadata(yk.tx, pin)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return &Metadata{}, nil
		}
		return nil, err
	}
	return m, nil
}

// SetMetadata sets PIN protected metadata on the key. This is primarily to
// store the management key on the smart card instead of managing the PIN and
// management key seperately.
func (yk *YubiKey) SetMetadata(key []byte, m *Metadata) error {
	return ykSetProtectedMetadata(yk.tx, key, m, yk.rand)
}

// Object reads the raw PIV data object identified by id (e.g., 0x5fc109).
// Returns an error wrapping [ErrNotFound] if absent, or [ErrSecurityStatus]
// if the object requires PIN verification.
func (yk *YubiKey) Object(id uint32) ([]byte, error) {
	resp, err := yk.tx.Transmit(apdu{
		instruction: insGetData,
		param1:      0x3f,
		param2:      0xff,
		data:        []byte{0x5c, 0x03, byte(id >> 16), byte(id >> 8), byte(id)},
	})
	if err != nil {
		return nil, fmt.Errorf("command failed: %w", err)
	}
	obj, _, err := unmarshalASN1(resp, 1, 0x13) // tag 0x53
	if err != nil {
		return nil, fmt.Errorf("unmarshaling response: %v", err)
	}
	return obj, nil
}

// SetObject writes a non-empty PIV data object identified by id using the
// management key. Empty data is rejected because PUT DATA with empty value
// deletes the object.
//
// Caution: on YubiKey 4 and YubiKey 5 firmware before 5.4.3 (reported on 5.2.4
// and 5.4.2, fixed in 5.4.3), overwriting or deleting an existing object
// crashes the card and deletes that object if any object written after it
// exceeds 2805 bytes. The card stops answering for 0.3 to 4.4 seconds (and
// occasionally hangs on the next command until replugged). Once crashed,
// modifying or deleting any existing object crashes the card again until a PIV
// reset, though writing new objects still works.
//
// https://github.com/igloo22225/lugh/blob/c12b3a39f4eec80b945b88297cfbeb29be5580665300f71b46b0e974cfd2a983/docs/piv-setup-and-recovery.md
func (yk *YubiKey) SetObject(key []byte, id uint32, data []byte) error {
	if len(data) == 0 {
		return errors.New("empty data object")
	}
	if err := ykAuthenticate(yk.tx, key, yk.rand); err != nil {
		return fmt.Errorf("authenticating with management key: %w", err)
	}
	_, err := yk.tx.Transmit(apdu{
		instruction: insPutData,
		param1:      0x3f,
		param2:      0xff,
		data: append([]byte{0x5c, 0x03, byte(id >> 16), byte(id >> 8), byte(id)},
			marshalASN1(0x53, data)...),
	})
	if err != nil {
		return fmt.Errorf("command failed: %w", err)
	}
	return nil
}

// DeleteObject removes the PIV data object identified by id using the
// management key.
//
// Caution: as with [YubiKey.SetObject], deleting an object on firmware < 5.4.3
// crashes the card if any object written after it exceeds 2805 bytes.
func (yk *YubiKey) DeleteObject(key []byte, id uint32) error {
	if err := ykAuthenticate(yk.tx, key, yk.rand); err != nil {
		return fmt.Errorf("authenticating with management key: %w", err)
	}
	_, err := yk.tx.Transmit(apdu{
		instruction: insPutData,
		param1:      0x3f,
		param2:      0xff,
		data:        []byte{0x5c, 0x03, byte(id >> 16), byte(id >> 8), byte(id), 0x53, 0x00},
	})
	if err != nil {
		return fmt.Errorf("command failed: %w", err)
	}
	return nil
}

// ManagementKeyStored reports whether YubiKey Manager's pivman data object
// (0x5FFF00) flags the management key as stored in PIN-protected [Metadata].
func (yk *YubiKey) ManagementKeyStored() (bool, error) {
	obj, err := ykGetPivmanData(yk.tx)
	if err != nil {
		return false, err
	}
	_, stored, err := pivmanSetStored(obj)
	return stored, err
}

// SetManagementKeyStored sets the stored-management-key flag in YubiKey
// Manager's pivman data object (0x5FFF00) while preserving any other entries.
// If the flag is already set, it returns nil without authenticating or writing.
func (yk *YubiKey) SetManagementKeyStored(key []byte) error {
	obj, err := ykGetPivmanData(yk.tx)
	if err != nil {
		return err
	}
	obj, stored, err := pivmanSetStored(obj)
	if err != nil || stored {
		return err
	}
	if err := ykAuthenticate(yk.tx, key, yk.rand); err != nil {
		return fmt.Errorf("authenticating with key: %w", err)
	}
	cmd := apdu{
		instruction: insPutData,
		param1:      0x3f,
		param2:      0xff,
		data:        append(slices.Clone(pivmanDataTagList), marshalASN1(0x53, obj)...),
	}
	if _, err := yk.tx.Transmit(cmd); err != nil {
		return fmt.Errorf("command failed: %w", err)
	}
	return nil
}

// pivmanDataTagList selects the data object 5FFF00, where YubiKey Manager
// keeps what it knows about the PIN, the PUK and the management key.
//
// https://github.com/Yubico/yubikey-manager/blob/5.5.1/ykman/piv.py
var pivmanDataTagList = []byte{0x5c, 0x03, 0x5f, 0xff, 0x00}

// ykGetPivmanData returns the content of the YubiKey Manager data object, or
// nil if the card has none.
func ykGetPivmanData(tx *scTx) ([]byte, error) {
	cmd := apdu{
		instruction: insGetData,
		param1:      0x3f,
		param2:      0xff,
		data:        pivmanDataTagList,
	}
	resp, err := tx.Transmit(cmd)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("command failed: %w", err)
	}
	obj, _, err := unmarshalASN1(resp, 1, 0x13) // tag 0x53
	if err != nil {
		return nil, fmt.Errorf("unmarshaling response: %v", err)
	}
	return obj, nil
}

// pivmanSetStored sets bit 0x02 (PIN-protected management key) in the pivman
// data object 80 { 81 flags, 82 salt, 83 timestamp }, preserving other entries.
// If the bit is already set, had is true and obj is returned unchanged.
func pivmanSetStored(obj []byte) (out []byte, had bool, err error) {
	const flagStored = 0x02
	var flags byte
	var others []byte
	if len(obj) > 0 {
		var outer asn1.RawValue
		rest, err := asn1.Unmarshal(obj, &outer)
		if err != nil || len(rest) > 0 || outer.Class != asn1.ClassContextSpecific || outer.Tag != 0 {
			return nil, false, errors.New("unexpected content in the YubiKey Manager data object")
		}
		for b := outer.Bytes; len(b) > 0; {
			var v asn1.RawValue
			if b, err = asn1.Unmarshal(b, &v); err != nil {
				return nil, false, errors.New("unexpected content in the YubiKey Manager data object")
			}
			if v.Class != asn1.ClassContextSpecific || v.Tag != 1 {
				others = append(others, v.FullBytes...)
				continue
			}
			if len(v.Bytes) != 1 {
				return nil, false, errors.New("unexpected flags in the YubiKey Manager data object")
			}
			flags = v.Bytes[0]
		}
	}
	if flags&flagStored != 0 {
		return obj, true, nil
	}
	content := append([]byte{0x81, 0x01, flags | flagStored}, others...)
	return marshalASN1(0x80, content), false, nil
}

// Metadata holds protected metadata. This is primarily used by YubiKey manager
// to implement PIN protect management keys, storing management keys on the card
// guarded by the PIN.
type Metadata struct {
	// ManagementKey is the management key stored directly on the YubiKey.
	ManagementKey *[]byte

	// raw, if not nil, is the full bytes
	raw []byte
}

func (m *Metadata) marshal() ([]byte, error) {
	if m.raw == nil {
		if m.ManagementKey == nil {
			return []byte{0x88, 0x00}, nil
		}
		return append([]byte{
			0x88,
			26,
			0x89,
			24,
		}, *m.ManagementKey...), nil
	}

	if m.ManagementKey == nil {
		return m.raw, nil
	}

	var metadata asn1.RawValue
	if _, err := asn1.Unmarshal(m.raw, &metadata); err != nil {
		return nil, fmt.Errorf("updating metadata: %v", err)
	}
	if !bytes.HasPrefix(metadata.FullBytes, []byte{0x88}) {
		return nil, fmt.Errorf("expected tag: 0x88")
	}
	raw := metadata.Bytes

	metadata.Bytes = nil
	metadata.FullBytes = nil

	for len(raw) > 0 {
		var (
			err error
			v   asn1.RawValue
		)
		raw, err = asn1.Unmarshal(raw, &v)
		if err != nil {
			return nil, fmt.Errorf("unmarshal metadata field: %v", err)
		}

		if bytes.HasPrefix(v.FullBytes, []byte{0x89}) {
			continue
		}
		metadata.Bytes = append(metadata.Bytes, v.FullBytes...)
	}
	metadata.Bytes = append(metadata.Bytes, 0x89, 24)
	metadata.Bytes = append(metadata.Bytes, *m.ManagementKey...)
	return asn1.Marshal(metadata)
}

func (m *Metadata) unmarshal(b []byte) error {
	m.raw = b
	var md asn1.RawValue
	if _, err := asn1.Unmarshal(b, &md); err != nil {
		return err
	}
	if !bytes.HasPrefix(md.FullBytes, []byte{0x88}) {
		return fmt.Errorf("expected tag: 0x88")
	}
	d := md.Bytes
	for len(d) > 0 {
		var (
			err error
			v   asn1.RawValue
		)
		d, err = asn1.Unmarshal(d, &v)
		if err != nil {
			return fmt.Errorf("unmarshal metadata field: %v", err)
		}
		if !bytes.HasPrefix(v.FullBytes, []byte{0x89}) {
			continue
		}
		// 0x89 indicates key
		switch len(v.Bytes) {
		case 16, 24, 32:
		default:
			return fmt.Errorf("invalid management key length: %d", len(v.Bytes))
		}
		m.ManagementKey = &v.Bytes
	}
	return nil
}

func ykGetProtectedMetadata(tx *scTx, pin string) (*Metadata, error) {
	// NOTE: for some reason this action requires the PIN to be authenticated on
	// the same transaction. It doesn't work otherwise.
	if err := ykLogin(tx, pin); err != nil {
		return nil, fmt.Errorf("authenticating with pin: %w", err)
	}
	cmd := apdu{
		instruction: insGetData,
		param1:      0x3f,
		param2:      0xff,
		data: []byte{
			0x5c, // Tag list
			0x03,
			0x5f,
			0xc1,
			0x09,
		},
	}
	resp, err := tx.Transmit(cmd)
	if err != nil {
		return nil, fmt.Errorf("command failed: %w", err)
	}
	obj, _, err := unmarshalASN1(resp, 1, 0x13) // tag 0x53
	if err != nil {
		return nil, fmt.Errorf("unmarshaling response: %v", err)
	}
	var m Metadata
	if err := m.unmarshal(obj); err != nil {
		return nil, fmt.Errorf("unmarshal protected metadata: %v", err)
	}
	return &m, nil
}

func ykSetProtectedMetadata(tx *scTx, key []byte, m *Metadata, rand io.Reader) error {
	data, err := m.marshal()
	if err != nil {
		return fmt.Errorf("encoding metadata: %v", err)
	}
	data = append([]byte{
		0x5c, // Tag list
		0x03,
		0x5f,
		0xc1,
		0x09,
	}, marshalASN1(0x53, data)...)
	// NOTE: for some reason this action requires the management key authenticated
	// on the same transaction. It doesn't work otherwise.
	if err := ykAuthenticate(tx, key, rand); err != nil {
		return fmt.Errorf("authenticating with key: %w", err)
	}
	cmd := apdu{
		instruction: insPutData,
		param1:      0x3f,
		param2:      0xff,
		data:        data,
	}
	if _, err := tx.Transmit(cmd); err != nil {
		return fmt.Errorf("command failed: %w", err)
	}
	return nil
}

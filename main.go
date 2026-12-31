// Copyright 2020 Google LLC
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file or at
// https://developers.google.com/open-source/licenses/bsd

package main

import (
	"bytes"
	"cmp"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"filippo.io/yubikey-agent/internal/piv"
	"filippo.io/yubikey-agent/internal/pivhybrid"
	"filippo.io/yubikey-agent/internal/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/term"
)

// Version can be set at link time to override debug.BuildInfo.Main.Version when
// building manually without git history. It should look like "v1.2.3".
var Version string

func main() {
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage of yubikey-agent:\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "\tyubikey-agent -setup [-include-weak-compatibility-key] [-really-delete-all-piv-keys]\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "\t\tSet up the attached YubiKey, generating any missing keys.\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "\tyubikey-agent -l PATH\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "\t\tRun the agent, listening on the UNIX socket at PATH.\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "\tyubikey-agent -version\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "\t\tPrint the version.\n")
		fmt.Fprintf(os.Stderr, "\n")
	}

	socketPath := flag.String("l", "", "agent: path of the UNIX socket to listen on")
	resetFlag := flag.Bool("really-delete-all-piv-keys", false, "setup: reset the PIV applet")
	setupFlag := flag.Bool("setup", false, "setup: configure a new YubiKey")
	weakFlag := flag.Bool("include-weak-compatibility-key", false, "setup: also generate a weak, broadly compatible 256-bit key")
	versionFlag := flag.Bool("version", false, "print the version")
	flag.Parse()

	if *versionFlag {
		if buildInfo, ok := debug.ReadBuildInfo(); ok && Version == "" {
			Version = buildInfo.Main.Version
		}
		fmt.Println(Version)
		return
	}

	if flag.NArg() > 0 {
		flag.Usage()
		os.Exit(1)
	}

	if *setupFlag {
		log.SetFlags(0)
		readPIN := func() ([]byte, error) {
			return term.ReadPassword(int(os.Stdin.Fd()))
		}
		if err := setupYK(&piv.Client{}, *resetFlag, *weakFlag, os.Stdin, os.Stderr, os.Stdout, readPIN); err != nil {
			log.Fatalln(err)
		}
	} else {
		if *socketPath == "" {
			flag.Usage()
			os.Exit(1)
		}
		runAgent(*socketPath)
	}
}

func runAgent(socketPath string) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		log.Println("Warning: yubikey-agent is meant to run as a background daemon.")
		log.Println("Running multiple instances is likely to lead to conflicts.")
		log.Println("Consider using the launchd or systemd services.")
	}

	a := &Agent{}

	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGHUP)
	go func() {
		for range c {
			a.Close()
		}
	}()

	os.Remove(socketPath)
	if err := os.MkdirAll(filepath.Dir(socketPath), 0777); err != nil {
		log.Fatalln("Failed to create UNIX socket folder:", err)
	}
	l, err := net.Listen("unix", socketPath)
	if err != nil {
		log.Fatalln("Failed to listen on UNIX socket:", err)
	}

	for {
		c, err := l.Accept()
		if err != nil {
			type temporary interface {
				Temporary() bool
			}
			if err, ok := err.(temporary); ok && err.Temporary() {
				log.Println("Temporary Accept error, sleeping 1s:", err)
				time.Sleep(1 * time.Second)
				continue
			}
			log.Fatalln("Failed to accept connections:", err)
		}
		go a.serveConn(c)
	}
}

type Agent struct {
	// client opens YubiKeys. The zero value uses the system PC/SC service.
	client piv.Client

	// prompt asks the user for the PIN of the YubiKey with the given serial
	// number and remaining retries (negative if unknown), indicating a prior
	// wrong entry when wrong is true. If nil, defaults to the system pinentry.
	prompt func(serial uint32, retries int, wrong bool) (string, error)

	// notify displays a user notification. If nil, defaults to desktop
	// notifications via showNotification.
	notify func(message string)

	mu sync.Mutex // serializes SSH client requests
	// cards holds open shared connections to connected YubiKeys, keyed by PC/SC
	// reader name. Keeping connections open between requests keeps the cards
	// powered so PIN verification persists; transactions are held only for the
	// duration of each request via begin/End.
	cards map[string]*card
	// owners maps marshaled SSH public keys from the most recent List to the
	// PC/SC reader name that served them. It is only a hint for unlock to try
	// a.cards[reader] first; unlock still verifies the key on the card and
	// falls back to scanning all readers if needed. Storing reader names rather
	// than *card pointers avoids opening a duplicate connection via a stale
	// *card after an unplug/replug.
	owners map[string]string
	// wrongPIN tracks YubiKeys (by serial number) whose last PIN attempt was
	// rejected, until a valid PIN is verified. Persisting it across requests
	// and reconnects tells pinentry to prompt interactively instead of silently
	// resubmitting a stale keyring PIN.
	wrongPIN map[uint32]bool
}

// card represents a PC/SC reader and its open YubiKey connection, if any.
type card struct {
	reader string
	yk     *piv.YubiKey // nil if not connected
	serial uint32
}

var _ agent.ExtendedAgent = &Agent{}

func (a *Agent) serveConn(c net.Conn) {
	defer c.Close()
	if err := agent.ServeAgent(&connAgent{a, c}, c); err != io.EOF {
		log.Println("Agent client connection ended with error:", err)
	}
}

// connAgent passes the client connection to signing requests.
type connAgent struct {
	*Agent
	conn net.Conn
}

func (a *connAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	return a.signWithFlags(a.conn, key, data, flags)
}

// errNoYubiKey is returned when no smart card readers are present.
var errNoYubiKey = errors.New("no YubiKey detected")

// errUnreachable wraps errors opening or starting a transaction on a reader.
// unlock treats it as a non-fatal per-reader error and tries remaining readers.
var errUnreachable = errors.New("could not reach YubiKey")

// refresh queries PC/SC for current readers, closing and removing any cached
// connections whose readers have disappeared. Newly seen readers are returned
// with a nil yk until begin connects to them (and may turn out not to hold a
// YubiKey).
func (a *Agent) refresh() ([]*card, error) {
	readers, err := a.client.Cards()
	if err != nil {
		return nil, err
	}
	for reader, c := range a.cards {
		if !slices.Contains(readers, reader) {
			c.yk.Close()
			c.yk = nil
			delete(a.cards, reader)
		}
	}
	var cards []*card
	for _, reader := range readers {
		c := a.cards[reader]
		if c == nil {
			c = &card{reader: reader}
		}
		cards = append(cards, c)
	}
	return cards, nil
}

// begin ensures c has an open YubiKey connection, starts a PIV transaction,
// and returns the current PIN status. On success, c is registered in a.cards
// and the caller must call c.yk.End, avoiding any user prompts (other than
// card touch) while holding the transaction.
//
// Connection failures on unopened readers are not logged because unused
// internal smart card readers fail on every request.
func (a *Agent) begin(c *card) (piv.PINStatus, error) {
	if c.yk != nil {
		st, err := beginYK(c.yk)
		if err == nil {
			return st, nil
		}
		log.Printf("Reconnecting to YubiKey #%d: %v", c.serial, err)
		c.yk.Close()
		c.yk = nil
		delete(a.cards, c.reader)
	}
	yk, err := a.client.OpenShared(c.reader)
	if err != nil {
		return piv.PINStatus{}, err
	}
	st, err := beginYK(yk)
	if err != nil {
		yk.Close()
		return piv.PINStatus{}, err
	}
	// Cache the serial number locally because requesting it on older firmwares
	// requires switching application, which drops the PIN cache.
	serial, err := yk.Serial()
	if err == nil {
		st, err = yk.PINStatus()
	}
	if err != nil {
		yk.Close()
		return piv.PINStatus{}, err
	}
	log.Printf("Connected to YubiKey #%d.", serial)
	c.yk, c.serial = yk, serial
	if a.cards == nil {
		a.cards = make(map[string]*card)
	}
	a.cards[c.reader] = c
	return st, nil
}

// beginYK starts a transaction and checks PIN status. If another process
// switched applets, it re-selects PIV; otherwise it avoids re-selecting PIV
// because that clears PIN verification on YubiKey 4.
func beginYK(yk *piv.YubiKey) (piv.PINStatus, error) {
	if err := yk.Begin(); err != nil {
		return piv.PINStatus{}, err
	}
	st, err := yk.PINStatus()
	if errors.Is(err, piv.ErrNotSelected) {
		if err = yk.Select(); err == nil {
			st, err = yk.PINStatus()
		}
	}
	if err != nil {
		yk.End()
		return piv.PINStatus{}, err
	}
	return st, nil
}

var errManyYubiKeys = errors.New("‼️  More than one YubiKey is plugged in\n" +
	"\n" +
	"Setup only works with one at a time.")

// openYK opens the single connected YubiKey (used by setup). Readers that fail
// to open (such as unused internal smart card readers) are skipped; if more
// than one YubiKey opens, openYK closes them and returns errManyYubiKeys.
func openYK(client *piv.Client, mode piv.ShareMode) (*piv.YubiKey, error) {
	cards, err := client.Cards()
	if err != nil {
		return nil, err
	}
	if len(cards) == 0 {
		return nil, errNoYubiKey
	}
	var yk *piv.YubiKey
	for _, card := range cards {
		var next *piv.YubiKey
		if mode == piv.Shared {
			next, err = client.OpenShared(card)
		} else {
			next, err = client.Open(card)
		}
		if err != nil {
			continue
		}
		if yk != nil {
			next.Close()
			yk.Close()
			return nil, errManyYubiKeys
		}
		yk = next
	}
	if yk == nil {
		return nil, err
	}
	return yk, nil
}

func (a *Agent) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	var err error
	for _, c := range a.cards {
		log.Printf("Received HUP, dropping the connection to YubiKey #%d...", c.serial)
		// Reset the card so YubiKey 5 clears PIN verification instead of
		// keeping it cached for the next connection.
		err = cmp.Or(err, c.yk.CloseWith(piv.ResetCard))
	}
	a.cards, a.owners = nil, nil
	return err
}

func (a *Agent) getPIN(conn net.Conn, c *card, retries int) (string, error) {
	if a.prompt != nil {
		return a.prompt(c.serial, retries, a.wrongPIN[c.serial])
	}
	return getPIN(conn, c.serial, retries, a.wrongPIN[c.serial])
}

// List returns the SSH public keys from all connected YubiKeys, ordered by
// serial number and then by [cardKeys] order within each YubiKey.
//
// If no YubiKey is plugged in or none has usable keys, List returns an empty
// list rather than an error, because some SSH clients abort authentication
// entirely when an agent fails to list keys. PC/SC and card errors are returned
// only when no connected YubiKey could be listed, so a single failing or empty
// reader does not hide working YubiKeys.
func (a *Agent) List() ([]*agent.Key, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	keys, err := a.list(true)
	if err != nil {
		return nil, err
	}
	var out []*agent.Key
	for _, k := range keys {
		out = append(out, &agent.Key{
			Format:  k.public.Type(),
			Blob:    k.public.Marshal(),
			Comment: fmt.Sprintf("YubiKey #%d PIV Slot %v", k.card.serial, k.slot),
		})
	}
	return out, nil
}

// list collects usable keys from all connected YubiKeys, sorted by serial
// number (preserving [cardKeys] order within each YubiKey), and updates
// a.owners. When explain is true, it logs why a YubiKey has no usable keys.
//
// Errors on individual readers are ignored as long as at least one YubiKey is
// listed successfully, so an empty or failing reader does not hide other keys.
func (a *Agent) list(explain bool) ([]*cardKey, error) {
	cards, err := a.refresh()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUnreachable, err)
	}
	if len(cards) == 0 {
		if explain {
			log.Println("No YubiKey detected.")
		}
		return nil, nil
	}
	var keys []*cardKey
	var failed error
	listed := false
	for _, c := range cards {
		ks, err := a.listCard(c, explain)
		if err != nil {
			failed = cmp.Or(failed, err)
			continue
		}
		listed = true
		keys = append(keys, ks...)
	}
	if !listed {
		return nil, failed
	}
	slices.SortStableFunc(keys, func(a, b *cardKey) int { return cmp.Compare(a.card.serial, b.card.serial) })
	a.owners = make(map[string]string)
	for _, k := range keys {
		a.owners[string(k.public.Marshal())] = k.card.reader
	}
	return keys, nil
}

// listCard returns the usable keys on c in [cardKeys] order, logging the
// reason when none are found and explain is true.
func (a *Agent) listCard(c *card, explain bool) ([]*cardKey, error) {
	if _, err := a.begin(c); err != nil {
		return nil, fmt.Errorf("%w: %w", errUnreachable, err)
	}
	defer c.yk.End()

	keys, err := cardKeys(c.yk)
	if err != nil {
		log.Printf("Failed to list the keys of YubiKey #%d: %v", c.serial, err)
		return nil, err
	}
	for _, k := range keys {
		k.card = c
	}
	if len(keys) > 0 || !explain {
		return keys, nil
	}
	if _, err := c.yk.Certificate(piv.SlotAuthentication); !errors.Is(err, piv.ErrNotFound) {
		return nil, nil
	}
	switch hasKey, certain, _ := c.yk.HasKey(piv.SlotAuthentication); {
	case hasKey:
		log.Println("Slot 9a of the YubiKey has a key with no certificate, so yubikey-agent can't use it.")
	case certain:
		log.Println("The YubiKey has no SSH key, run yubikey-agent -setup to make one.")
	default:
		log.Println("Slot 9a of the YubiKey has no certificate. If it has no key either, run yubikey-agent -setup to make one.")
	}
	return nil, nil
}

type cardKey struct {
	card   *card // populated by listCard; nil in setup
	slot   piv.Slot
	cert   *x509.Certificate
	public ssh.PublicKey
	hybrid bool // slot key paired with a piv-hybrid stored key
}

// cardKeys returns the YubiKey's usable keys ordered most compatible first.
// Must be called inside a transaction.
//
// Listing most compatible first keeps the first offered key stable when setup
// adds stronger keys or clients gain support for newer key types (some tools
// and servers identify the user by the first key). Order does not weaken
// security: a server is only as strong as the weakest key it accepts.
//
// Slot 9a is always served regardless of issuer; retired slots (0x82-0x95) are
// only served if their certificate was issued by yubikey-agent, so keys
// belonging to other tools are ignored.
func cardKeys(yk *piv.YubiKey) ([]*cardKey, error) {
	slots := []piv.Slot{piv.SlotAuthentication}
	for key := uint32(0x82); key <= 0x95; key++ {
		slot, _ := piv.RetiredKeyManagementSlot(key)
		slots = append(slots, slot)
	}
	var keys []*cardKey
	for _, slot := range slots {
		cert, err := yk.Certificate(slot)
		switch {
		case errors.Is(err, piv.ErrNotFound):
			continue
		case errors.Is(err, piv.ErrInvalidCertificate) && slot != piv.SlotAuthentication:
			// Not a yubikey-agent certificate; ignore.
			continue
		case errors.Is(err, piv.ErrInvalidCertificate):
			log.Printf("Can't use the key in slot %v of the YubiKey: %v", slot, err)
			continue
		case err != nil:
			return nil, fmt.Errorf("could not get public key: %w", err)
		}
		if slot != piv.SlotAuthentication && !ownCertificate(cert) {
			continue
		}
		k := &cardKey{slot: slot, cert: cert}
		stored, err := pivhybrid.StoredPublicKey(cert)
		switch {
		case err != nil:
		case stored != nil:
			k.hybrid = true
			k.public, err = compositePublicKey(cert.PublicKey, stored)
		default:
			switch cert.PublicKey.(type) {
			case *ecdsa.PublicKey, ed25519.PublicKey, *rsa.PublicKey:
				k.public, err = ssh.NewPublicKey(cert.PublicKey)
			default:
				err = fmt.Errorf("unexpected public key type: %T", cert.PublicKey)
			}
		}
		if err != nil {
			log.Printf("Can't use the key in slot %v of the YubiKey: %v", slot, err)
			continue
		}
		keys = append(keys, k)
	}
	slices.SortStableFunc(keys, func(a, b *cardKey) int {
		return cmp.Compare(keyRank(b), keyRank(a))
	})
	return keys, nil
}

// ownCertificate reports whether cert was issued by yubikey-agent.
func ownCertificate(cert *x509.Certificate) bool {
	return slices.Equal(cert.Issuer.Organization, []string{"yubikey-agent"})
}

// keyRank ranks keys strongest first (lower is stronger). Key types
// yubikey-agent does not generate (which can only come from slot 9a) sort
// last, and third-party keys sort after yubikey-agent keys of the same type.
func keyRank(k *cardKey) int {
	r := 10
	switch k.public.Type() {
	case ssh.KeyAlgoMLDSA87P384:
		r = 0
	case ssh.KeyAlgoMLDSA44Ed25519:
		r = 2
	case ssh.KeyAlgoECDSA384:
		r = 4
	case ssh.KeyAlgoED25519:
		r = 6
	case ssh.KeyAlgoECDSA256:
		r = 8
	}
	if !ownCertificate(k.cert) {
		r++
	}
	return r
}

// Signers returns a signer for each key on the connected YubiKeys, delegating
// signing back through the Agent.
func (a *Agent) Signers() ([]ssh.Signer, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	keys, err := a.list(false)
	if err != nil {
		return nil, err
	}
	var signers []ssh.Signer
	for _, k := range keys {
		signers = append(signers, &signer{a, k.public})
	}
	return signers, nil
}

type signer struct {
	a   *Agent
	key ssh.PublicKey
}

var _ ssh.AlgorithmSigner = &signer{}

func (s *signer) PublicKey() ssh.PublicKey { return s.key }

func (s *signer) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	return s.a.Sign(s.key, data)
}

func (s *signer) SignWithAlgorithm(_ io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	var flags agent.SignatureFlags
	switch {
	case algorithm == "" || algorithm == s.key.Type():
	case s.key.Type() == ssh.KeyAlgoRSA && algorithm == ssh.KeyAlgoRSASHA256:
		flags = agent.SignatureFlagRsaSha256
	case s.key.Type() == ssh.KeyAlgoRSA && algorithm == ssh.KeyAlgoRSASHA512:
		flags = agent.SignatureFlagRsaSha512
	default:
		return nil, fmt.Errorf("unsupported signature algorithm %q for a key of type %s", algorithm, s.key.Type())
	}
	return s.a.SignWithFlags(s.key, data, flags)
}

var errNoMatch = errors.New("no private keys match the requested public key")

// lookup resolves key to a signer on yk and its PIN policy within an active
// transaction.
func lookup(yk *piv.YubiKey, key ssh.PublicKey) (ssh.AlgorithmSigner, piv.PINPolicy, error) {
	keys, err := cardKeys(yk)
	if err != nil {
		return nil, 0, err
	}
	blob := key.Marshal()
	i := slices.IndexFunc(keys, func(k *cardKey) bool { return bytes.Equal(k.public.Marshal(), blob) })
	if i < 0 {
		return nil, 0, errNoMatch
	}
	k := keys[i]
	policy, err := yk.PINPolicy(k.slot)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to get the PIN policy: %w", err)
	}
	priv, err := yk.PrivateKey(k.slot, k.cert.PublicKey)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to prepare private key: %w", err)
	}
	if k.hybrid {
		return &hybridSigner{
			yk: yk, slot: k.slot, cert: k.cert, policy: policy,
			public: k.public, priv: priv.(crypto.Signer),
		}, policy, nil
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to prepare signer: %w", err)
	}
	return s.(ssh.AlgorithmSigner), policy, nil
}

// unlock locates the YubiKey holding key, starts a transaction on it, and
// verifies its PIN if required. On success, the caller holds the transaction
// and must call End on the returned card's yk.
//
// It tries the card from a.owners first to avoid scanning every reader on the
// common path, then falls back to all current readers in case the YubiKey was
// plugged in since the last List or moved to another reader.
func (a *Agent) unlock(conn net.Conn, key ssh.PublicKey) (*card, ssh.AlgorithmSigner, piv.PINPolicy, error) {
	// Per-reader failures where key might still live on another reader.
	skip := func(err error) bool {
		return errors.Is(err, errNoMatch) || errors.Is(err, errUnreachable)
	}
	hint := a.cards[a.owners[string(key.Marshal())]]
	if hint != nil {
		s, policy, err := a.unlockCard(conn, hint, key)
		if !skip(err) {
			return hint, s, policy, err
		}
	}
	cards, err := a.refresh()
	if err != nil {
		return nil, nil, 0, fmt.Errorf("%w: %w", errUnreachable, err)
	}
	if len(cards) == 0 {
		return nil, nil, 0, fmt.Errorf("%w: %w", errUnreachable, errNoYubiKey)
	}
	for _, c := range cards {
		if hint != nil && c.reader == hint.reader {
			continue
		}
		s, policy, err := a.unlockCard(conn, c, key)
		if !skip(err) {
			return c, s, policy, err
		}
	}
	return nil, nil, 0, errNoMatch
}

// unlockCard begins a transaction on c, resolves key, and verifies the PIN if
// required. On success, the caller holds the transaction and must call c.yk.End.
// Initial connection errors wrap errUnreachable and missing keys return
// errNoMatch so unlock knows to try other readers.
//
// Wrong PINs are retried within the same call until verification succeeds,
// the user cancels, the PIN becomes blocked, or the same wrong PIN is repeated.
func (a *Agent) unlockCard(conn net.Conn, c *card, key ssh.PublicKey) (ssh.AlgorithmSigner, piv.PINPolicy, error) {
	st, err := a.begin(c)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %w", errUnreachable, err)
	}
	var rejected []string
	for {
		s, policy, err := lookup(c.yk, key)
		if err != nil {
			c.yk.End()
			return nil, 0, err
		}

		// Verify the PIN before attempting to sign: hardware checks touch
		// before PIN and returns the same 6982 status if either is missing.
		if policy != piv.PINPolicyAlways && (policy != piv.PINPolicyOnce || st.Verified) {
			return s, policy, nil
		}

		retries := pinRetries(c.yk, st)

		// Release the transaction while waiting for user input so other
		// processes can use the YubiKey.
		c.yk.End()
		if retries == 0 {
			return nil, 0, a.pinBlocked()
		}
		pin, err := a.getPIN(conn, c, retries)
		if err != nil {
			return nil, 0, fmt.Errorf("pin prompt: %v", err)
		}
		// Reject a repeated wrong PIN without sending it to the card, so a
		// password manager or cached entry cannot burn through remaining tries.
		if slices.Contains(rejected, pin) {
			log.Println("The PIN prompt gave the same wrong PIN again. It was not sent to the YubiKey a second time.")
			a.showNotification("The same wrong PIN was entered again. It was not sent to the YubiKey a second time.")
			return nil, 0, errors.New("the PIN prompt gave the same wrong PIN again")
		}

		if _, err := a.begin(c); err != nil {
			return nil, 0, fmt.Errorf("could not reach YubiKey: %w", err)
		}
		// Re-lookup after re-acquiring the transaction in case card state
		// changed during the prompt. Send VerifyPIN last, immediately before
		// signing, as required by YubiKey 4 for PINPolicyAlways.
		if s, policy, err = lookup(c.yk, key); err != nil {
			c.yk.End()
			return nil, 0, err
		}
		err = c.yk.VerifyPIN(pin)
		if err == nil {
			delete(a.wrongPIN, c.serial)
			return s, policy, nil
		}
		c.yk.End()
		var wrong piv.AuthErr
		if !errors.As(err, &wrong) {
			return nil, 0, err
		}
		if a.wrongPIN == nil {
			a.wrongPIN = make(map[uint32]bool)
		}
		a.wrongPIN[c.serial] = true
		if wrong.Retries == 0 {
			return nil, 0, a.pinBlocked()
		}
		log.Printf("Wrong PIN for the YubiKey, %d tries left.", wrong.Retries)
		rejected = append(rejected, pin)

		if st, err = a.begin(c); err != nil {
			return nil, 0, fmt.Errorf("could not reach YubiKey: %w", err)
		}
	}
}

// pinRetries returns the remaining PIN retry count within an active
// transaction, or -1 if unknown (e.g., PIN already verified on firmware < 5.3).
func pinRetries(yk *piv.YubiKey, st piv.PINStatus) int {
	if !st.Verified {
		return st.Retries
	}
	if n, err := yk.PINRetries(); err == nil {
		return n
	}
	return -1
}
func (a *Agent) pinBlocked() error {
	log.Println("The PIN of the YubiKey is blocked after too many wrong tries.")
	log.Println("Unblock it with the PUK, which yubikey-agent -setup set to the same value as the PIN:")
	log.Println("    ykman piv access unblock-pin")
	a.showNotification("The YubiKey PIN is blocked after too many wrong tries. Unblock it with the PUK: ykman piv access unblock-pin")
	return errors.New("the PIN of the YubiKey is blocked")
}

func (a *Agent) showNotification(message string) {
	if a.notify != nil {
		a.notify(message)
		return
	}
	showNotification(message)
}

func (a *Agent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return a.SignWithFlags(key, data, 0)
}

func (a *Agent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	return a.signWithFlags(nil, key, data, flags)
}

func (a *Agent) signWithFlags(conn net.Conn, key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	c, s, policy, err := a.unlock(conn, key)
	if err != nil {
		return nil, err
	}
	defer c.yk.End()

	alg := key.Type()
	switch {
	case alg == ssh.KeyAlgoRSA && flags&agent.SignatureFlagRsaSha256 != 0:
		alg = ssh.KeyAlgoRSASHA256
	case alg == ssh.KeyAlgoRSA && flags&agent.SignatureFlagRsaSha512 != 0:
		alg = ssh.KeyAlgoRSASHA512
	}
	waiting := "Waiting for YubiKey touch..."
	if len(a.cards) > 1 {
		waiting = fmt.Sprintf("Waiting for a touch on YubiKey #%d...", c.serial)
	}
	sign := func() (*ssh.Signature, error) {
		// Notify the user if signing blocks long enough to indicate a touch prompt.
		done := make(chan struct{})
		defer close(done)
		timer := time.NewTimer(5 * time.Second)
		go func() {
			select {
			case <-timer.C:
			case <-done:
				timer.Stop()
				return
			}
			a.showNotification(waiting)
		}()
		return s.SignWithAlgorithm(rand.Reader, data, alg)
	}

	// YubiKey Bio uses biometric verification instead of a PIN; for
	// PINPolicyMatchOnce, verify on demand if signing returns ErrSecurityStatus.
	if policy == piv.PINPolicyMatchAlways {
		if err := c.yk.VerifyBiometrics(); err != nil {
			return nil, err
		}
	}
	sig, err := sign()
	if policy == piv.PINPolicyMatchOnce && errors.Is(err, piv.ErrSecurityStatus) {
		if err := c.yk.VerifyBiometrics(); err != nil {
			return nil, err
		}
		sig, err = sign()
	}
	if errors.Is(err, piv.ErrSecurityStatus) {
		if st, serr := c.yk.PINStatus(); serr == nil && st.Verified {
			return nil, fmt.Errorf("the YubiKey was not touched in time: %w", err)
		}
	}
	return sig, err
}

func showNotification(message string) {
	switch runtime.GOOS {
	case "darwin":
		message = strings.ReplaceAll(message, `\`, `\\`)
		message = strings.ReplaceAll(message, `"`, `\"`)
		appleScript := `display notification "%s" with title "yubikey-agent"`
		exec.Command("osascript", "-e", fmt.Sprintf(appleScript, message)).Run()
	case "linux":
		exec.Command("notify-send", "-i", "dialog-password", "--expire-time=5000", "yubikey-agent", message).Run()
	}
}

func (a *Agent) Extension(extensionType string, contents []byte) ([]byte, error) {
	return nil, agent.ErrExtensionUnsupported
}

var ErrOperationUnsupported = errors.New("operation unsupported")

func (a *Agent) Add(key agent.AddedKey) error {
	return ErrOperationUnsupported
}
func (a *Agent) Remove(key ssh.PublicKey) error {
	return ErrOperationUnsupported
}
func (a *Agent) RemoveAll() error {
	return a.Close()
}
func (a *Agent) Lock(passphrase []byte) error {
	return ErrOperationUnsupported
}
func (a *Agent) Unlock(passphrase []byte) error {
	return ErrOperationUnsupported
}

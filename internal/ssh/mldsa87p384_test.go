package ssh_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"math/big"
	"os"
	"strings"
	"testing"

	"filippo.io/yubikey-agent/internal/ssh"
	xssh "golang.org/x/crypto/ssh"
)

// Test vectors in testdata/ were generated with OpenSSH commit 364308d410a6
// (2026-12-16, post-10.6p2):
//
//	ssh-keygen -t mldsa87-p384 -C 'OpenSSH test key' -f key
//	ssh-keygen -Y sign -n test@filippo.io -f key message

func TestMLDSA87P384OpenSSH(t *testing.T) {
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile("testdata/mldsa87-p384." + name)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	authorizedKey := read("pub")
	key, comment, _, _, err := ssh.ParseAuthorizedKey(authorizedKey)
	if err != nil {
		t.Fatal(err)
	}
	if key.Type() != ssh.KeyAlgoMLDSA87P384 || comment != "OpenSSH test key" {
		t.Errorf("parsed a %s key with comment %q", key.Type(), comment)
	}
	if got := ssh.MarshalAuthorizedKey(key); !bytes.HasPrefix(authorizedKey, bytes.TrimSuffix(got, []byte("\n"))) {
		t.Errorf("the key doesn't marshal back to the line it was parsed from:\n%s", got)
	}

	signed, sig := parseSSHSig(t, read("message.sig"), read("message"), key)
	if err := key.Verify(signed, sig); err != nil {
		t.Errorf("signature by OpenSSH: %v", err)
	}
	signed[len(signed)-1] ^= 1
	if err := key.Verify(signed, sig); err == nil {
		t.Error("the signature verifies for another message")
	}
}

// parseSSHSig parses an armored SSHSIG signature from "ssh-keygen -Y sign",
// returning the signed payload and decoded signature.
func parseSSHSig(t *testing.T, armored, message []byte, key ssh.PublicKey) ([]byte, *ssh.Signature) {
	t.Helper()
	var b64 strings.Builder
	for line := range strings.Lines(string(armored)) {
		if !strings.HasPrefix(line, "-----") {
			b64.WriteString(strings.TrimSpace(line))
		}
	}
	raw, err := base64.StdEncoding.DecodeString(b64.String())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(raw, []byte("SSHSIG")) || binary.BigEndian.Uint32(raw[6:]) != 1 {
		t.Fatal("not a version 1 SSH signature")
	}
	var w struct {
		PublicKey []byte
		Namespace string
		Reserved  string
		HashAlgo  string
		Signature []byte
	}
	if err := xssh.Unmarshal(raw[10:], &w); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(w.PublicKey, key.Marshal()) {
		t.Fatal("the signature is by another key")
	}
	if w.HashAlgo != "sha512" {
		t.Fatalf("the signature uses hash %q", w.HashAlgo)
	}
	h := sha512.Sum512(message)
	signed := append([]byte("SSHSIG"), xssh.Marshal(struct {
		Namespace string
		Reserved  string
		HashAlgo  string
		Hash      []byte
	}{w.Namespace, w.Reserved, w.HashAlgo, h[:]})...)
	sig := new(ssh.Signature)
	if err := xssh.Unmarshal(w.Signature, sig); err != nil {
		t.Fatal(err)
	}
	return signed, sig
}

type mldsa87P384Key struct {
	mldsa *mldsa.PrivateKey
	ecdsa *ecdsa.PrivateKey
}

func newMLDSA87P384Key(t *testing.T) *mldsa87P384Key {
	t.Helper()
	mk, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	ek, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &mldsa87P384Key{mk, ek}
}

func (k *mldsa87P384Key) blob(t *testing.T) []byte {
	t.Helper()
	q, err := k.ecdsa.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	key := append(k.mldsa.PublicKey().Bytes(), xssh.Marshal(struct{ Q []byte }{q})...)
	return xssh.Marshal(struct {
		Algo string
		Key  []byte
	}{"ssh-mldsa87-p384", key})
}

func (k *mldsa87P384Key) sign(t *testing.T, data []byte) *ssh.Signature {
	t.Helper()
	const label = "COMPSIG-MLDSA87-ECDSA-P384-SHA512"
	h := sha512.Sum512(data)
	m := append([]byte("CompositeAlgorithmSignatures2025"+label+"\x00"), h[:]...)
	sig, err := k.mldsa.Sign(nil, m, &mldsa.Options{Context: label})
	if err != nil {
		t.Fatal(err)
	}
	mh := sha512.Sum384(m)
	r, s, err := ecdsa.Sign(rand.Reader, k.ecdsa, mh[:])
	if err != nil {
		t.Fatal(err)
	}
	sig = append(sig, xssh.Marshal(struct{ R, S *big.Int }{r, s})...)
	return &ssh.Signature{Format: "ssh-mldsa87-p384", Blob: sig}
}

func TestMLDSA87P384(t *testing.T) {
	k := newMLDSA87P384Key(t)
	blob := k.blob(t)
	key, err := ssh.ParsePublicKey(blob)
	if err != nil {
		t.Fatal(err)
	}
	if key.Type() != ssh.KeyAlgoMLDSA87P384 {
		t.Errorf("Type() = %q", key.Type())
	}
	if !bytes.Equal(key.Marshal(), blob) {
		t.Error("Marshal doesn't return the blob the key was parsed from")
	}
	line := ssh.MarshalAuthorizedKey(key)
	if parsed, _, _, _, err := ssh.ParseAuthorizedKey(line); err != nil || !bytes.Equal(parsed.Marshal(), blob) {
		t.Errorf("the authorized_keys line of the key doesn't parse back: %v", err)
	}

	data := []byte("a message")
	sig := k.sign(t, data)
	if err := key.Verify(data, sig); err != nil {
		t.Fatalf("a good signature: %v", err)
	}
	// ML-DSA and ECDSA signatures are randomized.
	if again := k.sign(t, data); bytes.Equal(again.Blob, sig.Blob) {
		t.Error("two signatures are equal")
	} else if err := key.Verify(data, again); err != nil {
		t.Errorf("a second good signature: %v", err)
	}

	n := mldsa.MLDSA87().SignatureSize()
	other := newMLDSA87P384Key(t)
	otherSig := other.sign(t, data)
	bad := map[string]*ssh.Signature{
		"a signature by another key":         otherSig,
		"another key's ML-DSA half":          {Format: sig.Format, Blob: append(bytes.Clone(otherSig.Blob[:n]), sig.Blob[n:]...)},
		"another key's ECDSA half":           {Format: sig.Format, Blob: append(bytes.Clone(sig.Blob[:n]), otherSig.Blob[n:]...)},
		"a signature with another format":    {Format: "ssh-mldsa44-ed25519", Blob: sig.Blob},
		"a signature with trailing data":     {Format: sig.Format, Blob: append(bytes.Clone(sig.Blob), 0)},
		"a signature with no ECDSA half":     {Format: sig.Format, Blob: sig.Blob[:n]},
		"a signature that is too short":      {Format: sig.Format, Blob: sig.Blob[:n-1]},
		"a signature with a flipped bit":     {Format: sig.Format, Blob: append([]byte{sig.Blob[0] ^ 1}, sig.Blob[1:]...)},
		"a signature with a flipped end bit": {Format: sig.Format, Blob: append(bytes.Clone(sig.Blob[:len(sig.Blob)-1]), sig.Blob[len(sig.Blob)-1]^1)},
	}
	for what, sig := range bad {
		if err := key.Verify(data, sig); err == nil {
			t.Errorf("%s verifies", what)
		}
	}
	if err := key.Verify([]byte("another message"), sig); err == nil {
		t.Error("the signature verifies for another message")
	}
	if err := other.verifier(t).Verify(data, sig); err == nil {
		t.Error("the signature verifies with another key")
	}
}

func (k *mldsa87P384Key) verifier(t *testing.T) ssh.PublicKey {
	t.Helper()
	key, err := ssh.ParsePublicKey(k.blob(t))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestMLDSA87P384Malformed(t *testing.T) {
	k := newMLDSA87P384Key(t)
	mk := k.mldsa.PublicKey().Bytes()
	q, err := k.ecdsa.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	blob := func(algo string, key []byte) []byte {
		return xssh.Marshal(struct {
			Algo string
			Key  []byte
		}{algo, key})
	}
	point := func(q []byte) []byte { return xssh.Marshal(struct{ Q []byte }{q}) }
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	q256, err := p256.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	// q is 04 || X || Y, and the compressed form is 02 or 03 || X.
	compressed := append([]byte{2 + q[len(q)-1]&1}, q[1:1+48]...)
	offCurve := bytes.Clone(q)
	offCurve[len(offCurve)-1] ^= 1

	if _, err := ssh.ParsePublicKey(blob(ssh.KeyAlgoMLDSA87P384, append(bytes.Clone(mk), point(q)...))); err != nil {
		t.Fatalf("a good key: %v", err)
	}
	bad := map[string][]byte{
		"a key with no ECDSA half":         blob(ssh.KeyAlgoMLDSA87P384, mk),
		"a key with a short ML-DSA half":   blob(ssh.KeyAlgoMLDSA87P384, append(bytes.Clone(mk[1:]), point(q)...)),
		"a key with a bare point":          blob(ssh.KeyAlgoMLDSA87P384, append(bytes.Clone(mk), q...)),
		"a key with a P-256 point":         blob(ssh.KeyAlgoMLDSA87P384, append(bytes.Clone(mk), point(q256)...)),
		"a key with a compressed point":    blob(ssh.KeyAlgoMLDSA87P384, append(bytes.Clone(mk), point(compressed)...)),
		"a key with a point off the curve": blob(ssh.KeyAlgoMLDSA87P384, append(bytes.Clone(mk), point(offCurve)...)),
		"a key with the point at infinity": blob(ssh.KeyAlgoMLDSA87P384, append(bytes.Clone(mk), point([]byte{0})...)),
		"a key with trailing data inside":  blob(ssh.KeyAlgoMLDSA87P384, append(append(bytes.Clone(mk), point(q)...), 0)),
		"a key with trailing data":         append(blob(ssh.KeyAlgoMLDSA87P384, append(bytes.Clone(mk), point(q)...)), 0),
		"an empty key":                     blob(ssh.KeyAlgoMLDSA87P384, nil),
	}
	for what, in := range bad {
		if _, err := ssh.ParsePublicKey(in); err == nil {
			t.Errorf("%s parses", what)
		}
	}
}

// TestOtherKeys verifies that standard golang.org/x/crypto/ssh key types
// continue to work through the wrapper.
func TestOtherKeys(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	composite, err := xssh.GenerateCompositeKey(xssh.KeyAlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	p384 := newMLDSA87P384Key(t)
	for name, key := range map[string]any{"ssh-ed25519": priv, ssh.KeyAlgoMLDSA44Ed25519: composite} {
		signer, err := ssh.NewSignerFromKey(key)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := ssh.ParsePublicKey(signer.PublicKey().Marshal())
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if parsed.Type() != name {
			t.Errorf("a %s key parses as %s", name, parsed.Type())
		}
		sig, err := signer.Sign(rand.Reader, []byte("a message"))
		if err != nil {
			t.Fatal(err)
		}
		if err := parsed.Verify([]byte("a message"), sig); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if err := p384.verifier(t).Verify([]byte("a message"), sig); err == nil {
			t.Errorf("an %s key verifies a %s signature", ssh.KeyAlgoMLDSA87P384, name)
		}
	}

	// Exercise authorized_keys parsing with mixed key types, options, comments,
	// and invalid lines.
	line := func(key any) string {
		t.Helper()
		pub, ok := key.(ssh.PublicKey)
		if !ok {
			var err error
			if pub, err = ssh.NewPublicKey(key); err != nil {
				t.Fatal(err)
			}
		}
		return strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(pub)), "\n")
	}
	file := []byte("# a comment\n\nnot a key\n" +
		`no-pty,command="echo hi" ` + line(pub) + " first key\n" +
		line(p384.verifier(t)) + "\t second key  \r\n" +
		"ssh-mldsa87-p384 AAAA broken key\n" +
		line(composite.Public()) + "\n")
	want := []struct {
		algo, comment string
		options       int
	}{
		{"ssh-ed25519", "first key", 2},
		{ssh.KeyAlgoMLDSA87P384, "second key", 0},
		{ssh.KeyAlgoMLDSA44Ed25519, "", 0},
	}
	for _, want := range want {
		key, comment, options, rest, err := ssh.ParseAuthorizedKey(file)
		if err != nil {
			t.Fatalf("looking for the %s key: %v", want.algo, err)
		}
		if key.Type() != want.algo || comment != want.comment || len(options) != want.options {
			t.Errorf("parsed a %s key with comment %q and options %q, want %s, %q and %d options",
				key.Type(), comment, options, want.algo, want.comment, want.options)
		}
		file = rest
	}
	if _, _, _, _, err := ssh.ParseAuthorizedKey(file); err == nil {
		t.Error("a key parses from the end of the file")
	}
}

// Package ssh wraps golang.org/x/crypto/ssh to add support for the
// ssh-mldsa87-p384 composite key type (draft-ietf-sshm-composite-sigs).
//
// It re-exports only the subset of golang.org/x/crypto/ssh used by this module
// and can be removed once upstream adds ssh-mldsa87-p384. Note that SSH
// handshakes in golang.org/x/crypto/ssh do not recognize ssh-mldsa87-p384.
package ssh

import (
	"bytes"
	"encoding/base64"
	"errors"

	"golang.org/x/crypto/ssh"
)

type (
	PublicKey       = ssh.PublicKey
	CryptoPublicKey = ssh.CryptoPublicKey
	Signature       = ssh.Signature
	Signer          = ssh.Signer
	AlgorithmSigner = ssh.AlgorithmSigner

	ServerConfig = ssh.ServerConfig
	ClientConfig = ssh.ClientConfig
	ConnMetadata = ssh.ConnMetadata
	Permissions  = ssh.Permissions
	AuthMethod   = ssh.AuthMethod
)

const (
	KeyAlgoRSA       = ssh.KeyAlgoRSA
	KeyAlgoRSASHA256 = ssh.KeyAlgoRSASHA256
	KeyAlgoRSASHA512 = ssh.KeyAlgoRSASHA512
	KeyAlgoECDSA256  = ssh.KeyAlgoECDSA256
	KeyAlgoECDSA384  = ssh.KeyAlgoECDSA384
	KeyAlgoED25519   = ssh.KeyAlgoED25519

	// Composite algorithms from draft-ietf-sshm-composite-sigs.
	KeyAlgoMLDSA44Ed25519 = ssh.KeyAlgoMLDSA44Ed25519
	KeyAlgoMLDSA87P384    = "ssh-mldsa87-p384"
)

var (
	NewPublicKey          = ssh.NewPublicKey
	NewSignerFromKey      = ssh.NewSignerFromKey
	MarshalAuthorizedKey  = ssh.MarshalAuthorizedKey
	Marshal               = ssh.Marshal
	Unmarshal             = ssh.Unmarshal
	NewServerConn         = ssh.NewServerConn
	NewClientConn         = ssh.NewClientConn
	PublicKeysCallback    = ssh.PublicKeysCallback
	InsecureIgnoreHostKey = ssh.InsecureIgnoreHostKey
)

// ParsePublicKey parses an SSH public key in wire format.
func ParsePublicKey(in []byte) (PublicKey, error) {
	var w struct {
		Algo string
		Rest []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(in, &w); err == nil && w.Algo == KeyAlgoMLDSA87P384 {
		return parseMLDSA87P384(in)
	}
	return ssh.ParsePublicKey(in)
}

// ParseAuthorizedKey parses a public key from an authorized_keys file,
// skipping unparseable lines like golang.org/x/crypto/ssh.ParseAuthorizedKey.
// Options are not supported on ssh-mldsa87-p384 lines.
func ParseAuthorizedKey(in []byte) (out PublicKey, comment string, options []string, rest []byte, err error) {
	for len(in) > 0 {
		line, after, _ := bytes.Cut(in, []byte("\n"))
		in = after
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		fields := bytes.Fields(line)
		if string(fields[0]) != KeyAlgoMLDSA87P384 {
			if out, comment, options, _, err := ssh.ParseAuthorizedKey(line); err == nil {
				return out, comment, options, in, nil
			}
			continue
		}
		if len(fields) < 2 {
			continue
		}
		blob, err := base64.StdEncoding.DecodeString(string(fields[1]))
		if err != nil {
			continue
		}
		out, err := ParsePublicKey(blob)
		if err != nil {
			continue
		}
		// Preserve internal whitespace in the trailing comment.
		comment := line[bytes.Index(line, fields[1])+len(fields[1]):]
		return out, string(bytes.TrimSpace(comment)), nil, in, nil
	}
	return nil, "", nil, nil, errors.New("ssh: no key found")
}

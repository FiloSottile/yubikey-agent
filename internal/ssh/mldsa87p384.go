package ssh

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha512"
	"errors"
	"fmt"
	"math/big"

	"golang.org/x/crypto/ssh"
)

// mldsa87P384Label is the domain separator used both in the composite message
// representative M' and as the ML-DSA-87 signing context.
const mldsa87P384Label = "COMPSIG-MLDSA87-ECDSA-P384-SHA512"

type mldsa87P384PublicKey struct {
	mldsa *mldsa.PublicKey
	ecdsa *ecdsa.PublicKey
}

// parseMLDSA87P384 parses a wire-format ssh-mldsa87-p384 public key:
// raw ML-DSA-87 public key bytes followed by an SSH string containing the
// uncompressed P-384 point.
func parseMLDSA87P384(in []byte) (PublicKey, error) {
	var w struct {
		Algo string
		Key  []byte
	}
	if err := ssh.Unmarshal(in, &w); err != nil {
		return nil, err
	}
	if w.Algo != KeyAlgoMLDSA87P384 {
		return nil, fmt.Errorf("ssh: not an %s key", KeyAlgoMLDSA87P384)
	}
	n := mldsa.MLDSA87().PublicKeySize()
	if len(w.Key) < n {
		return nil, errors.New("ssh: invalid composite public key")
	}
	mk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), w.Key[:n])
	if err != nil {
		return nil, err
	}
	var ec struct {
		Q []byte
	}
	if err := ssh.Unmarshal(w.Key[n:], &ec); err != nil {
		return nil, err
	}
	ek, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), ec.Q)
	if err != nil {
		return nil, err
	}
	return &mldsa87P384PublicKey{mldsa: mk, ecdsa: ek}, nil
}

func (k *mldsa87P384PublicKey) Type() string {
	return KeyAlgoMLDSA87P384
}

func (k *mldsa87P384PublicKey) Marshal() []byte {
	q, err := k.ecdsa.Bytes()
	if err != nil {
		panic("ssh: invalid composite public key: " + err.Error())
	}
	key := append(k.mldsa.Bytes(), ssh.Marshal(struct{ Q []byte }{q})...)
	return ssh.Marshal(struct {
		Algo string
		Key  []byte
	}{KeyAlgoMLDSA87P384, key})
}

// Verify checks a composite signature (raw ML-DSA-87 signature followed by
// SSH-encoded ECDSA r and s). ML-DSA-87 signs the message representative M'
// directly; ECDSA signs SHA-384(M').
func (k *mldsa87P384PublicKey) Verify(data []byte, sig *Signature) error {
	if sig.Format != KeyAlgoMLDSA87P384 {
		return fmt.Errorf("ssh: signature type %s for key type %s", sig.Format, k.Type())
	}
	n := mldsa.MLDSA87().SignatureSize()
	if len(sig.Blob) < n {
		return errors.New("ssh: signature did not verify")
	}
	var ec struct {
		R, S *big.Int
	}
	if err := ssh.Unmarshal(sig.Blob[n:], &ec); err != nil {
		return err
	}
	m := mldsa87P384Message(data)
	h := sha512.Sum384(m)
	mldsaErr := mldsa.Verify(k.mldsa, m, sig.Blob[:n], &mldsa.Options{Context: mldsa87P384Label})
	ecdsaOK := ecdsa.Verify(k.ecdsa, h[:], ec.R, ec.S)
	if mldsaErr != nil || !ecdsaOK {
		return errors.New("ssh: signature did not verify")
	}
	return nil
}

// mldsa87P384Message builds the composite message representative M' with an
// empty context.
func mldsa87P384Message(message []byte) []byte {
	h := sha512.Sum512(message)
	m := []byte("CompositeAlgorithmSignatures2025" + mldsa87P384Label)
	m = append(m, 0) // context length
	return append(m, h[:]...)
}

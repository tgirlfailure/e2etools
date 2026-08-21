package sigops

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"

	"github.com/tgirlfailure/e2etools/encops"
)

// PrivateKeyRing stores the private half of each signing keypair.
type PrivateKeyRing [10]ed25519.PrivateKey

// Sign produces one signature per private key over the same message.
func (pkr PrivateKeyRing) Sign(msg []byte) (*Signature, error) {
	sig := Signature{}

	for i, priv := range pkr {
		sig[i] = ed25519.Sign(priv, msg)
	}

	return &sig, nil
}

// ToHex serializes the private key ring as hex-encoded key material.
func (pkr PrivateKeyRing) ToHex(sep string) string {
	private_key_bytes := [][]byte{}

	for _, key := range pkr {
		private_key_bytes = append(private_key_bytes, []byte(key))
	}

	return strings.Join(encops.EncodeAll(private_key_bytes, hex.EncodeToString), sep)
}

// LoadHex restores a private key ring from hex-encoded private key bytes.
func (pkr *PrivateKeyRing) LoadHex(enc, sep string) error {
	private_key_bytes, err := encops.DecodeAll(strings.Split(enc, sep), hex.DecodeString)

	if err != nil {
		return err
	}

	if len(private_key_bytes) != 10 {
		return ErrMalformedHex
	}

	for i, bytes := range private_key_bytes {
		pkr[i] = ed25519.PrivateKey(bytes)
	}

	return nil
}

// SignHex signs a message and returns the signature in hex form.
func (pkr PrivateKeyRing) SignHex(msg []byte, sep string) (string, error) {
	sig, err := pkr.Sign(msg)

	if err != nil {
		return "", err
	}

	return sig.ToHex(sep)
}

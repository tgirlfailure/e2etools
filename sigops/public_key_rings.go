package sigops

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"

	"github.com/tgirlfailure/e2etools/encops"
)

// PublicKeyRing stores the public half of each signing keypair.
type PublicKeyRing [10]ed25519.PublicKey

// Verify checks whether every signature slot matches the corresponding key.
func (pkr PublicKeyRing) Verify(msg []byte, sig *Signature) bool {
	for i, pub := range pkr {
		if !ed25519.Verify(pub, msg, sig[i]) {
			return false
		}
	}

	return true
}

// ToHex serializes the public key ring as hex-encoded key material.
func (pkr PublicKeyRing) ToHex(sep string) string {
	key_bytes := [][]byte{}

	for _, key := range pkr {
		key_bytes = append(key_bytes, []byte(key))
	}

	return strings.Join(encops.EncodeAll(key_bytes, hex.EncodeToString), sep)
}

// LoadHex restores a public key ring from hex-encoded public key bytes.
func (pkr *PublicKeyRing) LoadHex(enc, sep string) error {
	key_bytes, err := encops.DecodeAll(strings.Split(enc, sep), hex.DecodeString)

	if err != nil {
		return err
	}

	if len(key_bytes) != 10 {
		return ErrMalformedHex
	}

	for i, bytes := range key_bytes {
		pkr[i] = ed25519.PublicKey(bytes)
	}

	return nil
}

// VerifyHex loads a serialized signature and verifies it against msg.
func (pkr PublicKeyRing) VerifyHex(msg []byte, enc string, sep string) (bool, error) {
	sig := &Signature{}

	if err := sig.LoadHex(enc, sep); err != nil {
		return false, err
	}

	return pkr.Verify(msg, sig), nil
}

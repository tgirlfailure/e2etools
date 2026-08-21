package secops

import (
	"crypto/sha512"
	"encoding/hex"
	"strings"
)

// EncapsulatedSecret bundles the encrypted secret, plus a hash of the plaintext
// secret so the receiver can verify they recovered the right one.
type EncapsulatedSecret struct {
	secret     []byte
	ciphertext []byte
	hash       []byte
}

func NewEncapsulatedSecret(secret, ciphertext []byte) (*EncapsulatedSecret, error) {
	// Both values are required: the secret is what gets verified, and the
	// ciphertext is what gets shipped around.
	if secret == nil || ciphertext == nil {
		return nil, ErrAllValuesRequired
	}

	// Store a SHA-512 hash of the secret so we can later confirm a successful
	// decapsulation without exposing the plaintext itself.
	hash := sha512.Sum512(secret)

	return &EncapsulatedSecret{
		secret:     secret,
		ciphertext: ciphertext,
		hash:       hash[:],
	}, nil
}

// Secret returns the plaintext secret stored in memory.
func (es EncapsulatedSecret) Secret() []byte {
	return es.secret
}

// ToHex renders the ciphertext and verification hash as hex, separated by sep.
// The plaintext secret is intentionally excluded so this can be safely shipped.
func (es EncapsulatedSecret) ToHex(sep string) string {
	return hex.EncodeToString(es.ciphertext) + sep + hex.EncodeToString(es.hash)
}

// LoadHex restores an encapsulated secret from a hex-encoded string.
// The input must contain exactly two parts: ciphertext and hash.
func (es *EncapsulatedSecret) LoadHex(enc, sep string) error {
	parts := strings.Split(enc, sep)

	if len(parts) != 2 {
		return ErrMalformedHex
	}

	ciphertext, _ := hex.DecodeString(parts[0])
	hash, _ := hex.DecodeString(parts[1])

	if ciphertext == nil || hash == nil {
		return ErrMalformedHex
	}

	es.ciphertext, es.hash = ciphertext, hash

	return nil
}

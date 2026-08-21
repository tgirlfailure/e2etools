package gcmops

import (
	"encoding/hex"
	"strings"

	"github.com/tgirlfailure/e2etools/encops"
)

// Ciphertext keeps the encrypted payload together with the KDF salt used to
// derive the key that can decrypt it.
//
// The fields are unexported on purpose, so construction and access go through
// the helper methods below.
type Ciphertext struct {
	encrypted []byte
	kdf_salt  []byte
}

// NewCiphertext creates a Ciphertext wrapper from its encrypted bytes and salt.
func NewCiphertext(encrypted, kdf_salt []byte) *Ciphertext {
	return &Ciphertext{
		encrypted: encrypted,
		kdf_salt:  kdf_salt,
	}
}

// Encrypted returns the raw encrypted payload.
func (c Ciphertext) Encrypted() []byte {
	return c.encrypted
}

// KDFSalt returns the salt that was used during key derivation.
func (c Ciphertext) KDFSalt() []byte {
	return c.kdf_salt
}

// ToHex renders the ciphertext and salt as hex strings joined by sep.
// This is handy for display, logging, or storage in text formats.
func (c Ciphertext) ToHex(sep string) string {
	return strings.Join(encops.EncodeAll([][]byte{c.encrypted, c.kdf_salt}, hex.EncodeToString), sep)
}

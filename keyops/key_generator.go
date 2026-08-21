package keyops

import (
	"crypto/hkdf"
	"crypto/sha512"

	"github.com/tgirlfailure/e2etools/gcmops"
)

// KeyGenerator derives encryption keys from a shared secret and a salt source.
//
// The idea here is:
//
//   - keep one secret as the root input
//   - generate a fresh salt for each new message
//   - derive a per-message key from secret + salt
//
// That gives you deterministic decryption when you have the same salt, while
// still allowing each ciphertext to use a distinct derived key.
type KeyGenerator struct {
	secret         []byte
	key_length     int
	salt_generator SaltGenerator
}

// NewKeyGenerator constructs a KeyGenerator with the given secret, output key
// size, and salt source.
func NewKeyGenerator(secret []byte, key_length int, salt_generator SaltGenerator) *KeyGenerator {
	return &KeyGenerator{
		secret:         secret,
		key_length:     key_length,
		salt_generator: salt_generator,
	}
}

// Derive produces a key from the generator's secret and the provided salt.
//
// This is the deterministic path: the same secret + salt yields the same key.
func (kg KeyGenerator) Derive(salt []byte) ([]byte, error) {
	return hkdf.Key(sha512.New, kg.secret, salt, "", kg.key_length)
}

// NewKey generates a fresh salt, then derives a new key from it.
//
// The caller gets both values back because the salt is needed later to derive
// the same key for decryption.
func (kg KeyGenerator) NewKey() ([]byte, []byte, error) {
	salt := kg.salt_generator()
	key, err := hkdf.Key(sha512.New, kg.secret, salt, "", kg.key_length)

	return key, salt, err
}

// Encrypt derives a one-time key, encrypts msg with it, and returns a
// ciphertext wrapper that also stores the salt needed for decryption.
func (kg KeyGenerator) Encrypt(msg []byte) (*gcmops.Ciphertext, error) {
	key, salt, err := kg.NewKey()

	if err != nil {
		return nil, err
	}

	encrypted, err := gcmops.Encrypt(msg, key)

	if err != nil {
		return nil, err
	}

	return gcmops.NewCiphertext(encrypted, salt), nil
}

// Decrypt reverses Encrypt by deriving the key from the ciphertext's salt and
// then decrypting the payload.
//
// It rejects nil ciphertexts early so callers get a clearer error than a panic
// or a lower-level failure.
func (kg KeyGenerator) Decrypt(ciphertext *gcmops.Ciphertext) ([]byte, error) {
	if ciphertext == nil {
		return nil, ErrNilCiphertext
	}

	if ciphertext.Encrypted() == nil || ciphertext.KDFSalt() == nil {
		return nil, ErrNilCiphertext
	}

	key, err := kg.Derive(ciphertext.KDFSalt())

	if err != nil {
		return nil, err
	}

	return gcmops.Decrypt(ciphertext.Encrypted(), key)
}

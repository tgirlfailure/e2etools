package gcmops

import (
	"crypto/aes"
	"crypto/cipher"
)

// createGCMAEAD builds an AEAD instance backed by AES-GCM.
// The key must be a valid AES key length (16, 24, or 32 bytes).
func createGCMAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)

	if err != nil {
		return nil, err
	}

	// NewGCMWithRandomNonce uses a fresh random nonce for each encryption.
	return cipher.NewGCMWithRandomNonce(block)
}

// Encrypt encrypts msg with AES-GCM using the provided key.
//
// The returned ciphertext includes whatever nonce/material the AEAD needs to
// decrypt later, so callers only need to keep the key and ciphertext together.
func Encrypt(msg, key []byte) ([]byte, error) {
	gcm, err := createGCMAEAD(key)

	if err != nil {
		return nil, err
	}

	return gcm.Seal(nil, nil, msg, nil), nil
}

// Decrypt reverses Encrypt using the same key.
func Decrypt(enc, key []byte) ([]byte, error) {
	gcm, err := createGCMAEAD(key)

	if err != nil {
		return nil, err
	}

	return gcm.Open(nil, nil, enc, nil)
}

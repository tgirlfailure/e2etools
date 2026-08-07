package gcmops

import (
	"crypto/aes"
	"crypto/cipher"
)

func createGCMAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)

	if err != nil {
		return nil, err
	}

	return cipher.NewGCMWithRandomNonce(block)
}

func Encrypt(msg, key []byte) ([]byte, error) {
	gcm, err := createGCMAEAD(key)

	if err != nil {
		return nil, err
	}

	return gcm.Seal(nil, nil, msg, nil), nil
}

func Decrypt(enc, key []byte) ([]byte, error) {
	gcm, err := createGCMAEAD(key)

	if err != nil {
		return nil, err
	}

	return gcm.Open(nil, nil, enc, nil)
}

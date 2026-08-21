package secops

import (
	"crypto/mlkem"
	"crypto/sha512"
	"encoding/hex"
	"strings"

	"github.com/tgirlfailure/e2etools/encops"
)

// PrivateKeyRing holds a fixed-size set of decapsulation keys.
type PrivateKeyRing [10]*mlkem.DecapsulationKey1024

func NewPrivateKeyRing() (*PrivateKeyRing, error) {
	pkr := PrivateKeyRing{}

	// Generate one private key per slot in the ring.
	for i := range 10 {
		dk, err := mlkem.GenerateKey1024()

		if err != nil {
			return nil, err
		}

		pkr[i] = dk
	}

	return &pkr, nil
}

// ToHex serializes all private keys into a separator-delimited hex string.
func (pkr PrivateKeyRing) ToHex(sep string) string {
	key_byte_arrays := [][]byte{}

	for _, key := range pkr {
		key_byte_arrays = append(key_byte_arrays, key.Bytes())
	}

	return strings.Join(encops.EncodeAll(key_byte_arrays, hex.EncodeToString), sep)
}

// LoadHex reconstructs a private key ring from hex-encoded key material.
func (pkr *PrivateKeyRing) LoadHex(enc, sep string) error {
	key_byte_arrays, err := encops.DecodeAll(strings.Split(enc, sep), hex.DecodeString)

	if err != nil {
		return err
	}

	if len(key_byte_arrays) != 10 {
		return ErrMalformedHex
	}

	new_keyring, err := encops.ParseAll(key_byte_arrays, mlkem.NewDecapsulationKey1024)

	if err != nil {
		return err
	}

	for i := range 10 {
		pkr[i] = new_keyring[i]
	}

	return nil
}

// PublicKeyRing derives the matching public keys from the private ring.
func (pkr PrivateKeyRing) PublicKeyRing() *PublicKeyRing {
	pub := PublicKeyRing{}

	for i := range 10 {
		pub[i] = pkr[i].EncapsulationKey()
	}

	return &pub
}

// DecapsulateSecret tries each private key until one successfully decrypts the
// ciphertext and produces a plaintext whose hash matches the stored hash.
func (pkr PrivateKeyRing) DecapsulateSecret(enc *EncapsulatedSecret) ([]byte, error) {
	if enc == nil {
		return nil, ErrNilEncapsulatedSecret
	}

	var secret []byte = nil

	for _, key := range pkr {
		secret, _ = key.Decapsulate(enc.ciphertext)

		// This also covers the case where the wrong key happens to produce
		// some output; the hash check ensures we only accept the real secret.
		if secret != nil {
			if sha512.Sum512(secret) == [64]byte(enc.hash) {
				return secret, nil
			}

			secret = nil
		}
	}

	if secret == nil {
		return nil, ErrCannotDecapsulate
	}

	return secret, nil
}

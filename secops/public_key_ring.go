package secops

import (
	"crypto/mlkem"
	"crypto/rand"
	"encoding/hex"
	"math/big"
	"strings"

	"github.com/tgirlfailure/e2etools/encops"
)

// PublicKeyRing is the public-facing companion to PrivateKeyRing.
type PublicKeyRing [10]*mlkem.EncapsulationKey1024

// ToHex serializes all public keys into a separator-delimited hex string.
func (pkr PublicKeyRing) ToHex(sep string) string {
	data := [][]byte{}
	for _, key := range pkr {
		data = append(data, key.Bytes())
	}

	return strings.Join(encops.EncodeAll(data, hex.EncodeToString), sep)
}

// LoadHex reconstructs a public key ring from hex-encoded key material.
func (pkr *PublicKeyRing) LoadHex(enc, sep string) error {
	key_byte_arrays, err := encops.DecodeAll(strings.Split(enc, sep), hex.DecodeString)

	if err != nil {
		return err
	}

	if len(key_byte_arrays) != 10 {
		return ErrMalformedHex
	}

	new_keyring, err := encops.ParseAll(key_byte_arrays, mlkem.NewEncapsulationKey1024)

	if err != nil {
		return err
	}

	for i := range 10 {
		pkr[i] = new_keyring[i]
	}

	return nil
}

// Encapsulate picks one public key at random, encrypts with it, and returns
// the plaintext secret along with its ciphertext and verification hash.
func (pkr *PublicKeyRing) Encapsulate() (*EncapsulatedSecret, error) {
	random_index, _ := rand.Int(rand.Reader, big.NewInt(10))
	secret, ciphertext := pkr[random_index.Int64()].Encapsulate()

	return NewEncapsulatedSecret(secret, ciphertext)
}

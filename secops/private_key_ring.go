package secops

import (
	"crypto/mlkem"
	"crypto/sha512"
	"encoding/hex"
	"strings"

	"github.com/tgirlfailure/e2etools/encops"
)

type PrivateKeyRing [10]*mlkem.DecapsulationKey1024

func NewPrivateKeyRing() (*PrivateKeyRing, error) {
	pkr := PrivateKeyRing{}

	for i := range 10 {
		dk, err := mlkem.GenerateKey1024()

		if err != nil {
			return nil, err
		}

		pkr[i] = dk
	}

	return &pkr, nil
}

func (pkr PrivateKeyRing) ToHex(sep string) string {
	key_byte_arrays := [][]byte{}

	for _, key := range pkr {
		key_byte_arrays = append(key_byte_arrays, key.Bytes())
	}

	return strings.Join(encops.EncodeAll(key_byte_arrays, hex.EncodeToString), sep)
}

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

func (pkr PrivateKeyRing) PublicKeyRing() *PublicKeyRing {
	pub := PublicKeyRing{}

	for i := range 10 {
		pub[i] = pkr[i].EncapsulationKey()
	}

	return &pub
}

// tries all available decapsulation keys to see
// which one the other end's picked for encapsulation.
// fails if none of the keys manage to decrypt the
// encapsulated secret into a plaintext that matches
// the provided hex.
func (pkr PrivateKeyRing) DecapsulateSecret(enc *EncapsulatedSecret) ([]byte, error) {
	if enc == nil {
		return nil, ErrNilEncapsulatedSecret
	}

	var secret []byte = nil

	for _, key := range pkr {
		secret, _ = key.Decapsulate(enc.ciphertext)

		// this also handles the hypothetical case of the wrong key working.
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

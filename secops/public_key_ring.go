package secops

import (
	"crypto/mlkem"
	"crypto/rand"
	"encoding/hex"
	"math/big"
	"strings"

	"github.com/tgirlfailure/e2etools/encops"
)

type PublicKeyRing [10]*mlkem.EncapsulationKey1024

func (pkr PublicKeyRing) ToHex(sep string) string {
	data := [][]byte{}
	for _, key := range pkr {
		data = append(data, key.Bytes())
	}

	return strings.Join(encops.EncodeAll(data, hex.EncodeToString), sep)
}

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

// returns the shared secret, its encrypted form, and its hash.
// picks one of the provided encapsulation keys at random and uses it.
// the other encapsulation keys are essentially red herrings, making
// it effectively impossible to gague anything about the secret.
func (pkr *PublicKeyRing) Encapsulate() (*EncapsulatedSecret, error) {
	random_index, _ := rand.Int(rand.Reader, big.NewInt(10))
	secret, ciphertext := pkr[random_index.Int64()].Encapsulate()

	return NewEncapsulatedSecret(secret, ciphertext)
}

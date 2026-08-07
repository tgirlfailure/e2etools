package secops

import (
	"crypto/sha512"
	"encoding/hex"
	"strings"
)

type EncapsulatedSecret struct {
	secret     []byte
	ciphertext []byte
	hash       []byte
}

func NewEncapsulatedSecret(secret, ciphertext []byte) (*EncapsulatedSecret, error) {
	if secret == nil || ciphertext == nil {
		return nil, ErrAllValuesRequired
	}

	hash := sha512.Sum512(secret)

	return &EncapsulatedSecret{
		secret:     secret,
		ciphertext: ciphertext,
		hash:       hash[:],
	}, nil
}

func (es EncapsulatedSecret) Secret() []byte {
	return es.secret
}

// excludes plaintext secret. designed for shipping.
func (es EncapsulatedSecret) ToHex(sep string) string {
	return hex.EncodeToString(es.ciphertext) + sep + hex.EncodeToString(es.hash)
}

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

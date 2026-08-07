package keyops

import (
	"crypto/hkdf"
	"crypto/sha512"

	"github.com/tgirlfailure/e2etools/gcmops"
)

type KeyGenerator struct {
	secret         []byte
	key_length     int
	salt_generator SaltGenerator
}

func NewKeyGenerator(secret []byte, key_length int, salt_generator SaltGenerator) *KeyGenerator {
	return &KeyGenerator{
		secret:         secret,
		key_length:     key_length,
		salt_generator: salt_generator,
	}
}

func (kg KeyGenerator) Derive(salt []byte) ([]byte, error) {
	return hkdf.Key(sha512.New, kg.secret, salt, "", kg.key_length)
}

func (kg KeyGenerator) NewKey() ([]byte, []byte, error) {
	salt := kg.salt_generator()
	key, err := hkdf.Key(sha512.New, kg.secret, salt, "", kg.key_length)

	return key, salt, err
}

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

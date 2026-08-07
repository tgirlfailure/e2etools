package gcmops

import (
	"encoding/hex"
	"strings"

	"github.com/tgirlfailure/e2etools/encops"
)

type Ciphertext struct {
	encrypted []byte
	kdf_salt  []byte
}

func NewCiphertext(encrypted, kdf_salt []byte) *Ciphertext {
	return &Ciphertext{
		encrypted: encrypted,
		kdf_salt:  kdf_salt,
	}
}

func (c Ciphertext) Encrypted() []byte {
	return c.encrypted
}

func (c Ciphertext) KDFSalt() []byte {
	return c.kdf_salt
}

func (c Ciphertext) ToHex(sep string) string {
	return strings.Join(encops.EncodeAll([][]byte{c.encrypted, c.kdf_salt}, hex.EncodeToString), sep)
}

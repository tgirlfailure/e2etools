package sigops

import (
	"encoding/hex"
	"strings"

	"github.com/tgirlfailure/e2etools/encops"
)

type Signature [10][]byte

func (s *Signature) LoadHex(enc string, sep string) error {
	parts := strings.Split(enc, sep)

	if len(parts) != 10 {
		return ErrBadSignatureLength
	}

	decoded_sig, err := encops.DecodeAll(parts, hex.DecodeString)

	if err != nil {
		return err
	}

	for i := range 10 {
		s[i] = decoded_sig[i]
	}

	return nil
}

func (s Signature) ToHex(sep string) (string, error) {
	return strings.Join(encops.EncodeAll(s[:], hex.EncodeToString), sep), nil
}

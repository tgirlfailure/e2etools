package sigops

import (
	"encoding/hex"
	"strings"

	"github.com/tgirlfailure/e2etools/encops"
)

// Signature stores the 10 per-key signatures as raw byte slices.
type Signature [10][]byte

// LoadHex decodes a hex-encoded signature string into the signature slots.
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

// ToHex serializes the signature into a separator-delimited hex string.
func (s Signature) ToHex(sep string) (string, error) {
	return strings.Join(encops.EncodeAll(s[:], hex.EncodeToString), sep), nil
}

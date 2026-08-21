package sigops

import "errors"

var (
	// ErrBadSignatureLength is returned when a serialized signature doesn't
	// contain the expected 10 components.
	ErrBadSignatureLength = errors.New("signature length mismatch.")
	ErrMalformedHex       = errors.New("cannot decode provided hex.")
)

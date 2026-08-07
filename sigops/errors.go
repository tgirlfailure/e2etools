package sigops

import "errors"

var (
	ErrBadSignatureLength = errors.New("signature length mismatch.")
	ErrMalformedHex       = errors.New("cannot decode provided hex.")
)

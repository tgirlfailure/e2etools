package secops

import "errors"

var (
	ErrCannotDeriveFromNil   = errors.New("cannot derive a public keyring from nil.")
	ErrAllValuesRequired     = errors.New("neither 'secret' nor 'ciphertext' can be nil.")
	ErrMalformedHex          = errors.New("cannot decode provided hex.")
	ErrNilEncapsulatedSecret = errors.New("cannot decapsulate nil.")
	ErrCannotDecapsulate     = errors.New("none of the keys matched.")
)

package keyops

import "errors"

var (
	// ErrNilCiphertext is returned when Decrypt is given a nil ciphertext, or a
	// ciphertext with missing parts.
	ErrNilCiphertext = errors.New("ciphertext instance, nor any of its args, cannot be nil.")
)

package keyops

import "errors"

var (
	ErrNilCiphertext = errors.New("ciphertext instance, nor any of its args, cannot be nil.")
)

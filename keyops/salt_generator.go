package keyops

import (
	"strconv"
	"time"
)

// SaltGenerator is a function that returns a salt for key derivation.
type SaltGenerator func() []byte

var (
	// UNIX_SECONDS_SALT_GENERATOR produces a salt from the current Unix time in
	// seconds.
	//
	// This is simple, but not very strong as a salt source if used in contexts
	// where uniqueness or unpredictability matters.
	UNIX_SECONDS_SALT_GENERATOR SaltGenerator = func() []byte { return []byte(strconv.Itoa(int(time.Now().Unix()))) }
)

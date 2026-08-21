package otpops

import "crypto/sha1"

var (
	// DEFAULT_HOTP_HASH_FUNCTION is the fallback hash used for HOTP generation
	// when the caller doesn't provide one.
	DEFAULT_HOTP_HASH_FUNCTION = sha1.New
)

const (
	// DEFAULT_TOTP_X is the default time step, in seconds, for TOTP codes.
	DEFAULT_TOTP_X = 30
	// DEFAULT_TOTP_T0 is the default Unix start time for TOTP calculation.
	DEFAULT_TOTP_T0 = 0
)

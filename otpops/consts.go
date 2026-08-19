package otpops

import "crypto/sha1"

var (
	DEFAULT_HOTP_HASH_FUNCTION = sha1.New
)

const (
	DEFAULT_TOTP_X  = 30
	DEFAULT_TOTP_T0 = 0
)

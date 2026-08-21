package otpops

import (
	"encoding/binary"
	"hash"
	"time"
)

// GenerateTOTPKey generates a time-based one-time password.
//
// It derives the moving factor from the current Unix time, using the configured
// time step x and start time t0, then delegates to HOTP generation.
func GenerateTOTPKey(secret []byte, x int, t0 int, digits int, hash_function func() hash.Hash) (int, error) {
	if x < 0 {
		x = DEFAULT_TOTP_X
	}

	if t0 < 0 {
		t0 = DEFAULT_TOTP_T0
	}

	now := int(time.Now().Unix())
	time_counter := ((now - t0) / x)
	time_counter_bytes := make([]byte, 8)
	binary.LittleEndian.PutUint64(time_counter_bytes, uint64(time_counter))

	return GenerateHOTPKey(secret, [8]byte(time_counter_bytes), digits, hash_function)
}

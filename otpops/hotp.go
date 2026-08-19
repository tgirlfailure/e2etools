package otpops

import (
	"crypto/hmac"
	"encoding/binary"
	"hash"
	"math"
)

func lowNBits(b byte, n int) byte {
	mask := byte((1 << n) - 1)
	return b & mask
}

func dynamicTruncation(hs []byte) int {
	offset := lowNBits(hs[len(hs)-1], 4)
	p := hs[offset : offset+4]
	// the magic number just takes the msb out.
	return int(binary.BigEndian.Uint32(p) & 0x7fffffff)
}

func getHS(secret []byte, moving_factor [8]byte, hash_function func() hash.Hash) ([]byte, error) {
	dig := hmac.New(hash_function, secret)

	if _, err := dig.Write(moving_factor[:]); err != nil {
		return nil, err
	}

	return dig.Sum(nil), nil
}

func GenerateHOTPKey(secret []byte, moving_factor [8]byte, digits int, hmac_hash_function func() hash.Hash) (int, error) {
	if hmac_hash_function == nil {
		hmac_hash_function = DEFAULT_HOTP_HASH_FUNCTION
	}

	hs, err := getHS(secret, moving_factor, hmac_hash_function)

	if err != nil {
		return -1, err
	}

	truncated := dynamicTruncation(hs)

	return int(math.Mod(float64(truncated), math.Pow(10, float64(digits)))), nil
}

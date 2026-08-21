package encops

// EncodeAll applies encoding_func to each byte slice in data and returns the
// resulting strings.
//
// Unlike DecodeAll and ParseAll, this one doesn't return an error because the
// encoder is assumed to be infallible.
func EncodeAll(data [][]byte, encoding_func func([]byte) string) []string {
	encoded := []string{}

	for _, array := range data {
		encoded = append(encoded, encoding_func(array))
	}

	return encoded
}

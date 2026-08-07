package encops

// encodes a list of byte arrays with a custom encoding funtion.
// encoding function can be hex.ToString, for example.
func EncodeAll(data [][]byte, encoding_func func([]byte) string) []string {
	encoded := []string{}

	for _, array := range data {
		encoded = append(encoded, encoding_func(array))
	}

	return encoded
}

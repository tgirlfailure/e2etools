package encops

func DecodeAll(data []string, decode_func func(string) ([]byte, error)) ([][]byte, error) {
	decoded := [][]byte{}

	for _, encoded := range data {
		array, err := decode_func(encoded)

		if err != nil {
			return nil, err
		}

		decoded = append(decoded, array)
	}

	return decoded, nil
}

func ParseAll[T1, T2 any](data []T1, parse_func func(T1) (T2, error)) ([]T2, error) {
	parsed_items := []T2{}

	for _, item := range data {
		parsed, err := parse_func(item)

		if err != nil {
			return nil, err
		}

		parsed_items = append(parsed_items, parsed)
	}

	return parsed_items, nil
}

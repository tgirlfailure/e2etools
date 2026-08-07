package sigops

import (
	"crypto/ed25519"
	"crypto/rand"
)

func NewKeyRings() (*PublicKeyRing, *PrivateKeyRing, error) {
	pubs, privs := PublicKeyRing{}, PrivateKeyRing{}

	for i := range 10 {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)

		if err != nil {
			return nil, nil, err
		}

		pubs[i], privs[i] = pub, priv
	}

	return &pubs, &privs, nil
}

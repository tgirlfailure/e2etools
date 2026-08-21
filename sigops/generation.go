package sigops

import (
	"crypto/ed25519"
	"crypto/rand"
)

// NewKeyRings generates a matching set of public and private signing keys.
func NewKeyRings() (*PublicKeyRing, *PrivateKeyRing, error) {
	pubs, privs := PublicKeyRing{}, PrivateKeyRing{}

	// Build 10 keypairs so the ring has one signing key per slot.
	for i := range 10 {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)

		if err != nil {
			return nil, nil, err
		}

		pubs[i], privs[i] = pub, priv
	}

	return &pubs, &privs, nil
}

package crypto

import (
	"errors"
	"fmt"

	"github.com/algorand/falcon"
	myfalcon "github.com/gh4rib/pqpg/internal/falcon"
)

// falconAdapter is Falcon-1024 (internal/falcon) as a DSA.
type falconAdapter struct{}

func (f *falconAdapter) Name() string {
	return "Falcon-1024"
}

func (f *falconAdapter) PublicKeySize() int {
	return falcon.PublicKeySize
}

func (f *falconAdapter) PrivateKeySize() int {
	return falcon.PrivateKeySize
}

func (f *falconAdapter) SignatureSize() int {
	return falcon.SignatureMaxSize // Falcon signatures are variable; we return the max bounds
}

func (f *falconAdapter) GenerateKeyPair() ([]byte, []byte, error) {
	kp, err := myfalcon.GenerateKeyPair(nil)
	if err != nil {
		return nil, nil, err
	}

	pub := make([]byte, len(kp.PublicKey))
	copy(pub, kp.PublicKey[:])

	priv := make([]byte, len(kp.PrivateKey))
	copy(priv, kp.PrivateKey[:])

	return pub, priv, nil
}

func (f *falconAdapter) Sign(privKey []byte, message []byte) ([]byte, error) {
	if len(privKey) == 0 {
		return nil, errors.New("falcon private key is empty")
	}

	var sk falcon.PrivateKey
	if len(privKey) != len(sk) {
		return nil, fmt.Errorf("invalid falcon private key length: expected %d, got %d", len(sk), len(privKey))
	}
	copy(sk[:], privKey)

	kp := myfalcon.KeyPair{
		PrivateKey: sk,
	}

	sig, err := kp.Sign(message)
	if err != nil {
		return nil, err
	}

	return []byte(sig), nil
}

func (f *falconAdapter) Verify(pubKey []byte, message []byte, signature []byte) bool {
	if len(pubKey) == 0 || len(signature) == 0 {
		return false
	}

	var pk falcon.PublicKey
	if len(pubKey) != len(pk) {
		return false
	}
	copy(pk[:], pubKey)

	err := myfalcon.Verify(message, falcon.CompressedSignature(signature), pk)
	return err == nil
}

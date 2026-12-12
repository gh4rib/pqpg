package crypto

import (
	"fmt"

	"github.com/cloudflare/circl/sign"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
)

type genericDSAAdapter struct {
	name   string
	scheme sign.Scheme
}

func (a *genericDSAAdapter) Name() string        { return a.name }
func (a *genericDSAAdapter) PublicKeySize() int  { return a.scheme.PublicKeySize() }
func (a *genericDSAAdapter) PrivateKeySize() int { return a.scheme.PrivateKeySize() }
func (a *genericDSAAdapter) SignatureSize() int  { return a.scheme.SignatureSize() }

func (a *genericDSAAdapter) GenerateKeyPair() ([]byte, []byte, error) {
	pub, priv, err := a.scheme.GenerateKey()
	if err != nil {
		return nil, nil, err
	}
	pubBytes, err := pub.MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	privBytes, err := priv.MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	return pubBytes, privBytes, nil
}

func (a *genericDSAAdapter) Sign(privKeyBytes, message []byte) ([]byte, error) {
	priv, err := a.scheme.UnmarshalBinaryPrivateKey(privKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid signature private key: %w", err)
	}

	sig := a.scheme.Sign(priv, message, nil)
	return sig, nil
}

func (a *genericDSAAdapter) Verify(pubKeyBytes, message, signature []byte) bool {
	pub, err := a.scheme.UnmarshalBinaryPublicKey(pubKeyBytes)
	if err != nil {
		return false
	}

	return a.scheme.Verify(pub, message, signature, nil)
}

func GetDSA(name string) (DSA, error) {
	switch name {
	// NIST FIPS 204 Standard (ML-DSA-44 only inside a hybrid: no ID of its own)
	case "ML-DSA-44":
		return &genericDSAAdapter{name: name, scheme: mldsa44.Scheme()}, nil
	case "ML-DSA-65":
		return &genericDSAAdapter{name: name, scheme: mldsa65.Scheme()}, nil
	case "ML-DSA-87":
		return &genericDSAAdapter{name: name, scheme: mldsa87.Scheme()}, nil

	// Category 1
	case "SLH-DSA-SHA2-128s":
		return &genericDSAAdapter{name: name, scheme: slhdsa.SHA2_128s.Scheme()}, nil
	case "SLH-DSA-SHA2-128f":
		return &genericDSAAdapter{name: name, scheme: slhdsa.SHA2_128f.Scheme()}, nil
	case "SLH-DSA-SHAKE-128s":
		return &genericDSAAdapter{name: name, scheme: slhdsa.SHAKE_128s.Scheme()}, nil
	case "SLH-DSA-SHAKE-128f":
		return &genericDSAAdapter{name: name, scheme: slhdsa.SHAKE_128f.Scheme()}, nil

	// Category 3
	case "SLH-DSA-SHA2-192s":
		return &genericDSAAdapter{name: name, scheme: slhdsa.SHA2_192s.Scheme()}, nil
	case "SLH-DSA-SHA2-192f":
		return &genericDSAAdapter{name: name, scheme: slhdsa.SHA2_192f.Scheme()}, nil
	case "SLH-DSA-SHAKE-192s":
		return &genericDSAAdapter{name: name, scheme: slhdsa.SHAKE_192s.Scheme()}, nil
	case "SLH-DSA-SHAKE-192f":
		return &genericDSAAdapter{name: name, scheme: slhdsa.SHAKE_192f.Scheme()}, nil

	// Category 5
	case "SLH-DSA-SHA2-256s":
		return &genericDSAAdapter{name: name, scheme: slhdsa.SHA2_256s.Scheme()}, nil
	case "SLH-DSA-SHA2-256f":
		return &genericDSAAdapter{name: name, scheme: slhdsa.SHA2_256f.Scheme()}, nil
	case "SLH-DSA-SHAKE-256s":
		return &genericDSAAdapter{name: name, scheme: slhdsa.SHAKE_256s.Scheme()}, nil
	case "SLH-DSA-SHAKE-256f":
		return &genericDSAAdapter{name: name, scheme: slhdsa.SHAKE_256f.Scheme()}, nil

	default:
		return nil, fmt.Errorf("unsupported DSA variant: %s", name)
	}
}

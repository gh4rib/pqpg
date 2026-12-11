package crypto

import (
	"errors"
	"fmt"
	"strings"
)

type Registry struct{}

func NewRegistry() *Registry {
	return &Registry{}
}

func (r *Registry) GetXOF(name string) (XOF, error) {
	switch name {
	case "SHAKE128":
		return &shakeAdapter{variant: "SHAKE128"}, nil
	case "SHAKE256":
		return &shakeAdapter{variant: "SHAKE256"}, nil
	case "SHA3-256":
		return &sha3StandardAdapter{variant: "SHA3-256"}, nil
	case "SHA3-384":
		return &sha3StandardAdapter{variant: "SHA3-384"}, nil
	case "SHA3-512":
		return &sha3StandardAdapter{variant: "SHA3-512"}, nil
	case "SHA-512":
		return &sha2Adapter{}, nil
	case "KangarooTwelve":
		return &k12Adapter{}, nil
	case "Skein-256":
		return &skeinAdapter{variant: "Skein-256"}, nil
	case "Skein-512":
		return &skeinAdapter{variant: "Skein-512"}, nil
	case "Skein-1024":
		return &skeinAdapter{variant: "Skein-1024"}, nil
	case "BLAKE3-512":
		return &blake3Adapter{}, nil
	default:
		return nil, fmt.Errorf("hash/XOF primitive not found: %s", name)
	}
}

func (r *Registry) GetKEM(name string) (KEM, error) {
	if err := checkNotRetired(name); err != nil {
		return nil, err
	}
	// 1. DYNAMIC COMBINER NAMESPACE
	if strings.HasPrefix(name, "Hybrid-") {
		base := strings.TrimPrefix(name, "Hybrid-")
		parts := strings.Split(base, "+")

		if len(parts) == 2 {
			pqName := parts[0]
			curve := parts[1]
			if curve != "X25519" && curve != "X448" {
				return nil, fmt.Errorf("hybrid KEM %s: unsupported curve %q", name, curve)
			}

			pqKEM, err := r.GetKEM(pqName)
			if err != nil {
				return nil, err
			}
			return &hybridKEMAdapter{pqKEM: pqKEM, eccCurve: curve}, nil
		}
	}

	// 2. HPQC EXPLICIT NAMESPACE
	if strings.HasPrefix(name, "Hpqc-") {
		hpqcName := strings.TrimPrefix(name, "Hpqc-")
		return GetHPQCKEM(hpqcName)
	}

	// 3. OQS EXPLICIT NAMESPACE
	if strings.HasPrefix(name, "Oqs-") {
		oqsName := strings.TrimPrefix(name, "Oqs-")
		return GetOQSKEM(oqsName)
	}

	// 4. CIRCL DEFAULT NAMESPACE
	return GetKEM(name)
}

func (r *Registry) GetDSA(name string) (DSA, error) {
	if err := checkNotRetired(name); err != nil {
		return nil, err
	}
	// 1. DYNAMIC COMBINER NAMESPACE
	if strings.HasPrefix(name, "Hybrid-") {
		base := strings.TrimPrefix(name, "Hybrid-")
		parts := strings.Split(base, "+")

		if len(parts) == 2 {
			pqName := parts[0]
			curve := parts[1]
			if curve != "Ed25519" && curve != "Ed448" {
				return nil, fmt.Errorf("hybrid signature %s: unsupported curve %q", name, curve)
			}

			pqDSA, err := r.GetDSA(pqName)
			if err != nil {
				return nil, err
			}
			return &hybridDSAAdapter{pqDSA: pqDSA, eccCurve: curve}, nil
		}
	}

	// 2. HPQC EXPLICIT NAMESPACE
	if strings.HasPrefix(name, "Hpqc-") {
		hpqcName := strings.TrimPrefix(name, "Hpqc-")
		return GetHPQCDSA(hpqcName)
	}

	// 3. OQS EXPLICIT NAMESPACE
	if strings.HasPrefix(name, "Oqs-") {
		oqsName := strings.TrimPrefix(name, "Oqs-")
		return GetOQSDSA(oqsName)
	}

	// 4. PURE CGO FALCON INTERCEPT
	if name == "Falcon-1024" {
		return &falconAdapter{}, nil
	}

	// 5. CIRCL DEFAULT NAMESPACE
	return GetDSA(name)
}

func (r *Registry) GetAEAD(name string) (AEAD, error) {
	return GetAEAD(name)
}

// CheckSuite reports whether four algorithm names can form a new identity.
// Every name must be in its registry (ids.go) with the right kind, none may
// be retired, and each must build an adapter here. The combination does
// not have to be a suite from the suite table: tests and older profiles use
// others.
func (r *Registry) CheckSuite(kemSuite, dsaSuite, aeadSuite, hashSuite string) error {
	if err := checkComponents(kemSuite, dsaSuite, aeadSuite, hashSuite); err != nil {
		return err
	}
	if _, err := r.GetXOF(hashSuite); err != nil {
		return err
	}
	if _, err := r.GetKEM(kemSuite); err != nil {
		return err
	}
	if _, err := r.GetAEAD(aeadSuite); err != nil {
		return err
	}
	if info, _ := PubKeyByName(dsaSuite); info.Stateful {
		_, err := r.GetStatefulDSA(dsaSuite)
		return err
	}
	_, err := r.GetDSA(dsaSuite)
	return err
}

// ErrRetired is returned for a retired algorithm (see Retired).
var ErrRetired = errors.New("algorithm is retired and no longer supported; a key that uses it must be generated again")

// checkNotRetired refuses a retired algorithm. Pre-standard Kyber and
// Dilithium are refused by family, because hpqc and liboqs still offer them
// under names that never had an ID, such as Oqs-Kyber512. ML-KEM and ML-DSA
// are different algorithms under different names and are not affected.
func checkNotRetired(name string) error {
	info, ok := PubKeyByName(name)
	lower := strings.ToLower(name)
	if ok && info.Status == Retired || strings.Contains(lower, "kyber") || strings.Contains(lower, "dilithium") {
		return fmt.Errorf("%s: %w", name, ErrRetired)
	}
	return nil
}

func checkComponents(kem, sig, aead, hash string) error {
	k, ok := PubKeyByName(kem)
	if !ok {
		return fmt.Errorf("unknown KEM %q", kem)
	}
	if k.Usage()&UsageEncrypt == 0 {
		return fmt.Errorf("%s is not a KEM", kem)
	}
	g, ok := PubKeyByName(sig)
	if !ok {
		return fmt.Errorf("unknown signature scheme %q", sig)
	}
	if g.Usage()&UsageSign == 0 {
		return fmt.Errorf("%s is not a signature scheme", sig)
	}
	a, ok := AEADByName(aead)
	if !ok {
		return fmt.Errorf("unknown AEAD %q", aead)
	}
	h, ok := HashByName(hash)
	if !ok {
		return fmt.Errorf("unknown hash %q", hash)
	}
	for _, c := range []struct {
		name   string
		status Status
	}{{kem, k.Status}, {sig, g.Status}, {aead, a.Status}, {hash, h.Status}} {
		if c.status == Retired {
			return fmt.Errorf("%s: %w", c.name, ErrRetired)
		}
	}
	return nil
}

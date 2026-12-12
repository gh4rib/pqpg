package crypto

import (
	"errors"

	"golang.org/x/crypto/sha3"
)

// errLowOrderPoint is returned when the X25519/X448 public key or ciphertext
// is a low-order point, which would make the ECDH shared secret all zeros.
var errLowOrderPoint = errors.New("hybrid KEM: X25519/X448 point has low order")

// hybridKEMAdapter combines a post-quantum KEM with a classical
// Diffie-Hellman half (classical.go). Keys and ciphertexts are the classical
// part followed by the post-quantum part; the shared secret is
// SHA3-512(ss_ecc || ss_pq || ciphertext), and message format v4 binds it
// further with CombineKEM (algorithm ID, ciphertext, public key).
type hybridKEMAdapter struct {
	pqKEM    KEM
	eccCurve string // the name after "+", a key of classicalKEMs
	ecc      classicalKEM
}

func newHybridKEM(pq KEM, curve string) (*hybridKEMAdapter, bool) {
	ecc, ok := classicalKEMs[curve]
	if !ok {
		return nil, false
	}
	return &hybridKEMAdapter{pqKEM: pq, eccCurve: curve, ecc: ecc}, true
}

func (h *hybridKEMAdapter) getECCLengths() (pubLen, privLen, ctLen int) {
	return h.ecc.sizes()
}

func (h *hybridKEMAdapter) GenerateKeyPair() ([]byte, []byte, error) {
	pqPub, pqPriv, err := h.pqKEM.GenerateKeyPair()
	if err != nil {
		return nil, nil, err
	}
	eccPub, eccPriv, err := h.ecc.generate()
	if err != nil {
		return nil, nil, err
	}
	return append(eccPub, pqPub...), append(eccPriv, pqPriv...), nil
}

func (h *hybridKEMAdapter) Encapsulate(pubKey []byte) ([]byte, []byte, error) {
	eccPubLen, _, _ := h.getECCLengths()
	if len(pubKey) < eccPubLen {
		return nil, nil, errors.New("invalid hybrid public key length")
	}

	// 1. Post-quantum half
	pqCT, pqSS, err := h.pqKEM.Encapsulate(pubKey[eccPubLen:])
	if err != nil {
		return nil, nil, err
	}

	// 2. Ephemeral Diffie-Hellman
	eccCT, eccSS, err := h.ecc.encapsulate(pubKey[:eccPubLen])
	if err != nil {
		return nil, nil, err
	}

	finalCT := append(eccCT, pqCT...)
	return finalCT, combineHybrid(eccSS, pqSS, finalCT), nil
}

func (h *hybridKEMAdapter) Decapsulate(ciphertext, privKey []byte) ([]byte, error) {
	_, eccPrivLen, eccCTLen := h.getECCLengths()
	if len(ciphertext) < eccCTLen || len(privKey) < eccPrivLen {
		return nil, errors.New("invalid hybrid ciphertext or private key length")
	}

	// 1. Post-quantum half
	pqSS, err := h.pqKEM.Decapsulate(ciphertext[eccCTLen:], privKey[eccPrivLen:])
	if err != nil {
		return nil, err
	}

	// 2. Diffie-Hellman
	eccSS, err := h.ecc.decapsulate(privKey[:eccPrivLen], ciphertext[:eccCTLen])
	if err != nil {
		return nil, err
	}
	return combineHybrid(eccSS, pqSS, ciphertext), nil
}

// combineHybrid is SHA3-512(ss_ecc || ss_pq || ct).
func combineHybrid(eccSS, pqSS, ct []byte) []byte {
	combiner := sha3.New512()
	combiner.Write(eccSS)
	combiner.Write(pqSS)
	combiner.Write(ct)
	return combiner.Sum(nil)
}

func (h *hybridKEMAdapter) Name() string {
	return "Hybrid-" + h.pqKEM.Name() + "+" + h.eccCurve
}

func (h *hybridKEMAdapter) PublicKeySize() int {
	eccPubLen, _, _ := h.getECCLengths()
	return eccPubLen + h.pqKEM.PublicKeySize()
}

func (h *hybridKEMAdapter) PrivateKeySize() int {
	_, eccPrivLen, _ := h.getECCLengths()
	return eccPrivLen + h.pqKEM.PrivateKeySize()
}

func (h *hybridKEMAdapter) CiphertextSize() int {
	_, _, eccCTLen := h.getECCLengths()
	return eccCTLen + h.pqKEM.CiphertextSize()
}

func (h *hybridKEMAdapter) SharedKeySize() int {
	// The SHA3-512 combiner outputs a 64-byte shared secret.
	return 64
}

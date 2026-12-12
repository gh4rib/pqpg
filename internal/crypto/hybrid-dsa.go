package crypto

import (
	"errors"
)

// hybridDSAAdapter combines a post-quantum signature scheme with a classical
// one (classical.go). Keys and signatures are the classical part followed by
// the post-quantum part, and both halves sign boundMessage.
type hybridDSAAdapter struct {
	pqDSA    DSA
	eccCurve string // the name after "+", a key of classicalSigners
	ecc      classicalSigner
}

func newHybridDSA(pq DSA, curve string) (*hybridDSAAdapter, bool) {
	ecc, ok := classicalSigners[curve]
	if !ok {
		return nil, false
	}
	return &hybridDSAAdapter{pqDSA: pq, eccCurve: curve, ecc: ecc}, true
}

func (h *hybridDSAAdapter) getECCLengths() (pubLen, privLen, sigLen int) {
	return h.ecc.sizes()
}

func (h *hybridDSAAdapter) GenerateKeyPair() ([]byte, []byte, error) {
	pqPub, pqPriv, err := h.pqDSA.GenerateKeyPair()
	if err != nil {
		return nil, nil, err
	}
	eccPub, eccPriv, err := h.ecc.generate()
	if err != nil {
		return nil, nil, err
	}

	// Combiner Layout: [ECC Key] || [PQ Key]
	return append(eccPub, pqPub...), append(eccPriv, pqPriv...), nil
}

// domainHybridSignature starts the message both halves of a hybrid signature
// sign; see boundMessage.
const domainHybridSignature = "PQPG-Hybrid-Signature-v2"

// boundMessage is what both halves of a hybrid signature sign:
//
//	"PQPG-Hybrid-Signature-v2" || 0x00 || Name() || 0x00 || message
//
// Naming the composite scheme binds each half to the pair, so neither half
// can be stripped off and passed off as a signature of its scheme alone (no
// PQPG protocol signs a message that starts with this label), nor combined
// with another key's half.
func (h *hybridDSAAdapter) boundMessage(message []byte) []byte {
	name := h.Name()
	m := make([]byte, 0, len(domainHybridSignature)+len(name)+2+len(message))
	m = append(m, domainHybridSignature...)
	m = append(m, 0)
	m = append(m, name...)
	m = append(m, 0)
	return append(m, message...)
}

// Sign returns eccSig || pqSig, both over boundMessage(message).
func (h *hybridDSAAdapter) Sign(privKey, message []byte) ([]byte, error) {
	return h.sign(privKey, h.boundMessage(message))
}

// Verify checks a signature made by Sign: both halves must verify over
// boundMessage(message).
func (h *hybridDSAAdapter) Verify(pubKey, message, signature []byte) bool {
	return h.verify(pubKey, h.boundMessage(message), signature)
}

func (h *hybridDSAAdapter) sign(privKey, message []byte) ([]byte, error) {
	_, eccPrivLen, _ := h.getECCLengths()
	if len(privKey) < eccPrivLen {
		return nil, errors.New("invalid hybrid private key length")
	}
	eccSig, err := h.ecc.sign(privKey[:eccPrivLen], message)
	if err != nil {
		return nil, err
	}
	pqSig, err := h.pqDSA.Sign(privKey[eccPrivLen:], message)
	if err != nil {
		return nil, err
	}
	return append(eccSig, pqSig...), nil
}

func (h *hybridDSAAdapter) verify(pubKey, message, signature []byte) bool {
	eccPubLen, _, eccSigLen := h.getECCLengths()
	if len(pubKey) < eccPubLen || len(signature) < eccSigLen {
		return false
	}
	if !h.ecc.verify(pubKey[:eccPubLen], message, signature[:eccSigLen]) {
		return false
	}
	return h.pqDSA.Verify(pubKey[eccPubLen:], message, signature[eccSigLen:])
}

func (h *hybridDSAAdapter) Name() string {
	return "Hybrid-" + h.pqDSA.Name() + "+" + h.eccCurve
}

func (h *hybridDSAAdapter) PublicKeySize() int {
	eccPubLen, _, _ := h.getECCLengths()
	return eccPubLen + h.pqDSA.PublicKeySize()
}

func (h *hybridDSAAdapter) PrivateKeySize() int {
	_, eccPrivLen, _ := h.getECCLengths()
	return eccPrivLen + h.pqDSA.PrivateKeySize()
}

func (h *hybridDSAAdapter) SignatureSize() int {
	_, _, eccSigLen := h.getECCLengths()
	return eccSigLen + h.pqDSA.SignatureSize()
}

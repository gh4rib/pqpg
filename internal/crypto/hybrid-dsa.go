package crypto

import (
	"crypto/rand"
	"errors"

	"github.com/cloudflare/circl/sign/ed25519"
	"github.com/cloudflare/circl/sign/ed448"
)

type hybridDSAAdapter struct {
	pqDSA    DSA
	eccCurve string // "Ed25519" or "Ed448"
}

func (h *hybridDSAAdapter) getECCLengths() (pubLen, privLen, sigLen int) {
	if h.eccCurve == "Ed25519" {
		return ed25519.PublicKeySize, ed25519.PrivateKeySize, ed25519.SignatureSize
	}
	return ed448.PublicKeySize, ed448.PrivateKeySize, ed448.SignatureSize
}

func (h *hybridDSAAdapter) GenerateKeyPair() ([]byte, []byte, error) {
	pqPub, pqPriv, err := h.pqDSA.GenerateKeyPair()
	if err != nil {
		return nil, nil, err
	}

	var eccPub, eccPriv []byte
	if h.eccCurve == "Ed25519" {
		eccPub, eccPriv, err = ed25519.GenerateKey(rand.Reader)
	} else {
		eccPub, eccPriv, err = ed448.GenerateKey(rand.Reader)
	}
	if err != nil {
		return nil, nil, err
	}

	// Combiner Layout: [ECC Key] || [PQ Key]
	pub := append(eccPub, pqPub...)
	priv := append(eccPriv, pqPriv...)
	return pub, priv, nil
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

// verifyLegacy checks a signature made before hybrid signatures were domain
// separated, when both halves signed message itself.
func (h *hybridDSAAdapter) verifyLegacy(pubKey, message, signature []byte) bool {
	return h.verify(pubKey, message, signature)
}

// VerifyLegacy verifies a signature in the form PQPG wrote before hybrid
// signatures were domain separated (envelopes v1/v2, detached signatures
// without a version). For non-hybrid schemes, whose signatures did not
// change, it is dsa.Verify. Use it only for files whose format version says
// they predate the change: a current signature does not verify with it.
func VerifyLegacy(dsa DSA, pubKey, message, signature []byte) bool {
	if h, ok := dsa.(*hybridDSAAdapter); ok {
		return h.verifyLegacy(pubKey, message, signature)
	}
	return dsa.Verify(pubKey, message, signature)
}

func (h *hybridDSAAdapter) sign(privKey, message []byte) ([]byte, error) {
	_, eccPrivLen, _ := h.getECCLengths()
	if len(privKey) < eccPrivLen {
		return nil, errors.New("invalid hybrid private key length")
	}

	eccPriv := privKey[:eccPrivLen]
	pqPriv := privKey[eccPrivLen:]

	var eccSig []byte
	if h.eccCurve == "Ed25519" {
		eccSig = ed25519.Sign(eccPriv, message)
	} else {
		// Ed448 takes a context string (RFC 8032); PQPG uses the empty one.
		eccSig = ed448.Sign(eccPriv, message, "")
	}

	pqSig, err := h.pqDSA.Sign(pqPriv, message)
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

	eccPub := pubKey[:eccPubLen]
	pqPub := pubKey[eccPubLen:]
	eccSig := signature[:eccSigLen]
	pqSig := signature[eccSigLen:]

	var classicalValid bool
	if h.eccCurve == "Ed25519" {
		classicalValid = ed25519.Verify(eccPub, message, eccSig)
	} else {
		classicalValid = ed448.Verify(eccPub, message, eccSig, "")
	}

	if !classicalValid {
		return false
	}

	return h.pqDSA.Verify(pqPub, message, pqSig)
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

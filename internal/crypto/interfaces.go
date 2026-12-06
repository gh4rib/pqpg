package crypto

import "io"

// KEM defines the contract for Key Encapsulation Mechanisms (both standard and hybrid).
type KEM interface {
	Name() string
	PublicKeySize() int
	PrivateKeySize() int
	CiphertextSize() int
	SharedKeySize() int // FIXED: Renamed to match CIRCL's API

	GenerateKeyPair() (pub, priv []byte, err error)
	Encapsulate(pubKey []byte) (ciphertext, sharedSecret []byte, err error)
	Decapsulate(ciphertext, privKey []byte) (sharedSecret []byte, err error)
}

// DSA defines the contract for Digital Signature Schemes.
type DSA interface {
	Name() string
	PublicKeySize() int
	PrivateKeySize() int
	SignatureSize() int

	GenerateKeyPair() (pub, priv []byte, err error)
	Sign(privKey, message []byte) (signature []byte, err error)
	Verify(pubKey, message, signature []byte) bool
}

// AEAD defines the unified block and lightweight authenticated encryption contract.
type AEAD interface {
	Name() string
	KeySize() int
	NonceSize() int

	Seal(key, nonce, plaintext, additionalData []byte) ([]byte, error)
	Open(key, nonce, ciphertext, additionalData []byte) ([]byte, error)
}

// XOF is a hash or extendable-output function used for key derivation,
// fingerprints and signature digests.
//
// Derive absorbs input (after anything already written), returns outputSize
// bytes and then RESETS the instance to the empty state. Call it once per
// derivation: a second Derive on the same instance hashes only its own input,
// so with nil input it returns the same public constant every time. To get
// several keys from one secret, Derive their combined length once and split
// the result.
type XOF interface {
	Name() string
	Write(p []byte) (n int, err error)
	Derive(input []byte, outputSize int) []byte
	NewWriter() io.Writer
}

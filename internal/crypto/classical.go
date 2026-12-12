package crypto

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"math/big"

	"github.com/cloudflare/circl/dh/x25519"
	"github.com/cloudflare/circl/dh/x448"
	"github.com/cloudflare/circl/sign/ed25519"
	"github.com/cloudflare/circl/sign/ed448"
)

// The classical halves of the hybrid KEMs and signatures. A hybrid's name
// ends in "+" and one of the names below; the bytes of the X25519, X448,
// Ed25519 and Ed448 halves are pinned by TestHybridGolden.

// classicalKEM is the Diffie-Hellman half of a hybrid KEM. Its ciphertext is
// an ephemeral public key. Every error fails closed.
type classicalKEM interface {
	sizes() (pubLen, privLen, ctLen int)
	generate() (pub, priv []byte, err error)
	encapsulate(peerPub []byte) (ct, ss []byte, err error)
	decapsulate(priv, ct []byte) (ss []byte, err error)
}

// classicalSigner is the classical half of a hybrid signature.
type classicalSigner interface {
	sizes() (pubLen, privLen, sigLen int)
	generate() (pub, priv []byte, err error)
	sign(priv, message []byte) ([]byte, error)
	verify(pub, message, sig []byte) bool
}

// classicalKEMs and classicalSigners map the name after "+" to the half.
var (
	classicalKEMs = map[string]classicalKEM{
		"X25519":     x25519Half{},
		"X448":       x448Half{},
		"ECDH-P-256": ecdhHalf{curve: ecdh.P256(), pubLen: 65, privLen: 32},
		"ECDH-P-384": ecdhHalf{curve: ecdh.P384(), pubLen: 97, privLen: 48},
		"ECDH-P-521": ecdhHalf{curve: ecdh.P521(), pubLen: 133, privLen: 66},
	}
	classicalSigners = map[string]classicalSigner{
		"Ed25519":     ed25519Half{},
		"Ed448":       ed448Half{},
		"ECDSA-P-256": ecdsaHalf{curve: elliptic.P256(), size: 32, digest: func(m []byte) []byte { d := sha256.Sum256(m); return d[:] }},
		"ECDSA-P-384": ecdsaHalf{curve: elliptic.P384(), size: 48, digest: func(m []byte) []byte { d := sha512.Sum384(m); return d[:] }},
		"ECDSA-P-521": ecdsaHalf{curve: elliptic.P521(), size: 66, digest: func(m []byte) []byte { d := sha512.Sum512(m); return d[:] }},
	}
)

// x25519Half: RFC 7748. Low-order points are refused (errLowOrderPoint).
type x25519Half struct{}

func (x25519Half) sizes() (int, int, int) { return x25519.Size, x25519.Size, x25519.Size }

func (x25519Half) generate() ([]byte, []byte, error) {
	var secret, public x25519.Key
	if _, err := rand.Read(secret[:]); err != nil {
		return nil, nil, err
	}
	x25519.KeyGen(&public, &secret)
	return public[:], secret[:], nil
}

func (h x25519Half) encapsulate(peerPub []byte) ([]byte, []byte, error) {
	if len(peerPub) != x25519.Size {
		return nil, nil, errors.New("X25519: wrong public key length")
	}
	ephPub, ephPriv, err := h.generate()
	if err != nil {
		return nil, nil, err
	}
	ss, err := h.decapsulate(ephPriv, peerPub)
	if err != nil {
		return nil, nil, err
	}
	return ephPub, ss, nil
}

func (x25519Half) decapsulate(priv, ct []byte) ([]byte, error) {
	if len(priv) != x25519.Size || len(ct) != x25519.Size {
		return nil, errors.New("X25519: wrong key length")
	}
	var my, peer, shared x25519.Key
	copy(my[:], priv)
	copy(peer[:], ct)
	if !x25519.Shared(&shared, &my, &peer) {
		return nil, errLowOrderPoint
	}
	return shared[:], nil
}

// x448Half: RFC 7748. Low-order points are refused (errLowOrderPoint).
type x448Half struct{}

func (x448Half) sizes() (int, int, int) { return x448.Size, x448.Size, x448.Size }

func (x448Half) generate() ([]byte, []byte, error) {
	var secret, public x448.Key
	if _, err := rand.Read(secret[:]); err != nil {
		return nil, nil, err
	}
	x448.KeyGen(&public, &secret)
	return public[:], secret[:], nil
}

func (h x448Half) encapsulate(peerPub []byte) ([]byte, []byte, error) {
	if len(peerPub) != x448.Size {
		return nil, nil, errors.New("X448: wrong public key length")
	}
	ephPub, ephPriv, err := h.generate()
	if err != nil {
		return nil, nil, err
	}
	ss, err := h.decapsulate(ephPriv, peerPub)
	if err != nil {
		return nil, nil, err
	}
	return ephPub, ss, nil
}

func (x448Half) decapsulate(priv, ct []byte) ([]byte, error) {
	if len(priv) != x448.Size || len(ct) != x448.Size {
		return nil, errors.New("X448: wrong key length")
	}
	var my, peer, shared x448.Key
	copy(my[:], priv)
	copy(peer[:], ct)
	if !x448.Shared(&shared, &my, &peer) {
		return nil, errLowOrderPoint
	}
	return shared[:], nil
}

// ecdhHalf: ECDH on a NIST curve (SP 800-56A), through crypto/ecdh. Public
// keys and ciphertexts are uncompressed points (SEC 1); crypto/ecdh refuses
// points not on the curve, the point at infinity and other encodings.
// Private keys are the fixed-length big-endian scalar. The shared secret is
// the x-coordinate.
type ecdhHalf struct {
	curve           ecdh.Curve
	pubLen, privLen int
}

func (h ecdhHalf) sizes() (int, int, int) { return h.pubLen, h.privLen, h.pubLen }

func (h ecdhHalf) generate() ([]byte, []byte, error) {
	k, err := h.curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return k.PublicKey().Bytes(), k.Bytes(), nil
}

func (h ecdhHalf) encapsulate(peerPub []byte) ([]byte, []byte, error) {
	peer, err := h.curve.NewPublicKey(peerPub)
	if err != nil {
		return nil, nil, fmt.Errorf("ECDH: invalid public key: %w", err)
	}
	eph, err := h.curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	ss, err := eph.ECDH(peer)
	if err != nil {
		return nil, nil, err
	}
	return eph.PublicKey().Bytes(), ss, nil
}

func (h ecdhHalf) decapsulate(priv, ct []byte) ([]byte, error) {
	k, err := h.curve.NewPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("ECDH: invalid private key: %w", err)
	}
	peer, err := h.curve.NewPublicKey(ct)
	if err != nil {
		return nil, fmt.Errorf("ECDH: invalid ciphertext: %w", err)
	}
	return k.ECDH(peer)
}

// ed25519Half: RFC 8032 Ed25519.
type ed25519Half struct{}

func (ed25519Half) sizes() (int, int, int) {
	return ed25519.PublicKeySize, ed25519.PrivateKeySize, ed25519.SignatureSize
}

func (ed25519Half) generate() ([]byte, []byte, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	return pub, priv, err
}

func (ed25519Half) sign(priv, message []byte) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("Ed25519: wrong private key length")
	}
	return ed25519.Sign(priv, message), nil
}

func (ed25519Half) verify(pub, message, sig []byte) bool {
	return len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, message, sig)
}

// ed448Half: RFC 8032 Ed448 with the empty context.
type ed448Half struct{}

func (ed448Half) sizes() (int, int, int) {
	return ed448.PublicKeySize, ed448.PrivateKeySize, ed448.SignatureSize
}

func (ed448Half) generate() ([]byte, []byte, error) {
	pub, priv, err := ed448.GenerateKey(rand.Reader)
	return pub, priv, err
}

func (ed448Half) sign(priv, message []byte) ([]byte, error) {
	if len(priv) != ed448.PrivateKeySize {
		return nil, errors.New("Ed448: wrong private key length")
	}
	return ed448.Sign(priv, message, ""), nil
}

func (ed448Half) verify(pub, message, sig []byte) bool {
	return len(pub) == ed448.PublicKeySize && ed448.Verify(pub, message, sig, "")
}

// ecdsaHalf: ECDSA on a NIST curve (FIPS 186-5) through crypto/ecdsa, with
// SHA-256, SHA-384 or SHA-512 for P-256, P-384 or P-521. Public keys are
// uncompressed points, private keys the fixed-length scalar, signatures
// r || s of fixed length. Signing always gives the low s (s <= n/2) and
// verification refuses a high one, so no one can turn a signature into a
// second valid one.
type ecdsaHalf struct {
	curve  elliptic.Curve
	size   int // octets of a scalar
	digest func([]byte) []byte
}

func (h ecdsaHalf) sizes() (int, int, int) { return 1 + 2*h.size, h.size, 2 * h.size }

func (h ecdsaHalf) generate() ([]byte, []byte, error) {
	k, err := ecdsa.GenerateKey(h.curve, rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	pub, err := k.PublicKey.Bytes()
	if err != nil {
		return nil, nil, err
	}
	priv, err := k.Bytes()
	if err != nil {
		return nil, nil, err
	}
	return pub, priv, nil
}

func (h ecdsaHalf) sign(priv, message []byte) ([]byte, error) {
	k, err := ecdsa.ParseRawPrivateKey(h.curve, priv)
	if err != nil {
		return nil, fmt.Errorf("ECDSA: invalid private key: %w", err)
	}
	r, s, err := ecdsa.Sign(rand.Reader, k, h.digest(message))
	if err != nil {
		return nil, err
	}
	n := h.curve.Params().N
	if s.Cmp(new(big.Int).Rsh(n, 1)) > 0 {
		s.Sub(n, s)
	}
	sig := make([]byte, 2*h.size)
	r.FillBytes(sig[:h.size])
	s.FillBytes(sig[h.size:])
	return sig, nil
}

func (h ecdsaHalf) verify(pub, message, sig []byte) bool {
	if len(sig) != 2*h.size {
		return false
	}
	k, err := ecdsa.ParseUncompressedPublicKey(h.curve, pub)
	if err != nil {
		return false
	}
	r := new(big.Int).SetBytes(sig[:h.size])
	s := new(big.Int).SetBytes(sig[h.size:])
	if s.Cmp(new(big.Int).Rsh(h.curve.Params().N, 1)) > 0 {
		return false
	}
	return ecdsa.Verify(k, h.digest(message), r, s)
}

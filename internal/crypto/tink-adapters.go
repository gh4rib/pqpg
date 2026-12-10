package crypto

import (
	"errors"

	aeadsubtle "github.com/tink-crypto/tink-go/v2/aead/subtle"
	daeadsubtle "github.com/tink-crypto/tink-go/v2/daead/subtle"
	macsubtle "github.com/tink-crypto/tink-go/v2/mac/subtle"
)

// AEADs from Google's Tink (github.com/tink-crypto/tink-go/v2).
//
// Tink does not let callers choose a nonce: its AEADs draw a random nonce
// (or IV) for every encryption and put it in front of the ciphertext, so a
// nonce can never be reused by mistake. PQPG's AEAD interface still passes
// a nonce, the one the encrypted-data packet derives for each chunk from
// the chunk index (see pqkey/seipd.go). A Tink adapter binds it by
// prefixing it to the associated data:
//
//	Seal(key, nonce, plaintext, ad) = Tink.Encrypt(plaintext, nonce || ad)
//
// The nonce has a fixed length, so the prefix is unambiguous, and a chunk
// moved to another position or message fails to authenticate. The output
// is Tink's: random nonce or IV || ciphertext || tag; its length is the
// plaintext length plus a fixed overhead, which is what the chunked format
// needs.
//
// AES-SIV is Tink's deterministic AEAD (RFC 5297 with one associated-data
// component). It needs no random nonce: the nonce in the associated data
// makes every chunk's input unique.

// tinkPrimitive is what the Tink AEADs and the deterministic AEAD share.
type tinkPrimitive interface {
	Encrypt(plaintext, associatedData []byte) ([]byte, error)
	Decrypt(ciphertext, associatedData []byte) ([]byte, error)
}

// tinkAESSIV adapts Tink's deterministic AEAD to tinkPrimitive.
type tinkAESSIV struct{ s *daeadsubtle.AESSIV }

func (t tinkAESSIV) Encrypt(p, ad []byte) ([]byte, error) { return t.s.EncryptDeterministically(p, ad) }
func (t tinkAESSIV) Decrypt(c, ad []byte) ([]byte, error) { return t.s.DecryptDeterministically(c, ad) }

type tinkAdapter struct {
	name      string
	keySize   int
	nonceSize int
	newPrim   func(key []byte) (tinkPrimitive, error)
}

func (a *tinkAdapter) Name() string   { return a.name }
func (a *tinkAdapter) KeySize() int   { return a.keySize }
func (a *tinkAdapter) NonceSize() int { return a.nonceSize }

func (a *tinkAdapter) prim(key []byte) (tinkPrimitive, error) {
	if len(key) != a.keySize {
		return nil, errors.New(a.name + ": wrong key size")
	}
	return a.newPrim(key)
}

func boundAD(nonce, ad []byte) []byte {
	return append(append(make([]byte, 0, len(nonce)+len(ad)), nonce...), ad...)
}

func (a *tinkAdapter) Seal(key, nonce, plaintext, ad []byte) ([]byte, error) {
	p, err := a.prim(key)
	if err != nil {
		return nil, err
	}
	return p.Encrypt(plaintext, boundAD(nonce, ad))
}

func (a *tinkAdapter) Open(key, nonce, ciphertext, ad []byte) ([]byte, error) {
	p, err := a.prim(key)
	if err != nil {
		return nil, err
	}
	return p.Decrypt(ciphertext, boundAD(nonce, ad))
}

// tinkCTRHMACTagSize and tinkCTRHMACIVSize are those of Tink's
// AES256_CTR_HMAC_SHA256 key template: a 16-octet IV, HMAC-SHA-256 with a
// 32-octet key, and the full 32-octet tag.
const (
	tinkCTRHMACIVSize  = 16
	tinkCTRHMACTagSize = 32
)

func newTinkAEAD(name string) (AEAD, bool) {
	switch name {
	case "Tink-AES-256-GCM-SIV":
		return &tinkAdapter{name: name, keySize: 32, nonceSize: 12, newPrim: func(k []byte) (tinkPrimitive, error) {
			return aeadsubtle.NewAESGCMSIV(k)
		}}, true
	case "Tink-AES-256-CTR-HMAC-SHA256":
		// The key is the AES-256 key followed by the HMAC-SHA-256 key.
		return &tinkAdapter{name: name, keySize: 64, nonceSize: 12, newPrim: func(k []byte) (tinkPrimitive, error) {
			ctr, err := aeadsubtle.NewAESCTR(k[:32], tinkCTRHMACIVSize)
			if err != nil {
				return nil, err
			}
			mac, err := macsubtle.NewHMAC("SHA256", k[32:], tinkCTRHMACTagSize)
			if err != nil {
				return nil, err
			}
			return aeadsubtle.NewEncryptThenAuthenticate(ctr, mac, tinkCTRHMACTagSize)
		}}, true
	case "Tink-AES-256-SIV":
		return &tinkAdapter{name: name, keySize: daeadsubtle.AESSIVKeySize, nonceSize: 16, newPrim: func(k []byte) (tinkPrimitive, error) {
			s, err := daeadsubtle.NewAESSIV(k)
			if err != nil {
				return nil, err
			}
			return tinkAESSIV{s}, nil
		}}, true
	}
	return nil, false
}

package pqkey

import (
	"crypto/hkdf"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"io"

	"github.com/ProtonMail/go-crypto/openpgp/aes/keywrap"
	"github.com/gh4rib/pqpg/internal/crypto"
)

// wrappedKeySize is an AES key-wrapped session key (RFC 3394: 8 octets more).
const wrappedKeySize = SessionKeySize + 8

// PKESK is a public-key encrypted session key packet: the layout of RFC
// 9580's version 6 PKESK (section 5.1) with Version, the recipient
// encryption subkey's fingerprint and a 2-octet KEM ID:
//
//	Version || 33 || Version || subkey fingerprint (32) || KEM ID (2)
//	|| len(ct) (4) || ct || 40 || AES-KW(KEK, session key)
//
// The KEK is crypto.CombineKEM over the encapsulation: it binds the KEM ID,
// the shared secret, the ciphertext and the subkey's public key. The
// fingerprint is cleartext, as in OpenPGP: it tells a recipient which
// packet is theirs, and an observer who knows the recipient's key.
type PKESK struct {
	Recipient  Fingerprint // the encryption subkey's fingerprint
	Algorithm  crypto.PubKeyAlgo
	Ciphertext []byte
	wrapped    []byte
}

// NewPKESK encrypts sessionKey to the encryption subkey.
func NewPKESK(subkey PublicKey, sessionKey []byte) (*PKESK, error) {
	if len(sessionKey) != SessionKeySize {
		return nil, errors.New("bad session key size")
	}
	ct, kek, err := crypto.KEMEncapsulate(subkey.Algorithm, subkey.Material)
	if err != nil {
		return nil, err
	}
	defer crypto.Wipe(kek)
	wrapped, err := keywrap.Wrap(kek, sessionKey)
	if err != nil {
		return nil, err
	}
	return &PKESK{Recipient: subkey.Fingerprint(), Algorithm: subkey.Algorithm, Ciphertext: ct, wrapped: wrapped}, nil
}

// Decrypt recovers the session key with the subkey's private key sk. It
// fails if the packet is for another key.
func (p *PKESK) Decrypt(subkey PublicKey, sk []byte) ([]byte, error) {
	if p.Recipient != subkey.Fingerprint() || p.Algorithm != subkey.Algorithm {
		return nil, errors.New("the message is encrypted to another key")
	}
	kek, err := crypto.KEMDecapsulate(p.Algorithm, p.Ciphertext, sk, subkey.Material)
	if err != nil {
		return nil, ErrDecrypt
	}
	defer crypto.Wipe(kek)
	key, err := keywrap.Unwrap(kek, p.wrapped)
	if err != nil || len(key) != SessionKeySize {
		return nil, ErrDecrypt
	}
	return key, nil
}

func (p *PKESK) body() []byte {
	b := []byte{Version, 1 + byte(len(p.Recipient)), Version}
	b = append(b, p.Recipient[:]...)
	b = binary.BigEndian.AppendUint16(b, uint16(p.Algorithm))
	b = binary.BigEndian.AppendUint32(b, uint32(len(p.Ciphertext))) // #nosec G115 -- bounded by maxPacketLen
	b = append(b, p.Ciphertext...)
	b = append(b, byte(len(p.wrapped))) // #nosec G115 -- wrappedKeySize
	return append(b, p.wrapped...)
}

func parsePKESK(b []byte) (*PKESK, error) {
	r := reader{b: b}
	if v := r.byte(); v != Version {
		return nil, malformed("PKESK version %d", v)
	}
	if r.byte() != 1+byte(len(Fingerprint{})) || r.byte() != Version {
		return nil, malformed("PKESK recipient")
	}
	p := &PKESK{}
	copy(p.Recipient[:], r.bytes(len(p.Recipient)))
	p.Algorithm = crypto.PubKeyAlgo(r.uint16())
	p.Ciphertext = r.bytes(int(r.uint32()))
	p.wrapped = r.bytes(int(r.byte()))
	if r.err != nil || len(r.b) != 0 || len(p.wrapped) != wrappedKeySize || len(p.Ciphertext) == 0 {
		return nil, malformed("bad PKESK packet")
	}
	return p, nil
}

// vaultKeyLabel separates vault KEKs from every other derivation.
const vaultKeyLabel = "PQPG-Vault-Key-v4\x00"

// VaultKey is the key packet of a vault (in the place of RFC 9580's
// symmetric-key ESK, tag 3): the session key wrapped under a KEK that only
// the vault's owner can derive, from a secret only the owner holds (the
// identity's KEM private key):
//
//	Version || owner fingerprint (32) || salt (32) || 40 || AES-KW(KEK, session key)
//	KEK = HKDF-SHA3-512(ikm = secret, salt, info = label || owner fingerprint, 32)
type VaultKey struct {
	Owner   Fingerprint
	salt    []byte
	wrapped []byte
}

func vaultKEK(secret, salt []byte, owner Fingerprint) ([]byte, error) {
	if len(secret) == 0 {
		return nil, errors.New("empty vault secret")
	}
	return hkdf.Key(sha3.New512, secret, salt, vaultKeyLabel+string(owner[:]), crypto.KEKSize)
}

// NewVaultKey wraps sessionKey for the owner.
func NewVaultKey(owner Fingerprint, secret, sessionKey []byte) (*VaultKey, error) {
	if len(sessionKey) != SessionKeySize {
		return nil, errors.New("bad session key size")
	}
	v := &VaultKey{Owner: owner, salt: make([]byte, encryptedSaltSize)}
	if _, err := io.ReadFull(randReader, v.salt); err != nil {
		return nil, err
	}
	kek, err := vaultKEK(secret, v.salt, owner)
	if err != nil {
		return nil, err
	}
	defer crypto.Wipe(kek)
	if v.wrapped, err = keywrap.Wrap(kek, sessionKey); err != nil {
		return nil, err
	}
	return v, nil
}

// Decrypt recovers the session key.
func (v *VaultKey) Decrypt(owner Fingerprint, secret []byte) ([]byte, error) {
	if v.Owner != owner {
		return nil, errors.New("the vault belongs to another key")
	}
	kek, err := vaultKEK(secret, v.salt, owner)
	if err != nil {
		return nil, err
	}
	defer crypto.Wipe(kek)
	key, err := keywrap.Unwrap(kek, v.wrapped)
	if err != nil || len(key) != SessionKeySize {
		return nil, ErrDecrypt
	}
	return key, nil
}

func (v *VaultKey) body() []byte {
	b := append([]byte{Version}, v.Owner[:]...)
	b = append(b, v.salt...)
	b = append(b, byte(len(v.wrapped))) // #nosec G115 -- wrappedKeySize
	return append(b, v.wrapped...)
}

func parseVaultKey(b []byte) (*VaultKey, error) {
	r := reader{b: b}
	if v := r.byte(); v != Version {
		return nil, malformed("vault key version %d", v)
	}
	v := &VaultKey{}
	copy(v.Owner[:], r.bytes(len(v.Owner)))
	v.salt = r.bytes(encryptedSaltSize)
	v.wrapped = r.bytes(int(r.byte()))
	if r.err != nil || len(r.b) != 0 || len(v.wrapped) != wrappedKeySize {
		return nil, malformed("bad vault key packet")
	}
	return v, nil
}

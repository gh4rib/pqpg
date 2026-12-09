package pqkey

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha3"
	"errors"
	"io"

	"github.com/gh4rib/pqpg/internal/crypto"
	"golang.org/x/crypto/argon2"
)

// Key protection v2: the private keys of an identity as RFC 9580 secret-key
// packets (section 5.5.3) with AEAD protection (S2K usage 253) and an
// Argon2 S2K specifier (type 4, section 3.7.1.4), PQPG's Version and a
// 1-octet PQPG AEAD ID:
//
//	public key body || 253 || AEAD ID || len(S2K) || S2K || nonce || AEAD(secret)
//	S2K = 4 || salt (16) || t || p || m (memory 2^m KiB)
//
// The AEAD key is HKDF-SHA3-512(ikm = Argon2id(passphrase, salt, t, 2^m
// KiB, p, 32 octets), info = packet tag octet || Version || AEAD ID) and
// the associated data is the packet tag octet and the public key body, so a
// secret key cannot be moved under another public key. The file holds the
// primary key's secret-key packet and the encryption subkey's
// secret-subkey packet; both use one S2K specifier (salt included), so the
// passphrase is stretched once, and the tag octet in the HKDF info gives
// each packet its own key.

// SecretArmorType is the armor label of protected private keys.
const SecretArmorType = "PQPG PRIVATE KEY BLOCK" // #nosec G101 -- an armor label, not a credential

const (
	tagSecretKey    = 5
	tagSecretSubkey = 7
	s2kUsageAEAD    = 253
	s2kArgon2       = 4
	argonSaltSize   = 16
	argonKeySize    = 32
)

// newKeyS2K holds the Argon2 parameters of new keys: 3 passes over 256 MiB
// with 4 lanes (RFC 9106 section 4 second recommendation, with 4 times its
// memory). Tests lower it; a key file always carries its own parameters.
var newKeyS2K = argonS2K{time: 3, threads: 4, memoryEx: 18} // 2^18 KiB = 256 MiB

// Bounds on what a key file may ask for (2 GiB, 16 passes).
const (
	maxArgonMemoryEx = 21
	maxArgonTime     = 16
)

// ErrWrongPassphrase is returned when a private key does not decrypt.
var ErrWrongPassphrase = errors.New("wrong passphrase, or the private key file is damaged")

type argonS2K struct {
	salt          []byte
	time, threads byte
	memoryEx      byte
}

func (s argonS2K) encode() []byte {
	b := append([]byte{s2kArgon2}, s.salt...)
	return append(b, s.time, s.threads, s.memoryEx)
}

func (s argonS2K) encodeWith(salt []byte) []byte { s.salt = salt; return s.encode() }

func parseArgonS2K(b []byte) (argonS2K, error) {
	if len(b) != 1+argonSaltSize+3 || b[0] != s2kArgon2 {
		return argonS2K{}, malformed("unsupported S2K specifier")
	}
	s := argonS2K{salt: b[1 : 1+argonSaltSize], time: b[17], threads: b[18], memoryEx: b[19]}
	// RFC 9580 section 3.7.1.4: memory at least 8 KiB per lane.
	if s.time == 0 || s.time > maxArgonTime || s.threads == 0 || s.memoryEx > maxArgonMemoryEx ||
		(1<<s.memoryEx) < 8*int(s.threads) {
		return argonS2K{}, malformed("Argon2 parameters out of range")
	}
	return s, nil
}

func (s argonS2K) derive(passphrase []byte) []byte {
	return argon2.IDKey(passphrase, s.salt, uint32(s.time), uint32(1)<<s.memoryEx, s.threads, argonKeySize)
}

// SecretKeys are an identity's private keys.
type SecretKeys struct {
	Sign, KEM []byte
}

func secretAEAD(id crypto.AEADAlgo) (crypto.AEAD, error) {
	info, ok := crypto.AEADByID(id)
	if !ok || info.Status == crypto.Retired {
		return nil, malformed("unknown AEAD %d", id)
	}
	return crypto.NewRegistry().GetAEAD(info.Name)
}

func secretKeyKey(aead crypto.AEAD, id crypto.AEADAlgo, tag byte, argonKey []byte) ([]byte, error) {
	return hkdf.Key(sha3.New512, argonKey, nil, string([]byte{0xC0 | tag, Version, byte(id)}), aead.KeySize())
}

func secretAD(tag byte, pub PublicKey) []byte {
	return append([]byte{0xC0 | tag}, pub.body()...)
}

// ProtectSecretKeys encrypts the private keys of k under passphrase with
// aead and returns them armored as a PQPG PRIVATE KEY BLOCK.
func ProtectSecretKeys(k *Key, sk SecretKeys, passphrase []byte, aead crypto.AEADAlgo) ([]byte, error) {
	if len(sk.Sign) == 0 || len(sk.KEM) == 0 {
		return nil, errors.New("missing private key")
	}
	a, err := secretAEAD(aead)
	if err != nil {
		return nil, err
	}
	s2k := newKeyS2K
	s2k.salt = make([]byte, argonSaltSize)
	if _, err := io.ReadFull(randReader, s2k.salt); err != nil {
		return nil, err
	}
	argonKey := s2k.derive(passphrase)
	defer crypto.Wipe(argonKey)
	var out []byte
	for _, p := range []struct {
		tag    byte
		pub    PublicKey
		secret []byte
	}{{tagSecretKey, k.Primary, sk.Sign}, {tagSecretSubkey, k.Subkey, sk.KEM}} {
		key, err := secretKeyKey(a, aead, p.tag, argonKey)
		if err != nil {
			return nil, err
		}
		nonce := make([]byte, a.NonceSize())
		if _, err := io.ReadFull(randReader, nonce); err != nil {
			crypto.Wipe(key)
			return nil, err
		}
		ct, err := a.Seal(key, nonce, p.secret, secretAD(p.tag, p.pub))
		crypto.Wipe(key)
		if err != nil {
			return nil, err
		}
		spec := s2k.encode()
		body := append(p.pub.body(), s2kUsageAEAD, byte(aead), byte(len(spec))) // #nosec G115 -- 20 octets
		body = append(body, spec...)
		body = append(body, nonce...)
		body = append(body, ct...)
		out = appendPacket(out, p.tag, body)
	}
	return armorAs(SecretArmorType, out)
}

type secretPacket struct {
	pub   []byte // the public key body, as encoded
	aead  crypto.AEADAlgo
	s2k   argonS2K
	nonce []byte
	ct    []byte
}

func parseSecretPacket(b []byte, kind crypto.Kind) (*secretPacket, PublicKey, error) {
	// The public key body has a 4-octet material length at offset 7.
	if len(b) < 11 {
		return nil, PublicKey{}, malformed("secret key packet too short")
	}
	n := 11 + int(uint32(b[7])<<24|uint32(b[8])<<16|uint32(b[9])<<8|uint32(b[10]))
	if n > len(b) || n < 11 {
		return nil, PublicKey{}, malformed("secret key packet truncated")
	}
	pub, err := parsePublicKey(b[:n], kind)
	if err != nil {
		return nil, PublicKey{}, err
	}
	r := reader{b: b[n:]}
	if r.byte() != s2kUsageAEAD {
		return nil, PublicKey{}, malformed("the private key is not AEAD-protected")
	}
	p := &secretPacket{pub: b[:n], aead: crypto.AEADAlgo(r.byte())}
	spec := r.bytes(int(r.byte()))
	if r.err != nil {
		return nil, PublicKey{}, malformed("secret key packet truncated")
	}
	if p.s2k, err = parseArgonS2K(spec); err != nil {
		return nil, PublicKey{}, err
	}
	a, err := secretAEAD(p.aead)
	if err != nil {
		return nil, PublicKey{}, err
	}
	p.nonce = r.bytes(a.NonceSize())
	p.ct = r.b
	if r.err != nil || len(p.ct) == 0 {
		return nil, PublicKey{}, malformed("secret key packet truncated")
	}
	return p, pub, nil
}

// oldPrivateKeyHeader starts the JSON private-key container that key
// protection v2 replaced.
const oldPrivateKeyHeader = "-----BEGIN PQPG PROTECTED PRIVATE KEY-----" // #nosec G101 -- an armor header, not a credential

// ErrOldPrivateKey is returned for a private key in the format before key
// protection v2, which PQPG no longer reads.
var ErrOldPrivateKey = errors.New("this private key uses the format from before key protection v2, which PQPG no longer reads: generate a new identity")

// UnprotectSecretKeys decrypts a PQPG PRIVATE KEY BLOCK with passphrase. The
// public parts of its packets must be exactly k's primary key and subkey,
// so the private keys belong to the verified public key k.
func UnprotectSecretKeys(data []byte, k *Key, passphrase []byte) (SecretKeys, error) {
	if bytes.Contains(data, []byte(oldPrivateKeyHeader)) {
		return SecretKeys{}, ErrOldPrivateKey
	}
	raw, err := dearmorAs(SecretArmorType, data)
	if err != nil {
		return SecretKeys{}, err
	}
	pkts, err := parsePackets(raw)
	if err != nil {
		return SecretKeys{}, err
	}
	if len(pkts) != 2 || pkts[0].tag != tagSecretKey || pkts[1].tag != tagSecretSubkey {
		return SecretKeys{}, malformed("a private key file is one secret key and one secret subkey packet")
	}
	var out SecretKeys
	var cached []byte
	var cachedS2K []byte
	defer func() { crypto.Wipe(cached) }()
	for i, want := range []struct {
		pub  PublicKey
		kind crypto.Kind
		dst  *[]byte
	}{{k.Primary, crypto.KindSignature, &out.Sign}, {k.Subkey, crypto.KindKEM, &out.KEM}} {
		p, _, err := parseSecretPacket(pkts[i].body, want.kind)
		if err != nil {
			return SecretKeys{}, err
		}
		if !bytes.Equal(p.pub, want.pub.body()) {
			return SecretKeys{}, errors.New("the private key file belongs to another key")
		}
		spec := p.s2k.encode()
		if cached == nil || !bytes.Equal(spec, cachedS2K) {
			crypto.Wipe(cached)
			cached, cachedS2K = p.s2k.derive(passphrase), spec
		}
		a, err := secretAEAD(p.aead)
		if err != nil {
			return SecretKeys{}, err
		}
		key, err := secretKeyKey(a, p.aead, pkts[i].tag, cached)
		if err != nil {
			return SecretKeys{}, err
		}
		secret, err := a.Open(key, p.nonce, p.ct, secretAD(pkts[i].tag, want.pub))
		crypto.Wipe(key)
		if err != nil {
			crypto.Wipe(out.Sign)
			return SecretKeys{}, ErrWrongPassphrase
		}
		*want.dst = secret
	}
	return out, nil
}

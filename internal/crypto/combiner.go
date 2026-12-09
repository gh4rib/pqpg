package crypto

import (
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
)

// kemCombinerLabel separates the generic KEM combiner from every other
// SHA3-256 use in PQPG.
const kemCombinerLabel = "PQPG-KEM-Combiner-v1\x00"

// KEKSize is the size of the key-encryption keys CombineKEM returns: an
// AES-256 key-wrap key, as RFC 9580 uses for its PKESK v6 packets.
const KEKSize = 32

// CombineKEM derives a key-encryption key from one KEM encapsulation:
//
//	SHA3-256(label || alg (2 octets) || len(ss) || ss || len(ct) || ct || len(pk) || pk)
//
// with 4-octet big-endian lengths. It binds the algorithm ID, the shared
// secret, the whole ciphertext and the recipient's whole public key, for
// every KEM: KEMs that are not ciphertext- or key-binding (NTRU, HQC and
// others) are bound here, as rule 7 of CLAUDE.md asks. For a hybrid KEM, ss
// is already SHA3-512(ss_ecc || ss_pq || ct_ecc || ct_pq) (hybridKEMAdapter),
// so the KEK depends on both shared secrets, both ciphertexts, both public
// keys and the composite's ID.
//
// Security assumptions: ss is the KEM's shared secret for exactly ct and pk;
// SHA3-256 behaves as a random oracle. CombineKEM checks only that alg names
// an active or deprecated KEM; the caller must check the sizes (see
// KEMEncapsulate and KEMDecapsulate).
func CombineKEM(alg PubKeyAlgo, ss, ct, pk []byte) ([]byte, error) {
	if _, err := kemByID(alg); err != nil {
		return nil, err
	}
	if len(ss) == 0 || len(ct) == 0 || len(pk) == 0 {
		return nil, errors.New("KEM combiner: empty input")
	}
	h := sha3.New256()
	h.Write([]byte(kemCombinerLabel))
	h.Write(binary.BigEndian.AppendUint16(nil, uint16(alg)))
	for _, b := range [][]byte{ss, ct, pk} {
		h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(b)))) // #nosec G115 -- KEM values are far below 4 GiB
		h.Write(b)
	}
	return h.Sum(nil), nil
}

// kemByID returns the KEM registered as alg, refusing unknown, retired and
// non-KEM IDs.
func kemByID(alg PubKeyAlgo) (KEM, error) {
	info, ok := PubKeyByID(alg)
	switch {
	case !ok:
		return nil, fmt.Errorf("unknown public-key algorithm %d", alg)
	case info.Kind != KindKEM:
		return nil, fmt.Errorf("algorithm %s is not a KEM", info.Name)
	case info.Status == Retired:
		return nil, fmt.Errorf("algorithm %s is retired", info.Name)
	}
	return NewRegistry().GetKEM(info.Name)
}

// KEMEncapsulate encapsulates to the recipient public key pk of algorithm alg
// and returns the KEM ciphertext and the key-encryption key CombineKEM
// derives from it. pk must have exactly the algorithm's public-key size.
func KEMEncapsulate(alg PubKeyAlgo, pk []byte) (ct, kek []byte, err error) {
	kem, err := kemByID(alg)
	if err != nil {
		return nil, nil, err
	}
	if len(pk) != kem.PublicKeySize() {
		return nil, nil, fmt.Errorf("%s public key of %d octets", kem.Name(), len(pk))
	}
	ct, ss, err := kem.Encapsulate(pk)
	if err != nil {
		return nil, nil, err
	}
	defer Wipe(ss)
	kek, err = CombineKEM(alg, ss, ct, pk)
	if err != nil {
		return nil, nil, err
	}
	return ct, kek, nil
}

// KEMDecapsulate decapsulates ct with the private key sk whose public key is
// pk and returns the key-encryption key (see CombineKEM). ct must have
// exactly the algorithm's ciphertext size, so adapters never see a
// truncated or extended ciphertext.
func KEMDecapsulate(alg PubKeyAlgo, ct, sk, pk []byte) ([]byte, error) {
	kem, err := kemByID(alg)
	if err != nil {
		return nil, err
	}
	if len(ct) != kem.CiphertextSize() {
		return nil, fmt.Errorf("%s ciphertext of %d octets", kem.Name(), len(ct))
	}
	if len(pk) != kem.PublicKeySize() {
		return nil, fmt.Errorf("%s public key of %d octets", kem.Name(), len(pk))
	}
	ss, err := kem.Decapsulate(ct, sk)
	if err != nil {
		return nil, err
	}
	defer Wipe(ss)
	return CombineKEM(alg, ss, ct, pk)
}

package pqkey

import (
	"crypto/rand"
	"crypto/sha3"
	"encoding/binary"
	"fmt"
	"io"
	"time"

	"github.com/gh4rib/pqpg/internal/crypto"
)

// Version is the key and signature packet version of PQPG key format v2.
// OpenPGP has used 2 to 6; 0x50 ("P") marks the packets as PQPG's own.
const Version = 0x50

// Signature types (RFC 9580 section 5.2.1).
const (
	SigPositiveCert   = 0x13
	SigSubkeyBinding  = 0x18
	SigDirectKey      = 0x1F
	SigKeyRevocation  = 0x20
	saltSize          = 32 // RFC 9580 table 23: SHA3-512 uses a 32-octet salt
	signatureLabel    = "PQPG-Key-Signature-v2\x00"
	maxSignatureValue = 1 << 20 // SLH-DSA-256f and XMSS^MT signatures are tens of KiB
)

// keySigHash is the only hash key signatures use: SHA3-512 reaches the
// 256-bit strength every NIST category needs (OpenPGP v6 picks per key;
// PQPG fixes the strongest, so no suite can weaken its own key).
var keySigHash = mustHash("SHA3-512")

func mustHash(name string) crypto.HashAlgo {
	h, ok := crypto.HashByName(name)
	if !ok {
		panic("pqkey: hash " + name + " missing from the registry")
	}
	return h.ID
}

// randReader supplies signature salts; tests replace it to get fixed
// output.
var randReader io.Reader = rand.Reader

// SignFunc signs message with the primary key. Stateful (LMS/XMSS) signers
// must persist their advanced state before returning.
type SignFunc func(message []byte) ([]byte, error)

// Signature is a parsed signature packet (layout of RFC 9580 section
// 5.2.3 with Version, 2-octet algorithm IDs and a 4-octet value length).
type Signature struct {
	Type      byte
	Algorithm crypto.PubKeyAlgo
	Hash      crypto.HashAlgo
	hashed    []byte // hashed subpackets, exactly as encoded
	unhashed  []byte
	hashLeft  [2]byte
	salt      []byte
	Value     []byte

	// Decoded hashed subpackets.
	Created      time.Time
	Lifetime     uint32 // key lifetime in seconds after key creation; 0 = none
	Flags        byte
	hasFlags     bool
	Issuer       Fingerprint
	PrefAEAD     []crypto.AEADAlgo
	PrefHash     []crypto.HashAlgo
	PrefCompress []crypto.CompressionAlgo
	Reason       RevocationReason
	ReasonText   string
	hasReason    bool
	// Recipients are the intended recipients' primary-key fingerprints of
	// a message signature (RFC 9580 section 5.2.3.36).
	Recipients []Fingerprint
}

// RevocationReason is a reason for revocation code (RFC 9580 section
// 5.2.3.31).
type RevocationReason byte

// Revocation reasons.
const (
	ReasonNone        RevocationReason = 0
	ReasonSuperseded  RevocationReason = 1
	ReasonCompromised RevocationReason = 2
	ReasonRetired     RevocationReason = 3
)

// Soft reports whether the reason leaves signatures made before the
// revocation valid (superseded, retired). Every other reason, including no
// reason and unknown codes, is hard: the key may have been compromised all
// along, so none of its signatures can be trusted.
func (r RevocationReason) Soft() bool { return r == ReasonSuperseded || r == ReasonRetired }

func (r RevocationReason) String() string {
	switch r {
	case ReasonNone:
		return "no reason given"
	case ReasonSuperseded:
		return "superseded by another key"
	case ReasonCompromised:
		return "compromised"
	case ReasonRetired:
		return "retired, no longer used"
	}
	return fmt.Sprintf("reason %d", byte(r))
}

// sigTemplate holds what a new signature carries besides its creation time
// and issuer.
type sigTemplate struct {
	typ          byte
	lifetime     uint32
	flags        byte
	prefAEAD     []crypto.AEADAlgo
	prefHash     []crypto.HashAlgo
	prefCompress []crypto.CompressionAlgo
	reason       *RevocationReason
	reasonText   string
	recipients   []Fingerprint
}

func (t sigTemplate) subpackets(created time.Time, issuer Fingerprint) []subpacket {
	ts := binary.BigEndian.AppendUint32(nil, uint32(created.Unix())) // #nosec G115 -- checked by unixTime
	subs := []subpacket{{typ: subCreationTime, critical: true, data: ts}}
	if t.lifetime > 0 {
		subs = append(subs, subpacket{typ: subKeyExpiration, critical: true, data: binary.BigEndian.AppendUint32(nil, t.lifetime)})
	}
	if t.flags != 0 {
		subs = append(subs, subpacket{typ: subKeyFlags, critical: true, data: []byte{t.flags}})
	}
	if len(t.prefAEAD) > 0 {
		subs = append(subs, subpacket{typ: subPreferredAEAD, data: ids(t.prefAEAD)})
	}
	if len(t.prefHash) > 0 {
		subs = append(subs, subpacket{typ: subPreferredHash, data: ids(t.prefHash)})
	}
	if len(t.prefCompress) > 0 {
		subs = append(subs, subpacket{typ: subPreferredCompress, data: ids(t.prefCompress)})
	}
	if t.reason != nil {
		subs = append(subs, subpacket{typ: subReasonRevocation, data: append([]byte{byte(*t.reason)}, t.reasonText...)})
	}
	for _, fp := range t.recipients {
		subs = append(subs, subpacket{typ: subIntendedRecipient, data: append([]byte{Version}, fp[:]...)})
	}
	return append(subs, subpacket{typ: subIssuerFingerprint, data: append([]byte{Version}, issuer[:]...)})
}

func ids[T ~uint8](list []T) []byte {
	b := make([]byte, len(list))
	for i, v := range list {
		b[i] = byte(v)
	}
	return b
}

// unixTime checks that t fits the 4-octet times of the format.
func unixTime(t time.Time) error {
	if u := t.Unix(); u < 0 || u > 0xFFFFFFFF {
		return fmt.Errorf("time %v cannot be encoded", t)
	}
	return nil
}

// signedData is what a signature's digest covers (RFC 9580 section
// 5.2.4): the salt, the primary key, the user ID or subkey for
// certifications and bindings, and the signature's own hashed part.
func signedData(sig *Signature, primary PublicKey, userID string, subkey *PublicKey) []byte {
	var b []byte
	b = append(b, sig.salt...)
	b = appendKeyForHash(b, primary)
	switch sig.Type {
	case SigPositiveCert:
		b = append(b, 0xB4)
		b = binary.BigEndian.AppendUint32(b, uint32(len(userID))) // #nosec G115 -- bounded by maxPacketLen
		b = append(b, userID...)
	case SigSubkeyBinding:
		b = appendKeyForHash(b, *subkey)
	}
	return appendTrailer(b, sig)
}

// appendTrailer appends what every signature's digest ends with (RFC 9580
// section 5.2.4): the signature's version, type, algorithms and hashed
// subpackets, then the final trailer with their length.
func appendTrailer(b []byte, sig *Signature) []byte {
	trailerStart := len(b)
	b = append(b, Version, sig.Type)
	b = binary.BigEndian.AppendUint16(b, uint16(sig.Algorithm))
	b = append(b, byte(sig.Hash))
	b = binary.BigEndian.AppendUint32(b, uint32(len(sig.hashed))) // #nosec G115 -- bounded by maxPacketLen
	b = append(b, sig.hashed...)
	trailerLen := len(b) - trailerStart
	b = append(b, Version, 0xFF)
	return binary.BigEndian.AppendUint32(b, uint32(trailerLen)) // #nosec G115 -- bounded by maxPacketLen
}

func appendKeyForHash(b []byte, k PublicKey) []byte {
	body := k.body()
	b = append(b, 0x9B)
	b = binary.BigEndian.AppendUint32(b, uint32(len(body))) // #nosec G115 -- bounded by maxPacketLen
	return append(b, body...)
}

// signatureMessage is the message the primary key signs: a domain label
// and the SHA3-512 digest of the signed data. The label keeps it apart
// from every other message PQPG signs.
func signatureMessage(data []byte) (digest [64]byte, message []byte) {
	digest = sha3.Sum512(data)
	return digest, append([]byte(signatureLabel), digest[:]...)
}

// newSignature makes a signature of the given template by the primary key.
func newSignature(t sigTemplate, created time.Time, primary PublicKey, userID string, subkey *PublicKey, sign SignFunc) (*Signature, error) {
	if err := unixTime(created); err != nil {
		return nil, err
	}
	sig := &Signature{Type: t.typ, Algorithm: primary.Algorithm, Hash: keySigHash, salt: make([]byte, saltSize)}
	if _, err := io.ReadFull(randReader, sig.salt); err != nil {
		return nil, fmt.Errorf("signature salt: %w", err)
	}
	sig.hashed = appendSubpackets(nil, t.subpackets(created.Truncate(time.Second), primary.Fingerprint()))
	digest, msg := signatureMessage(signedData(sig, primary, userID, subkey))
	copy(sig.hashLeft[:], digest[:2])
	value, err := sign(msg)
	if err != nil {
		return nil, err
	}
	sig.Value = value
	if err := sig.decodeHashed(); err != nil {
		return nil, err
	}
	return sig, nil
}

func (sig *Signature) body() []byte {
	b := []byte{Version, sig.Type}
	b = binary.BigEndian.AppendUint16(b, uint16(sig.Algorithm))
	b = append(b, byte(sig.Hash))
	b = binary.BigEndian.AppendUint32(b, uint32(len(sig.hashed))) // #nosec G115 -- bounded by maxPacketLen
	b = append(b, sig.hashed...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(sig.unhashed))) // #nosec G115 -- bounded by maxPacketLen
	b = append(b, sig.unhashed...)
	b = append(b, sig.hashLeft[:]...)
	b = append(b, byte(len(sig.salt))) // #nosec G115 -- saltSize, checked by parseSignature
	b = append(b, sig.salt...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(sig.Value))) // #nosec G115 -- bounded by maxSignatureValue
	return append(b, sig.Value...)
}

func parseSignature(b []byte) (*Signature, error) {
	r := reader{b: b}
	if v := r.byte(); v != Version {
		return nil, malformed("signature version %d", v)
	}
	sig := &Signature{Type: r.byte(), Algorithm: crypto.PubKeyAlgo(r.uint16()), Hash: crypto.HashAlgo(r.byte())}
	sig.hashed = r.bytes(int(r.uint32()))
	sig.unhashed = r.bytes(int(r.uint32()))
	copy(sig.hashLeft[:], r.bytes(2))
	sig.salt = r.bytes(int(r.byte()))
	n := r.uint32()
	if n > maxSignatureValue {
		return nil, malformed("signature value too long")
	}
	sig.Value = r.bytes(int(n))
	if r.err != nil || len(r.b) != 0 {
		return nil, malformed("bad signature packet")
	}
	if sig.Hash != keySigHash || len(sig.salt) != saltSize {
		return nil, malformed("signature must use SHA3-512 with a %d-octet salt", saltSize)
	}
	if err := sig.decodeHashed(); err != nil {
		return nil, err
	}
	return sig, nil
}

// decodeHashed reads the hashed subpackets. Unknown critical subpackets,
// and repeated known ones, make the signature invalid (RFC 9580 section
// 5.2.3.7); unknown non-critical ones are ignored. Unhashed subpackets are
// never trusted and are ignored.
func (sig *Signature) decodeHashed() error {
	subs, err := parseSubpackets(sig.hashed)
	if err != nil {
		return err
	}
	seen := map[byte]bool{}
	for _, s := range subs {
		if seen[s.typ] && s.typ != subIntendedRecipient {
			return malformed("repeated subpacket %d", s.typ)
		}
		seen[s.typ] = true
		switch s.typ {
		case subCreationTime:
			if len(s.data) != 4 {
				return malformed("bad creation time")
			}
			sig.Created = time.Unix(int64(binary.BigEndian.Uint32(s.data)), 0).UTC()
		case subKeyExpiration:
			if len(s.data) != 4 {
				return malformed("bad key expiration")
			}
			sig.Lifetime = binary.BigEndian.Uint32(s.data)
		case subKeyFlags:
			if len(s.data) < 1 {
				return malformed("bad key flags")
			}
			sig.Flags, sig.hasFlags = s.data[0], true
		case subIssuerFingerprint:
			if len(s.data) != 1+len(sig.Issuer) || s.data[0] != Version {
				return malformed("bad issuer fingerprint")
			}
			copy(sig.Issuer[:], s.data[1:])
		case subIntendedRecipient:
			var fp Fingerprint
			if len(s.data) != 1+len(fp) || s.data[0] != Version {
				return malformed("bad intended recipient")
			}
			copy(fp[:], s.data[1:])
			sig.Recipients = append(sig.Recipients, fp)
		case subPreferredAEAD:
			for _, id := range s.data {
				if _, ok := crypto.AEADByID(crypto.AEADAlgo(id)); !ok {
					return malformed("unknown AEAD %d", id)
				}
				sig.PrefAEAD = append(sig.PrefAEAD, crypto.AEADAlgo(id))
			}
		case subPreferredHash:
			for _, id := range s.data {
				if _, ok := crypto.HashByID(crypto.HashAlgo(id)); !ok {
					return malformed("unknown hash %d", id)
				}
				sig.PrefHash = append(sig.PrefHash, crypto.HashAlgo(id))
			}
		case subPreferredCompress:
			for _, id := range s.data {
				if _, ok := crypto.CompressionByID(crypto.CompressionAlgo(id)); !ok {
					return malformed("unknown compression %d", id)
				}
				sig.PrefCompress = append(sig.PrefCompress, crypto.CompressionAlgo(id))
			}
		case subReasonRevocation:
			if len(s.data) < 1 {
				return malformed("bad revocation reason")
			}
			sig.Reason, sig.ReasonText, sig.hasReason = RevocationReason(s.data[0]), string(s.data[1:]), true
		default:
			if s.critical {
				return malformed("unknown critical subpacket %d", s.typ)
			}
		}
	}
	if !seen[subCreationTime] || !seen[subIssuerFingerprint] {
		return malformed("signature lacks its creation time or issuer")
	}
	return nil
}

// verify checks sig as a signature by primary over the given user ID or
// subkey. It checks the issuer, the algorithm and the value; the caller
// checks what the signature type requires.
func (sig *Signature) verify(primary PublicKey, userID string, subkey *PublicKey) error {
	if sig.Algorithm != primary.Algorithm {
		return fmt.Errorf("signature algorithm %d differs from the key's %d", sig.Algorithm, primary.Algorithm)
	}
	if sig.Issuer != primary.Fingerprint() {
		return fmt.Errorf("signature issued by another key (%s)", sig.Issuer)
	}
	if sig.Created.Before(primary.Created) {
		return fmt.Errorf("signature made before the key was created")
	}
	digest, msg := signatureMessage(signedData(sig, primary, userID, subkey))
	if digest[0] != sig.hashLeft[0] || digest[1] != sig.hashLeft[1] {
		return fmt.Errorf("signature does not match the key data")
	}
	ok, err := verifyValue(primary, msg, sig.Value)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("bad signature (type 0x%02x)", sig.Type)
	}
	return nil
}

// verifyValue checks a signature value with the registry's implementation
// of the key's algorithm.
func verifyValue(k PublicKey, message, value []byte) (bool, error) {
	info, ok := crypto.PubKeyByID(k.Algorithm)
	if !ok || info.Kind != crypto.KindSignature {
		return false, fmt.Errorf("algorithm %d is not a signature algorithm", k.Algorithm)
	}
	reg := crypto.NewRegistry()
	if info.Stateful {
		s, err := reg.GetStatefulDSA(info.Name)
		if err != nil {
			return false, err
		}
		return s.Verify(k.Material, message, value), nil
	}
	d, err := reg.GetDSA(info.Name)
	if err != nil {
		return false, err
	}
	return d.Verify(k.Material, message, value), nil
}

// reader reads big-endian fields, remembering the first error.
type reader struct {
	b   []byte
	err error
}

func (r *reader) bytes(n int) []byte {
	if r.err != nil {
		return nil
	}
	if n < 0 || n > len(r.b) {
		r.err = malformed("truncated")
		r.b = nil
		return nil
	}
	out := r.b[:n:n]
	r.b = r.b[n:]
	return out
}

func (r *reader) byte() byte {
	if b := r.bytes(1); b != nil {
		return b[0]
	}
	return 0
}

func (r *reader) uint16() uint16 {
	if b := r.bytes(2); b != nil {
		return binary.BigEndian.Uint16(b)
	}
	return 0
}

func (r *reader) uint32() uint32 {
	if b := r.bytes(4); b != nil {
		return binary.BigEndian.Uint32(b)
	}
	return 0
}

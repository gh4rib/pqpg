package pqkey

import (
	"crypto/sha3"
	"errors"
	"fmt"
	"io"
	"time"
)

// SigBinary is the signature type of a signature over a document (RFC
// 9580 section 5.2.1.1, "signature of a binary document").
const SigBinary = 0x00

// SignatureArmorType is the armor label of a detached document signature.
const SignatureArmorType = "PQPG SIGNATURE"

// documentLabel prefixes the digest the key signs for a document, so a
// document signature never verifies as a key signature (signatureLabel) or
// as any other message PQPG signs, and the other way round.
const documentLabel = "PQPG-Document-Signature-v3\x00"

// MaxClockSkew is how far in the future a document signature's creation
// time may be before it is refused.
const MaxClockSkew = 10 * time.Minute

// ErrBadDocumentSignature is returned when a document signature does not
// verify over the data.
var ErrBadDocumentSignature = errors.New("bad signature: the file or the signature was changed, or another key made it")

// ErrMessageSignature is returned for a signature that names intended
// recipients: it was taken from an encrypted message, and its signer made
// it for those recipients, not as a detached signature to show to others.
var ErrMessageSignature = errors.New("this signature belongs to an encrypted message; it is not a detached signature")

// DocumentSigner hashes a document into a new document signature by the
// primary key (RFC 9580 section 5.2.4): SHA3-512 over a random 32-octet
// salt, the document, and the signature's trailer, which covers its
// version, type, algorithms, creation time and issuer fingerprint. Write
// the document to it, then call Sign.
type DocumentSigner struct {
	sig     *Signature
	h       *sha3.SHA3
	primary PublicKey
}

// NewDocumentSigner starts a signature by primary made at created.
func NewDocumentSigner(primary PublicKey, created time.Time) (*DocumentSigner, error) {
	return newDocumentSigner(primary, created, nil)
}

// newDocumentSigner is NewDocumentSigner with intended recipients (message
// signatures).
func newDocumentSigner(primary PublicKey, created time.Time, recipients []Fingerprint) (*DocumentSigner, error) {
	if err := unixTime(created); err != nil {
		return nil, err
	}
	if created.Before(primary.Created) {
		return nil, errors.New("a signature cannot be dated before its key was created")
	}
	sig := &Signature{Type: SigBinary, Algorithm: primary.Algorithm, Hash: keySigHash, salt: make([]byte, saltSize)}
	if _, err := io.ReadFull(randReader, sig.salt); err != nil {
		return nil, fmt.Errorf("signature salt: %w", err)
	}
	sig.hashed = appendSubpackets(nil, sigTemplate{typ: SigBinary, recipients: recipients}.subpackets(created.Truncate(time.Second), primary.Fingerprint()))
	if err := sig.decodeHashed(); err != nil {
		return nil, err
	}
	h := sha3.New512()
	h.Write(sig.salt) // #nosec G104 -- hash.Hash.Write never returns an error
	return &DocumentSigner{sig: sig, h: h, primary: primary}, nil
}

// Write hashes document data; it never fails.
func (d *DocumentSigner) Write(p []byte) (int, error) { return d.h.Write(p) }

// Sign finishes the digest and signs it with sign, which must be the
// primary key's signer. The signer may be called once only.
func (d *DocumentSigner) Sign(sign SignFunc) (*Signature, error) {
	if d.sig == nil {
		return nil, errors.New("document signer already used")
	}
	sig := d.sig
	d.sig = nil
	digest, msg := documentMessage(d.h, sig)
	copy(sig.hashLeft[:], digest[:2])
	value, err := sign(msg)
	if err != nil {
		return nil, err
	}
	sig.Value = value
	return sig, nil
}

// documentMessage appends the trailer to the document hash and returns the
// digest and the message the key signs.
func documentMessage(h *sha3.SHA3, sig *Signature) (digest [64]byte, message []byte) {
	h.Write(appendTrailer(nil, sig)) // #nosec G104 -- hash.Hash.Write never returns an error
	copy(digest[:], h.Sum(nil))
	return digest, append([]byte(documentLabel), digest[:]...)
}

// EncodeDocumentSignature returns a document signature as one OpenPGP
// signature packet.
func EncodeDocumentSignature(sig *Signature) []byte {
	return appendPacket(nil, tagSignature, sig.body())
}

// ArmorDocumentSignature encodes a document signature as an armored PQPG
// SIGNATURE.
func ArmorDocumentSignature(sig *Signature) ([]byte, error) {
	return armorAs(SignatureArmorType, EncodeDocumentSignature(sig))
}

// ParseDocumentSignature reads a detached document signature, armored or
// binary: exactly one signature packet of type SigBinary. It does not
// verify it (see DocumentVerifier).
func ParseDocumentSignature(data []byte) (*Signature, error) {
	b, err := dearmorAs(SignatureArmorType, data)
	if err != nil {
		return nil, err
	}
	pkts, err := parsePackets(b)
	if err != nil {
		return nil, err
	}
	if len(pkts) != 1 || pkts[0].tag != tagSignature {
		return nil, malformed("a detached signature is exactly one signature packet")
	}
	sig, err := parseSignature(pkts[0].body)
	if err != nil {
		return nil, err
	}
	if sig.Type != SigBinary {
		return nil, malformed("signature type 0x%02x is not a document signature", sig.Type)
	}
	if sig.hasFlags || sig.Lifetime != 0 || sig.hasReason || sig.PrefAEAD != nil || sig.PrefHash != nil || sig.PrefCompress != nil {
		return nil, malformed("document signature carries key subpackets")
	}
	if len(sig.Recipients) > 0 {
		return nil, ErrMessageSignature
	}
	return sig, nil
}

// DocumentVerifier hashes a document to check a document signature by
// primary. Write the document to it, then call Verify.
type DocumentVerifier struct {
	sig     *Signature
	h       *sha3.SHA3
	primary PublicKey
}

// NewDocumentVerifier checks what can be checked before hashing: the
// signature's algorithm and issuer are primary's, and it is not dated
// before the key was created or more than MaxClockSkew after now.
func NewDocumentVerifier(sig *Signature, primary PublicKey, now time.Time) (*DocumentVerifier, error) {
	if err := checkDocumentSignature(sig, primary, now); err != nil {
		return nil, err
	}
	h := sha3.New512()
	h.Write(sig.salt) // #nosec G104 -- hash.Hash.Write never returns an error
	return &DocumentVerifier{sig: sig, h: h, primary: primary}, nil
}

// checkDocumentSignature checks what NewDocumentVerifier checks before
// hashing.
func checkDocumentSignature(sig *Signature, primary PublicKey, now time.Time) error {
	if sig.Type != SigBinary {
		return malformed("signature type 0x%02x is not a document signature", sig.Type)
	}
	if sig.Algorithm != primary.Algorithm {
		return fmt.Errorf("signature algorithm %d differs from the key's %d", sig.Algorithm, primary.Algorithm)
	}
	if sig.Issuer != primary.Fingerprint() {
		return fmt.Errorf("signature made by another key (%s)", sig.Issuer)
	}
	if sig.Created.Before(primary.Created) {
		return errors.New("signature dated before its key was created")
	}
	if sig.Created.After(now.Add(MaxClockSkew)) {
		return fmt.Errorf("signature dated in the future (%s)", sig.Created.Format(time.RFC3339))
	}
	return nil
}

// Write hashes document data; it never fails.
func (v *DocumentVerifier) Write(p []byte) (int, error) { return v.h.Write(p) }

// Verify checks the signature over everything written. The caller must
// still check that the key was valid at sig.Created (Info.ValidAt).
func (v *DocumentVerifier) Verify() error {
	if v.h == nil {
		return errors.New("document verifier already used")
	}
	digest, msg := documentMessage(v.h, v.sig)
	v.h = nil
	if digest[0] != v.sig.hashLeft[0] || digest[1] != v.sig.hashLeft[1] {
		return ErrBadDocumentSignature
	}
	ok, err := verifyValue(v.primary, msg, v.sig.Value)
	if err != nil {
		return err
	}
	if !ok {
		return ErrBadDocumentSignature
	}
	return nil
}

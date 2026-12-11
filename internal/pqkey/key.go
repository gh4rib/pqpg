package pqkey

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/gh4rib/pqpg/internal/crypto"
)

// ArmorType is the armor label of PQPG v2 public keys and revocation
// certificates.
const ArmorType = "PQPG PUBLIC KEY BLOCK"

// fingerprintLabel separates PQPG fingerprints from every other SHA-256 use.
const fingerprintLabel = "PQPG-Key-Fingerprint-v2\x00"

// PublicKey is a primary key or subkey packet: the layout of an OpenPGP v6
// key (RFC 9580 section 5.5.2) with Version and a 2-octet algorithm ID.
type PublicKey struct {
	Created   time.Time
	Algorithm crypto.PubKeyAlgo
	Material  []byte
}

func (k PublicKey) body() []byte {
	b := []byte{Version}
	b = binary.BigEndian.AppendUint32(b, uint32(k.Created.Unix())) // #nosec G115 -- checked by unixTime
	b = binary.BigEndian.AppendUint16(b, uint16(k.Algorithm))
	b = binary.BigEndian.AppendUint32(b, uint32(len(k.Material))) // #nosec G115 -- bounded by maxPacketLen
	return append(b, k.Material...)
}

func parsePublicKey(b []byte, kind crypto.Kind) (PublicKey, error) {
	r := reader{b: b}
	if v := r.byte(); v != Version {
		return PublicKey{}, malformed("key version %d", v)
	}
	k := PublicKey{Created: time.Unix(int64(r.uint32()), 0).UTC(), Algorithm: crypto.PubKeyAlgo(r.uint16())}
	k.Material = r.bytes(int(r.uint32()))
	if r.err != nil || len(r.b) != 0 {
		return PublicKey{}, malformed("bad key packet")
	}
	if err := checkMaterial(k, kind); err != nil {
		return PublicKey{}, err
	}
	return k, nil
}

// checkMaterial checks that k's algorithm is a registered, usable algorithm
// of the expected kind and, where the registry knows the size, that the key
// has exactly that size, so adapters never see malformed keys.
func checkMaterial(k PublicKey, kind crypto.Kind) error {
	info, ok := crypto.PubKeyByID(k.Algorithm)
	if !ok {
		return malformed("unknown algorithm %d", k.Algorithm)
	}
	if info.Kind != kind {
		return malformed("algorithm %s is a %v, not a %v", info.Name, info.Kind, kind)
	}
	if info.Status == crypto.Retired {
		return fmt.Errorf("%s: %w", info.Name, crypto.ErrRetired)
	}
	reg := crypto.NewRegistry()
	size := 0
	switch {
	case kind == crypto.KindKEM:
		kem, err := reg.GetKEM(info.Name)
		if err != nil {
			return malformed("algorithm %s: %v", info.Name, err)
		}
		size = kem.PublicKeySize()
	case !info.Stateful:
		dsa, err := reg.GetDSA(info.Name)
		if err != nil {
			return malformed("algorithm %s: %v", info.Name, err)
		}
		size = dsa.PublicKeySize()
	}
	if len(k.Material) == 0 || (size > 0 && len(k.Material) != size) {
		return malformed("%s key of %d octets", info.Name, len(k.Material))
	}
	return nil
}

// Fingerprint identifies a primary key: SHA-256 over a PQPG label and the
// key packet as OpenPGP v6 hashes it (0x9B, 4-octet length, body). It
// covers the key's version, creation time, algorithm and material only.
type Fingerprint [32]byte

// Fingerprint returns k's fingerprint.
func (k PublicKey) Fingerprint() Fingerprint {
	h := sha256.New()
	h.Write([]byte(fingerprintLabel))
	h.Write(appendKeyForHash(nil, k))
	var fp Fingerprint
	copy(fp[:], h.Sum(nil))
	return fp
}

// String formats the fingerprint as 16 groups of 4 upper-case hex digits.
func (fp Fingerprint) String() string {
	h := strings.ToUpper(hex.EncodeToString(fp[:]))
	var groups []string
	for i := 0; i < len(h); i += 4 {
		groups = append(groups, h[i:i+4])
	}
	return strings.Join(groups, " ")
}

// Key is a transferable public key (RFC 9580 section 10.1): a primary
// signing key, its revocations and direct-key self-signatures, one user ID
// with its self-certifications, and one KEM subkey with its binding
// signatures.
type Key struct {
	Primary     PublicKey
	Revocations []*Signature
	DirectSigs  []*Signature
	UserID      string
	UserIDSigs  []*Signature
	Subkey      PublicKey
	SubkeySigs  []*Signature
}

// NewKey describes a key to build.
type NewKey struct {
	Created     time.Time
	Sign        crypto.PubKeyAlgo
	SignPublic  []byte
	KEM         crypto.PubKeyAlgo
	KEMPublic   []byte
	UserID      string
	Lifetime    time.Duration // 0: never expires
	AEAD        []crypto.AEADAlgo
	Hash        []crypto.HashAlgo
	Compression []crypto.CompressionAlgo
}

// MaxLifetime is the longest key lifetime the 4-octet expiration time can
// hold.
const MaxLifetime = time.Duration(0xFFFFFFFF) * time.Second

// Build makes a key from nk, signing its direct-key self-signature, user ID
// certification and subkey binding with sign (three signatures, in that
// order). sign must be the primary key's signer.
func Build(nk NewKey, sign SignFunc) (*Key, error) {
	if err := unixTime(nk.Created); err != nil {
		return nil, err
	}
	if nk.Lifetime < 0 || nk.Lifetime > MaxLifetime || (nk.Lifetime > 0 && nk.Lifetime < time.Second) {
		return nil, fmt.Errorf("key lifetime %v out of range", nk.Lifetime)
	}
	if err := checkUserID(nk.UserID); err != nil {
		return nil, err
	}
	if len(nk.AEAD) == 0 || len(nk.Hash) == 0 {
		return nil, errors.New("an AEAD and a hash preference are required")
	}
	created := nk.Created.Truncate(time.Second).UTC()
	k := &Key{
		Primary: PublicKey{Created: created, Algorithm: nk.Sign, Material: nk.SignPublic},
		UserID:  nk.UserID,
		Subkey:  PublicKey{Created: created, Algorithm: nk.KEM, Material: nk.KEMPublic},
	}
	if err := checkMaterial(k.Primary, crypto.KindSignature); err != nil {
		return nil, err
	}
	if err := checkMaterial(k.Subkey, crypto.KindKEM); err != nil {
		return nil, err
	}
	direct, err := newSignature(sigTemplate{
		typ: SigDirectKey, lifetime: uint32(nk.Lifetime / time.Second), flags: FlagCertify | FlagSign,
		prefAEAD: nk.AEAD, prefHash: nk.Hash, prefCompress: nk.Compression,
	}, created, k.Primary, "", nil, sign)
	if err != nil {
		return nil, fmt.Errorf("direct-key signature: %w", err)
	}
	cert, err := newSignature(sigTemplate{typ: SigPositiveCert}, created, k.Primary, k.UserID, nil, sign)
	if err != nil {
		return nil, fmt.Errorf("user ID certification: %w", err)
	}
	binding, err := newSignature(sigTemplate{typ: SigSubkeyBinding, flags: FlagEncryptComms | FlagEncryptStored}, created, k.Primary, "", &k.Subkey, sign)
	if err != nil {
		return nil, fmt.Errorf("subkey binding: %w", err)
	}
	k.DirectSigs, k.UserIDSigs, k.SubkeySigs = []*Signature{direct}, []*Signature{cert}, []*Signature{binding}
	return k, nil
}

// checkUserID accepts "Name <email>" and "Name (Comment) <email>" built
// from parts without angle brackets, parentheses or control characters.
func checkUserID(id string) error {
	if _, _, _, err := SplitUserID(id); err != nil {
		return err
	}
	return nil
}

// SplitUserID splits a user ID made by JoinUserID.
func SplitUserID(id string) (name, comment, email string, err error) {
	bad := fmt.Errorf("user ID %q is not of the form \"Name (Comment) <email>\"", id)
	if strings.ContainsFunc(id, func(r rune) bool { return unicode.IsControl(r) }) {
		return "", "", "", bad
	}
	open := strings.LastIndex(id, " <")
	if open < 0 || !strings.HasSuffix(id, ">") {
		return "", "", "", bad
	}
	email, rest := id[open+2:len(id)-1], id[:open]
	if strings.HasSuffix(rest, ")") {
		if i := strings.LastIndex(rest, " ("); i >= 0 {
			comment, rest = rest[i+2:len(rest)-1], rest[:i]
		}
	}
	name = rest
	for _, part := range []string{name, comment, email} {
		if strings.ContainsAny(part, "<>()") {
			return "", "", "", bad
		}
	}
	if name == "" || email == "" || !strings.Contains(email, "@") {
		return "", "", "", bad
	}
	return name, comment, email, nil
}

// JoinUserID builds a user ID; SplitUserID reverses it.
func JoinUserID(name, comment, email string) (string, error) {
	id := name + " <" + email + ">"
	if comment != "" {
		id = name + " (" + comment + ") <" + email + ">"
	}
	n, c, e, err := SplitUserID(id)
	if err != nil || n != name || c != comment || e != email {
		return "", fmt.Errorf("name, comment and email must not contain <, >, ( or ) or control characters, and the email needs an @")
	}
	return id, nil
}

// Encode returns the key's packets.
func (k *Key) Encode() []byte {
	var b []byte
	b = appendPacket(b, tagPublicKey, k.Primary.body())
	for _, s := range k.Revocations {
		b = appendPacket(b, tagSignature, s.body())
	}
	for _, s := range k.DirectSigs {
		b = appendPacket(b, tagSignature, s.body())
	}
	b = appendPacket(b, tagUserID, []byte(k.UserID))
	for _, s := range k.UserIDSigs {
		b = appendPacket(b, tagSignature, s.body())
	}
	b = appendPacket(b, tagPublicSubkey, k.Subkey.body())
	for _, s := range k.SubkeySigs {
		b = appendPacket(b, tagSignature, s.body())
	}
	return b
}

// Parse reads a key in exactly the shape Encode writes: a primary key,
// revocations and direct-key signatures, one user ID and its
// certifications, one subkey and its bindings. It checks structure only;
// call Verify before using the key.
func Parse(b []byte) (*Key, error) {
	pkts, err := parsePackets(b)
	if err != nil {
		return nil, err
	}
	next := func(tag byte) (packet, bool) {
		if len(pkts) == 0 || pkts[0].tag != tag {
			return packet{}, false
		}
		p := pkts[0]
		pkts = pkts[1:]
		return p, true
	}
	sigs := func() ([]*Signature, error) {
		var out []*Signature
		for {
			p, ok := next(tagSignature)
			if !ok {
				return out, nil
			}
			s, err := parseSignature(p.body)
			if err != nil {
				return nil, err
			}
			out = append(out, s)
		}
	}

	p, ok := next(tagPublicKey)
	if !ok {
		return nil, malformed("does not start with a public key packet")
	}
	k := &Key{}
	if k.Primary, err = parsePublicKey(p.body, crypto.KindSignature); err != nil {
		return nil, err
	}
	keySigs, err := sigs()
	if err != nil {
		return nil, err
	}
	for _, s := range keySigs {
		switch s.Type {
		case SigKeyRevocation:
			if len(k.DirectSigs) > 0 {
				return nil, malformed("revocation after a direct-key signature")
			}
			k.Revocations = append(k.Revocations, s)
		case SigDirectKey:
			k.DirectSigs = append(k.DirectSigs, s)
		default:
			return nil, malformed("signature type 0x%02x on the primary key", s.Type)
		}
	}
	if p, ok = next(tagUserID); !ok {
		return nil, malformed("missing user ID")
	}
	k.UserID = string(p.body)
	if k.UserIDSigs, err = sigs(); err != nil {
		return nil, err
	}
	if p, ok = next(tagPublicSubkey); !ok {
		return nil, malformed("missing KEM subkey")
	}
	if k.Subkey, err = parsePublicKey(p.body, crypto.KindKEM); err != nil {
		return nil, err
	}
	if k.SubkeySigs, err = sigs(); err != nil {
		return nil, err
	}
	if len(pkts) != 0 {
		return nil, malformed("unexpected packet (tag %d) after the subkey", pkts[0].tag)
	}
	for _, s := range k.UserIDSigs {
		if s.Type != SigPositiveCert {
			return nil, malformed("signature type 0x%02x on the user ID", s.Type)
		}
	}
	for _, s := range k.SubkeySigs {
		if s.Type != SigSubkeyBinding {
			return nil, malformed("signature type 0x%02x on the subkey", s.Type)
		}
	}
	return k, nil
}

// Info is a verified key's state.
type Info struct {
	Fingerprint Fingerprint
	Created     time.Time
	Expires     time.Time // zero: never
	Sign, KEM   crypto.PubKeyAlgo
	UserID      string
	AEAD        []crypto.AEADAlgo
	Hash        []crypto.HashAlgo
	Compression []crypto.CompressionAlgo
	Revocations []Revocation
}

// Revocation is a verified key revocation.
type Revocation struct {
	Created time.Time
	Reason  RevocationReason
	Text    string
}

// Verify checks every signature of the key and returns its state. Every
// signature must verify and carry what its type needs; one bad signature
// rejects the whole key, so a key never means more than its owner signed.
// The newest direct-key signature gives the expiry and preferences.
func (k *Key) Verify() (Info, error) {
	if err := checkUserID(k.UserID); err != nil {
		return Info{}, err
	}
	if !k.Subkey.Created.Equal(k.Primary.Created) && k.Subkey.Created.Before(k.Primary.Created) {
		return Info{}, errors.New("subkey created before its primary key")
	}
	if len(k.DirectSigs) == 0 || len(k.UserIDSigs) == 0 || len(k.SubkeySigs) == 0 {
		return Info{}, errors.New("key lacks a self-signature")
	}
	info := Info{Fingerprint: k.Primary.Fingerprint(), Created: k.Primary.Created, Sign: k.Primary.Algorithm, KEM: k.Subkey.Algorithm, UserID: k.UserID}

	var newest *Signature
	for _, s := range k.DirectSigs {
		if err := s.verify(k.Primary, "", nil); err != nil {
			return Info{}, fmt.Errorf("direct-key signature: %w", err)
		}
		if !s.hasFlags || s.Flags != FlagCertify|FlagSign || len(s.PrefAEAD) == 0 || len(s.PrefHash) == 0 || s.hasReason {
			return Info{}, errors.New("direct-key signature lacks key flags or preferences")
		}
		if newest == nil || s.Created.After(newest.Created) {
			newest = s
		}
	}
	info.AEAD, info.Hash, info.Compression = newest.PrefAEAD, newest.PrefHash, newest.PrefCompress
	if newest.Lifetime > 0 {
		info.Expires = k.Primary.Created.Add(time.Duration(newest.Lifetime) * time.Second)
	}
	for _, s := range k.UserIDSigs {
		if err := s.verify(k.Primary, k.UserID, nil); err != nil {
			return Info{}, fmt.Errorf("user ID certification: %w", err)
		}
		if s.hasFlags || s.Lifetime != 0 || s.hasReason {
			return Info{}, errors.New("user ID certification carries unexpected subpackets")
		}
	}
	for _, s := range k.SubkeySigs {
		if err := s.verify(k.Primary, "", &k.Subkey); err != nil {
			return Info{}, fmt.Errorf("subkey binding: %w", err)
		}
		if !s.hasFlags || s.Flags != FlagEncryptComms|FlagEncryptStored || s.Lifetime != 0 || s.hasReason {
			return Info{}, errors.New("subkey binding must mark an encryption subkey without its own expiry")
		}
	}
	for _, s := range k.Revocations {
		if err := s.verify(k.Primary, "", nil); err != nil {
			return Info{}, fmt.Errorf("revocation: %w", err)
		}
		if s.hasFlags || s.Lifetime != 0 {
			return Info{}, errors.New("revocation carries unexpected subpackets")
		}
		info.Revocations = append(info.Revocations, Revocation{Created: s.Created, Reason: s.Reason, Text: s.ReasonText})
	}
	return info, nil
}

// Expired reports whether the key has expired at t.
func (i Info) Expired(t time.Time) bool { return !i.Expires.IsZero() && !t.Before(i.Expires) }

// Revoked reports whether the key's signatures made at t are void: any hard
// revocation voids all of them; a soft one voids those made at or after it.
func (i Info) Revoked(t time.Time) bool {
	for _, r := range i.Revocations {
		if !r.Reason.Soft() || !t.Before(r.Created) {
			return true
		}
	}
	return false
}

// RevokedNow reports whether the key has any revocation, which forbids
// using it for anything new.
func (i Info) RevokedNow() bool { return len(i.Revocations) > 0 }

// Errors of ValidAt and UsableNow.
var (
	ErrRevoked    = errors.New("the key is revoked")
	ErrExpired    = errors.New("the key has expired")
	ErrNotCreated = errors.New("the time is before the key was created")
)

// ValidAt says whether a signature the key made at t is acceptable: the key
// existed and had not expired then, and no revocation voids it (Revoked).
func (i Info) ValidAt(t time.Time) error {
	switch {
	case t.Before(i.Created):
		return ErrNotCreated
	case i.Revoked(t):
		return ErrRevoked
	case i.Expired(t):
		return ErrExpired
	}
	return nil
}

// UsableNow says whether the key may be used for anything new at now:
// encrypting to it, or signing with it. Any revocation forbids it.
func (i Info) UsableNow(now time.Time) error {
	switch {
	case i.RevokedNow():
		return ErrRevoked
	case i.Expired(now):
		return ErrExpired
	}
	return nil
}

// Revoke makes a key revocation signature (see NewRevocation) and adds it
// to k.
func (k *Key) Revoke(reason RevocationReason, text string, at time.Time, sign SignFunc) (*Signature, error) {
	s, err := k.NewRevocation(reason, text, at, sign)
	if err != nil {
		return nil, err
	}
	k.Revocations = append(k.Revocations, s)
	return s, nil
}

// NewRevocation makes a key revocation signature with sign, the primary
// key's signer, and checks that it verifies, without adding it to k: what a
// revocation certificate made in advance holds (see RevocationCertificate).
// sign is called once.
func (k *Key) NewRevocation(reason RevocationReason, text string, at time.Time, sign SignFunc) (*Signature, error) {
	if strings.ContainsFunc(text, func(r rune) bool { return r < ' ' && r != '\t' }) {
		return nil, errors.New("the revocation text must be a single line")
	}
	s, err := newSignature(sigTemplate{typ: SigKeyRevocation, reason: &reason, reasonText: text}, at, k.Primary, "", nil, sign)
	if err != nil {
		return nil, err
	}
	if err := s.verify(k.Primary, "", nil); err != nil {
		return nil, fmt.Errorf("the signer is not this key's: %w", err)
	}
	return s, nil
}

// Errors of SetExpiry.
var (
	ErrNotNewer    = errors.New("a new self-signature must be later than the key's current one")
	ErrBadExpiry   = errors.New("the new expiry must be after the signing time and within the format's range")
	ErrNoDirectSig = errors.New("the key has no direct-key signature")
)

// newestDirect returns the direct-key signature that decides the key's
// expiry and preferences: the newest (see Verify).
func (k *Key) newestDirect() *Signature {
	var newest *Signature
	for _, s := range k.DirectSigs {
		if newest == nil || s.Created.After(newest.Created) {
			newest = s
		}
	}
	return newest
}

// LatestSelfSignature returns the creation time of the newest direct-key
// signature, which SetExpiry must be later than.
func (k *Key) LatestSelfSignature() time.Time {
	if s := k.newestDirect(); s != nil {
		return s.Created
	}
	return time.Time{}
}

// SetExpiry gives k a new expiry by adding a direct-key signature made at
// at with sign, the primary key's signer: the key expires at expires, or
// never if expires is zero. As in OpenPGP (RFC 9580 section 5.2.3.13), the
// newest direct-key signature decides, so at must be later than the
// current one (whole seconds). The new signature repeats the current one's
// preferences, has a fresh salt, and is checked before it is added. It
// does not look at revocations: the caller refuses revoked keys. sign is
// called once.
func (k *Key) SetExpiry(expires, at time.Time, sign SignFunc) (*Signature, error) {
	cur := k.newestDirect()
	if cur == nil {
		return nil, ErrNoDirectSig
	}
	at = at.Truncate(time.Second)
	if at.Unix() <= cur.Created.Unix() || at.Before(k.Primary.Created) {
		return nil, ErrNotNewer
	}
	var lifetime time.Duration
	if !expires.IsZero() {
		lifetime = expires.Truncate(time.Second).Sub(k.Primary.Created)
		if !expires.After(at) || lifetime < time.Second || lifetime > MaxLifetime {
			return nil, ErrBadExpiry
		}
	}
	s, err := newSignature(sigTemplate{
		typ: SigDirectKey, lifetime: uint32(lifetime / time.Second), flags: FlagCertify | FlagSign, // #nosec G115 -- checked against MaxLifetime
		prefAEAD: slices.Clone(cur.PrefAEAD), prefHash: slices.Clone(cur.PrefHash), prefCompress: slices.Clone(cur.PrefCompress),
	}, at, k.Primary, "", nil, sign)
	if err != nil {
		return nil, err
	}
	if err := s.verify(k.Primary, "", nil); err != nil {
		return nil, fmt.Errorf("the signer is not this key's: %w", err)
	}
	k.DirectSigs = append(k.DirectSigs, s)
	return s, nil
}

// RevocationCertificate returns the primary key followed by the revocation
// signature sig: what ApplyRevocationCertificate takes.
func (k *Key) RevocationCertificate(sig *Signature) []byte {
	b := appendPacket(nil, tagPublicKey, k.Primary.body())
	return appendPacket(b, tagSignature, sig.body())
}

// ErrNoValidRevocation is returned when a certificate holds no revocation
// made by the key.
var ErrNoValidRevocation = errors.New("the certificate holds no revocation made by this key")

// ApplyRevocationCertificate adds the key revocations in cert (a key packet
// followed by signatures, or signatures alone) that verify against k's
// primary key. Revocations k already has are skipped. It returns how many
// valid revocations cert holds; zero is ErrNoValidRevocation.
func (k *Key) ApplyRevocationCertificate(cert []byte) (int, error) {
	pkts, err := parsePackets(cert)
	if err != nil {
		return 0, err
	}
	if len(pkts) > 0 && pkts[0].tag == tagPublicKey {
		other, err := parsePublicKey(pkts[0].body, crypto.KindSignature)
		if err != nil {
			return 0, err
		}
		if other.Fingerprint() != k.Primary.Fingerprint() {
			return 0, ErrNoValidRevocation
		}
		pkts = pkts[1:]
	}
	valid := 0
	for _, p := range pkts {
		if p.tag != tagSignature {
			return 0, malformed("unexpected packet (tag %d) in a revocation certificate", p.tag)
		}
		s, err := parseSignature(p.body)
		if err != nil || s.Type != SigKeyRevocation || s.verify(k.Primary, "", nil) != nil || s.hasFlags || s.Lifetime != 0 {
			continue
		}
		valid++
		if !slices.ContainsFunc(k.Revocations, func(have *Signature) bool { return bytes.Equal(have.body(), s.body()) }) {
			k.Revocations = append(k.Revocations, s)
		}
	}
	if valid == 0 {
		return 0, ErrNoValidRevocation
	}
	return valid, nil
}

// Merge adds to k the revocations of other, a newer copy of the same key
// (e.g. a contact re-imported after it was revoked or given a new expiry),
// and its new direct-key signatures. Both must verify, and their primary
// key, user ID and subkey must be identical; only new revocations and
// direct-key signatures are taken from other. It returns the number of
// revocations added.
func (k *Key) Merge(other *Key) (added int, err error) {
	if k.Primary.Fingerprint() != other.Primary.Fingerprint() || k.UserID != other.UserID ||
		!bytes.Equal(k.Subkey.body(), other.Subkey.body()) {
		return 0, errors.New("not the same key")
	}
	if _, err := other.Verify(); err != nil {
		return 0, err
	}
	for _, s := range other.Revocations {
		if !slices.ContainsFunc(k.Revocations, func(have *Signature) bool { return bytes.Equal(have.body(), s.body()) }) {
			k.Revocations = append(k.Revocations, s)
			added++
		}
	}
	// New direct-key signatures carry a new expiry. Every one verified
	// above, so only the key's owner can have made it, and the newest
	// decides: an older copy of the key changes nothing.
	for _, s := range other.DirectSigs {
		if !slices.ContainsFunc(k.DirectSigs, func(have *Signature) bool { return bytes.Equal(have.body(), s.body()) }) {
			k.DirectSigs = append(k.DirectSigs, s)
		}
	}
	return added, nil
}

// Armor encodes data as an armored PQPG PUBLIC KEY BLOCK.
func Armor(data []byte) ([]byte, error) { return armorAs(ArmorType, data) }

// Dearmor decodes an armored PQPG PUBLIC KEY BLOCK; binary input is
// returned unchanged.
func Dearmor(data []byte) ([]byte, error) { return dearmorAs(ArmorType, data) }

func armorAs(typ string, data []byte) ([]byte, error) {
	var buf bytes.Buffer
	w, err := armor.Encode(&buf, typ, nil)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(data); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	buf.WriteByte('\n')
	return buf.Bytes(), nil
}

func dearmorAs(typ string, data []byte) ([]byte, error) {
	if !bytes.HasPrefix(bytes.TrimLeft(data, " \t\r\n"), []byte("-----BEGIN ")) {
		return data, nil
	}
	block, err := armor.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, malformed("armor: %v", err)
	}
	if block.Type != typ {
		return nil, malformed("armor type %q, want %q", block.Type, typ)
	}
	b, err := io.ReadAll(io.LimitReader(block.Body, 8*maxPacketLen))
	if err != nil {
		return nil, malformed("armor: %v", err)
	}
	return b, nil
}

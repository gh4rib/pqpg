package openpgp_pqc

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	goerrors "github.com/ProtonMail/go-crypto/openpgp/errors"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/ProtonMail/gopenpgp/v3/constants"
	"github.com/ProtonMail/gopenpgp/v3/crypto"
)

// Key management: generation with expiry and a revocation certificate,
// revocation, certification and inspection. Everything is standard RFC 9580
// with RFC 9980 keys, produced and checked by go-crypto; no PQPG-specific
// packets are written.

// DefaultLifetime is the lifetime the CLI offers for new keys (3 years).
const DefaultLifetime = 3 * 365 * 24 * time.Hour

// MaxLifetime is the longest lifetime a key can be given: the key
// expiration time subpacket counts seconds in 32 bits, and gopenpgp takes a
// signed 32-bit value.
const MaxLifetime = time.Duration(math.MaxInt32) * time.Second

// KeyOptions describes a key to generate.
type KeyOptions struct {
	Name, Email string
	// Passphrase protects the private key (Argon2 and AES-256-GCM); empty
	// leaves it unprotected.
	Passphrase []byte
	// HighSecurity selects ML-DSA-87+Ed448 with ML-KEM-1024+X448 instead of
	// ML-DSA-65+Ed25519 with ML-KEM-768+X25519.
	HighSecurity bool
	// Lifetime is how long the key is valid; 0 means it never expires.
	Lifetime time.Duration
	// Created is the key's creation time; zero means now. Tests use it to
	// make keys that have already expired.
	Created time.Time
}

// GeneratedKey is an armored key pair with its revocation certificate.
type GeneratedKey struct {
	Public, Private []byte
	// Revocation is the public key with a key revocation signature ("no
	// reason given"). Anyone holding it can revoke the key, so it should be
	// kept as safe as the private key; it is what lets the owner revoke a
	// key whose private key or passphrase is lost.
	Revocation []byte
}

// GenerateKey creates a post-quantum OpenPGP v6 key pair (see KeyOptions)
// and a revocation certificate for it.
func (e *OpenPGPEngine) GenerateKey(opts KeyOptions) (GeneratedKey, error) {
	if opts.Lifetime < 0 || opts.Lifetime > MaxLifetime {
		return GeneratedKey{}, fmt.Errorf("key lifetime must be between 0 (never expires) and %d days", int64(MaxLifetime/(24*time.Hour)))
	}
	if opts.Lifetime > 0 && opts.Lifetime < time.Second {
		return GeneratedKey{}, errors.New("key lifetime must be at least one second")
	}
	created := opts.Created
	if created.IsZero() {
		created = time.Now()
	}
	builder := e.pgp.KeyGeneration().AddUserId(opts.Name, opts.Email).GenerationTime(created.Unix())
	if opts.Lifetime > 0 {
		builder = builder.Lifetime(int32(opts.Lifetime / time.Second)) // #nosec G115 -- bounded by MaxLifetime above
	}
	gen := builder.New()
	var (
		key *crypto.Key
		err error
	)
	if opts.HighSecurity {
		key, err = gen.GenerateKeyWithSecurity(constants.HighSecurity)
	} else {
		key, err = gen.GenerateKey()
	}
	if err != nil {
		return GeneratedKey{}, err
	}
	defer key.ClearPrivateParams()
	if err := RequirePostQuantum(key); err != nil {
		return GeneratedKey{}, fmt.Errorf("gopenpgp generated an unexpected key: %w", err)
	}
	if err := e.resignWithoutAES128(key); err != nil {
		return GeneratedKey{}, err
	}

	var out GeneratedKey
	if out.Revocation, err = e.revocationCertificate(key, packet.NoReason, "", created); err != nil {
		return GeneratedKey{}, fmt.Errorf("revocation certificate: %w", err)
	}
	pub, err := key.GetArmoredPublicKey()
	if err != nil {
		return GeneratedKey{}, err
	}
	out.Public = []byte(pub)

	private := key
	if len(opts.Passphrase) > 0 {
		if private, err = e.pgp.LockKey(key, opts.Passphrase); err != nil {
			return GeneratedKey{}, err
		}
		defer private.ClearPrivateParams()
	}
	priv, err := private.Armor()
	if err != nil {
		return GeneratedKey{}, err
	}
	out.Private = []byte(priv)
	return out, nil
}

// signConfig is the profile's signing configuration, with its clock fixed
// at now unless now is zero.
func (e *OpenPGPEngine) signConfig(now time.Time) *packet.Config {
	c := e.prof.SignConfig()
	if !now.IsZero() {
		c.Time = func() time.Time { return now }
	}
	return c
}

// revocationCertificate returns the armored public key of unlocked with a
// key revocation signature added. unlocked itself is not changed.
func (e *OpenPGPEngine) revocationCertificate(unlocked *crypto.Key, reason packet.ReasonForRevocation, text string, now time.Time) ([]byte, error) {
	cp, err := unlocked.Copy()
	if err != nil {
		return nil, err
	}
	defer cp.ClearPrivateParams()
	if err := cp.GetEntity().Revoke(reason, text, e.signConfig(now)); err != nil {
		return nil, err
	}
	pub, err := cp.GetArmoredPublicKey()
	if err != nil {
		return nil, err
	}
	return []byte(pub), nil
}

// RevocationReason is why a key is revoked (RFC 9580 section 5.2.3.31).
type RevocationReason = packet.ReasonForRevocation

// The revocation reasons PQPG offers.
const (
	ReasonNone        = packet.NoReason
	ReasonSuperseded  = packet.KeySuperseded
	ReasonCompromised = packet.KeyCompromised
	ReasonRetired     = packet.KeyRetired
)

// ReasonText names a revocation reason.
func ReasonText(r RevocationReason) string {
	switch r {
	case packet.NoReason:
		return "no reason given"
	case packet.KeySuperseded:
		return "superseded by another key"
	case packet.KeyCompromised:
		return "compromised"
	case packet.KeyRetired:
		return "retired, no longer used"
	}
	return fmt.Sprintf("reason %d", uint8(r))
}

// Revoke unlocks the private key priv and returns a revocation certificate
// for it with the given reason and text. Apply it with ApplyRevocation to
// the key's files, and publish the revoked public key.
func (e *OpenPGPEngine) Revoke(priv, passphrase []byte, reason RevocationReason, text string) ([]byte, error) {
	switch reason {
	case packet.NoReason, packet.KeySuperseded, packet.KeyCompromised, packet.KeyRetired:
	default:
		return nil, fmt.Errorf("unsupported revocation reason %d", uint8(reason))
	}
	key, err := privateKey(priv, passphrase)
	if err != nil {
		return nil, err
	}
	defer key.ClearPrivateParams()
	return e.revocationCertificate(key, reason, text, time.Time{})
}

// ErrNoValidRevocation is returned by ApplyRevocation when the certificate
// holds no key revocation signature made by the key's own primary key.
var ErrNoValidRevocation = errors.New("the certificate holds no revocation signature made by this key")

// ApplyRevocation adds the key revocation signatures of cert to key and
// returns key, armored. key may be a public key or a locked or unlocked
// private key; it keeps its type and its secret parts are not touched.
// Only signatures that verify against key's own primary key are taken,
// so a certificate for another key, or a forged one, is refused; cert's
// other packets are ignored.
func ApplyRevocation(key, cert []byte) ([]byte, error) {
	k, err := crypto.NewKey(key)
	if err != nil {
		return nil, fmt.Errorf("cannot read the key: %w", err)
	}
	defer k.ClearPrivateParams()
	if err := RequirePostQuantum(k); err != nil {
		return nil, err
	}
	sigs, err := revocationSignatures(cert)
	if err != nil {
		return nil, fmt.Errorf("cannot read the revocation certificate: %w", err)
	}

	target := k.GetEntity()
	have := map[string]bool{}
	for _, r := range target.Revocations {
		have[sigID(r.Packet)] = true
	}
	added := 0
	for _, sig := range sigs {
		if err := target.PrimaryKey.VerifyRevocationSignature(sig); err != nil {
			continue
		}
		if !have[sigID(sig)] {
			valid := true
			v := packet.NewVerifiableSig(sig)
			v.Valid = &valid
			target.Revocations = append(target.Revocations, v)
			have[sigID(sig)] = true
		}
		added++
	}
	if added == 0 {
		return nil, ErrNoValidRevocation
	}
	armored, err := k.Armor()
	if err != nil {
		return nil, err
	}
	return []byte(armored), nil
}

// revocationSignatures returns the key revocation signatures in cert,
// armored or binary, ignoring every other packet. Certificates come in
// several shapes: a whole revoked key (PQPG, sq key revoke), a primary key
// with only its revocation (sq --rev-cert), or a lone signature (GnuPG).
func revocationSignatures(cert []byte) ([]*packet.Signature, error) {
	var body io.Reader = bytes.NewReader(cert)
	if bytes.HasPrefix(bytes.TrimLeft(cert, " \t\r\n"), []byte("-----BEGIN ")) {
		block, err := armor.Decode(bytes.NewReader(cert))
		if err != nil {
			return nil, err
		}
		body = block.Body
	}
	var sigs []*packet.Signature
	packets := packet.NewReader(body)
	for {
		p, err := packets.Next()
		if err == io.EOF {
			return sigs, nil
		}
		var unsupported goerrors.UnsupportedError
		if errors.As(err, &unsupported) {
			continue // e.g. a packet version this library does not know
		}
		if err != nil {
			return nil, err
		}
		if sig, ok := p.(*packet.Signature); ok && sig.SigType == packet.SigTypeKeyRevocation {
			sigs = append(sigs, sig)
		}
	}
}

// sigID identifies a signature by its serialized form, to avoid adding the
// same one twice. Signatures are public, so == comparison is fine here.
func sigID(sig *packet.Signature) string {
	var b bytes.Buffer
	if err := sig.Serialize(&b); err != nil {
		return fmt.Sprintf("unserializable %p", sig)
	}
	return b.String()
}

// Certify signs the user IDs of the public key target with the private key
// signerPriv (generic certification, RFC 9580 section 5.2.1.10) and returns
// target, armored, with the certifications added. userID selects one user
// ID ("Name <email>"); empty certifies all of them. Only target's public
// part is returned, even if a private key is passed. The signer must be
// valid now (not expired or revoked) and must differ from target.
func (e *OpenPGPEngine) Certify(target []byte, userID string, signerPriv, passphrase []byte) ([]byte, error) {
	t, err := PublicKey(target)
	if err != nil {
		return nil, fmt.Errorf("key to certify: %w", err)
	}
	if t.IsPrivate() {
		pub, err := t.ToPublic()
		t.ClearPrivateParams()
		if err != nil {
			return nil, err
		}
		t = pub
	}
	signer, err := privateKey(signerPriv, passphrase)
	if err != nil {
		return nil, err
	}
	defer signer.ClearPrivateParams()
	if bytes.Equal(signer.GetFingerprintBytes(), t.GetFingerprintBytes()) {
		return nil, errors.New("a key cannot certify itself")
	}

	entity := t.GetEntity()
	var ids []string
	if userID != "" {
		if _, ok := entity.Identities[userID]; !ok {
			return nil, fmt.Errorf("the key has no user ID %q", userID)
		}
		ids = []string{userID}
	} else {
		for id := range entity.Identities {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return nil, errors.New("the key has no user ID to certify")
	}
	config := e.signConfig(time.Time{})
	for _, id := range ids {
		if err := entity.SignIdentity(id, signer.GetEntity(), config); err != nil {
			return nil, fmt.Errorf("certify %q: %w", id, err)
		}
	}
	armored, err := t.Armor()
	if err != nil {
		return nil, err
	}
	return []byte(armored), nil
}

// KeyInfo describes a key for the user. Times are UTC.
type KeyInfo struct {
	Fingerprint string // v6: SHA-256 over the public key, hex
	Algorithms  string
	Private     bool
	Created     time.Time
	Expires     time.Time // zero: never
	Expired     bool
	Revoked     bool
	// Revocations are the verified key revocations.
	Revocations []RevocationInfo
	UserIDs     []UserIDInfo
}

// RevocationInfo is one verified key revocation.
type RevocationInfo struct {
	Created time.Time
	Reason  RevocationReason
	Text    string
}

// UserIDInfo is a user ID and the certifications others made on it.
type UserIDInfo struct {
	ID             string
	Certifications []CertificationInfo
}

// CertificationInfo is a certification by another key. Verified is true
// only when the issuer is one of the known keys passed to InspectKey and
// the signature verifies; Signer is then that key's primary user ID.
type CertificationInfo struct {
	Issuer   string // issuer fingerprint (hex), or key ID if no fingerprint
	Created  time.Time
	Verified bool
	Signer   string
}

// InspectKey describes the armored or binary key data at time now. known
// are public keys whose certifications on data should be checked (classical
// ones are ignored). It refuses keys that are not post-quantum.
func InspectKey(data []byte, known [][]byte, now time.Time) (KeyInfo, error) {
	key, err := PublicKey(data)
	if err != nil {
		return KeyInfo{}, err
	}
	defer key.ClearPrivateParams()
	entity := key.GetEntity()
	info := KeyInfo{
		Fingerprint: key.GetFingerprint(),
		Algorithms:  Algorithms(key),
		Private:     key.IsPrivate(),
		Created:     entity.PrimaryKey.CreationTime.UTC(),
	}
	if self, err := entity.PrimarySelfSignature(now, nil); err == nil && self.KeyLifetimeSecs != nil && *self.KeyLifetimeSecs > 0 {
		info.Expires = entity.PrimaryKey.CreationTime.Add(time.Duration(*self.KeyLifetimeSecs) * time.Second).UTC()
		info.Expired = !now.Before(info.Expires)
	}
	for _, r := range entity.Revocations {
		if r.Packet.SigType != packet.SigTypeKeyRevocation || entity.PrimaryKey.VerifyRevocationSignature(r.Packet) != nil {
			continue
		}
		ri := RevocationInfo{Created: r.Packet.CreationTime.UTC(), Text: r.Packet.RevocationReasonText}
		if r.Packet.RevocationReason != nil {
			ri.Reason = *r.Packet.RevocationReason
		}
		info.Revocations = append(info.Revocations, ri)
	}
	info.Revoked = len(info.Revocations) > 0

	var signers []*crypto.Key
	for _, k := range known {
		if s, err := PublicKey(k); err == nil {
			signers = append(signers, s)
		}
	}
	for id, ident := range entity.Identities {
		ui := UserIDInfo{ID: id}
		for _, c := range ident.OtherCertifications {
			ci := CertificationInfo{Created: c.Packet.CreationTime.UTC(), Issuer: issuerOf(c.Packet)}
			for _, s := range signers {
				pk := s.GetEntity().PrimaryKey
				if !matchesIssuer(pk, c.Packet) {
					continue
				}
				if pk.VerifyUserIdSignature(id, entity.PrimaryKey, c.Packet) == nil {
					ci.Verified = true
					if _, sid := s.GetEntity().PrimaryIdentity(now, nil); sid != nil {
						ci.Signer = sid.Name
					}
					break
				}
			}
			ui.Certifications = append(ui.Certifications, ci)
		}
		info.UserIDs = append(info.UserIDs, ui)
	}
	sortUserIDs(info.UserIDs)
	return info, nil
}

func issuerOf(sig *packet.Signature) string {
	if len(sig.IssuerFingerprint) > 0 {
		return fmt.Sprintf("%x", sig.IssuerFingerprint)
	}
	if sig.IssuerKeyId != nil {
		return fmt.Sprintf("key ID %016x", *sig.IssuerKeyId)
	}
	return "unknown issuer"
}

func matchesIssuer(pk *packet.PublicKey, sig *packet.Signature) bool {
	if len(sig.IssuerFingerprint) > 0 {
		return bytes.Equal(pk.Fingerprint, sig.IssuerFingerprint)
	}
	return sig.IssuerKeyId != nil && *sig.IssuerKeyId == pk.KeyId
}

func sortUserIDs(ids []UserIDInfo) {
	slices.SortFunc(ids, func(a, b UserIDInfo) int { return strings.Compare(a.ID, b.ID) })
}

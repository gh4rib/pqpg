package openpgp_pqc

import (
	"bytes"
	gocrypto "crypto"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"
	"github.com/ProtonMail/gopenpgp/v3/crypto"
)

// Changing the expiry of an existing key. A v6 key's expiry is the key
// expiration time in its latest direct-key self-signature (RFC 9580 section
// 5.2.3.13), so a new expiry is a new direct-key signature that repeats the
// old one's key flags and preferences. Every new signature is made from
// scratch, with a fresh salt: go-crypto's ReSign signs the old packet again
// and keeps its salt, which RFC 9580 section 5.2.4 does not allow for v6.

// ExpiryUpdate is a key with a new expiry, armored.
type ExpiryUpdate struct {
	Public, Private []byte
	Expires         time.Time // zero: never
}

// ErrKeyRevoked is returned when the expiry of a revoked key is changed.
var ErrKeyRevoked = errors.New("the key is revoked; a new expiry cannot bring it back")

// SetExpiry unlocks the private key priv and gives it a new expiry: the
// key is valid for lifetime from now, or for ever when lifetime is 0. An
// expired key can be given a new expiry; a revoked key cannot. now is the
// time of the new signatures (zero: the current time); it must be later
// than the key's current self-signatures, which decide the expiry by their
// time.
//
// The new self-signatures repeat the key flags and preferences of the
// latest ones, and a subkey or user ID whose own binding carries a key
// expiration time gets a new binding with the new expiry. The private key's
// secret packets are kept as they are, still protected by the same
// passphrase; only signatures are added.
func (e *OpenPGPEngine) SetExpiry(priv, passphrase []byte, lifetime time.Duration, now time.Time) (ExpiryUpdate, error) {
	if lifetime < 0 || lifetime > MaxLifetime {
		return ExpiryUpdate{}, fmt.Errorf("key lifetime must be between 0 (never expires) and %d days", int64(MaxLifetime/(24*time.Hour)))
	}
	if lifetime > 0 && lifetime < time.Second {
		return ExpiryUpdate{}, errors.New("key lifetime must be at least one second")
	}
	// The file's key, with its secret packets still locked: they are written
	// back unchanged. unlocked is a second copy, used only to sign.
	stored, err := crypto.NewKey(priv)
	if err != nil {
		return ExpiryUpdate{}, fmt.Errorf("cannot read the key: %w", err)
	}
	defer stored.ClearPrivateParams()
	if !stored.IsPrivate() {
		return ExpiryUpdate{}, errors.New("changing the expiry needs the private key")
	}
	if err := RequirePostQuantum(stored); err != nil {
		return ExpiryUpdate{}, err
	}
	unlocked, err := privateKey(priv, passphrase)
	if err != nil {
		return ExpiryUpdate{}, err
	}
	defer unlocked.ClearPrivateParams()

	ent, signer := stored.GetEntity(), unlocked.GetEntity()
	if ent.PrimaryKey.Version != 6 {
		return ExpiryUpdate{}, errors.New("only v6 keys are supported")
	}
	if !bytes.Equal(ent.PrimaryKey.Fingerprint, signer.PrimaryKey.Fingerprint) {
		return ExpiryUpdate{}, errors.New("internal error: unlocked a different key")
	}
	current, err := ent.LatestValidDirectSignature(time.Time{}, nil)
	if err != nil {
		return ExpiryUpdate{}, fmt.Errorf("the key has no valid direct-key self-signature: %w", err)
	}
	if now, err = signingTime(now, latestSelfSignature(ent)); err != nil {
		return ExpiryUpdate{}, err
	}
	if ent.Revoked(now) {
		return ExpiryUpdate{}, ErrKeyRevoked
	}
	var expires time.Time
	if lifetime > 0 {
		expires = now.Add(lifetime).Truncate(time.Second)
	}
	secsFrom := func(created time.Time) (uint32, error) {
		if expires.IsZero() {
			return 0, nil
		}
		d := expires.Sub(created) / time.Second
		if d <= 0 || d > time.Duration(MaxLifetime/time.Second) {
			return 0, fmt.Errorf("the new expiry %s cannot be expressed for a key created %s", expires.UTC(), created.UTC())
		}
		return uint32(d), nil // #nosec G115 -- bounded above
	}
	config := e.signConfig(now)
	primary := signer.PrivateKey

	// The primary key: a new direct-key signature.
	secs, err := secsFrom(ent.PrimaryKey.CreationTime)
	if err != nil {
		return ExpiryUpdate{}, err
	}
	direct := newSelfSignature(ent.PrimaryKey, packet.SigTypeDirectSignature, current, now, secs)
	if err := direct.SignDirectKeyBinding(ent.PrimaryKey, primary, config); err != nil {
		return ExpiryUpdate{}, fmt.Errorf("sign the direct-key signature: %w", err)
	}
	ent.DirectSignatures = append(ent.DirectSignatures, verified(direct))

	// User IDs whose self-signature states a key expiration time too.
	for id, ident := range ent.Identities {
		old, err := ident.LatestValidSelfCertification(time.Time{}, nil)
		if err != nil || old.KeyLifetimeSecs == nil || *old.KeyLifetimeSecs == 0 {
			continue
		}
		sig := newSelfSignature(ent.PrimaryKey, old.SigType, old, now, secs)
		sig.IsPrimaryId = old.IsPrimaryId
		if err := sig.SignUserId(id, ent.PrimaryKey, primary, config); err != nil {
			return ExpiryUpdate{}, fmt.Errorf("sign user ID %q: %w", id, err)
		}
		ident.SelfCertifications = append(ident.SelfCertifications, verified(sig))
	}

	// Subkeys whose binding states their own expiry.
	for i := range ent.Subkeys {
		sk := &ent.Subkeys[i]
		old, err := sk.LatestValidBindingSignature(time.Time{}, nil)
		if err != nil || old.KeyLifetimeSecs == nil || *old.KeyLifetimeSecs == 0 {
			continue
		}
		subSecs, err := secsFrom(sk.PublicKey.CreationTime)
		if err != nil {
			return ExpiryUpdate{}, err
		}
		sig := newSelfSignature(ent.PrimaryKey, packet.SigTypeSubkeyBinding, old, now, subSecs)
		if old.EmbeddedSignature != nil {
			// A signing subkey also signs the new binding's back-signature.
			subPriv := unlockedSubkey(signer, sk.PublicKey.Fingerprint)
			if subPriv == nil {
				return ExpiryUpdate{}, errors.New("a signing subkey has no private key")
			}
			back := newSignature(sk.PublicKey, packet.SigTypePrimaryKeyBinding, old.EmbeddedSignature.Hash, now)
			if err := back.CrossSignKey(sk.PublicKey, ent.PrimaryKey, subPriv, config); err != nil {
				return ExpiryUpdate{}, fmt.Errorf("sign the subkey's back-signature: %w", err)
			}
			sig.EmbeddedSignature = back
		}
		if err := sig.SignKey(sk.PublicKey, primary, config); err != nil {
			return ExpiryUpdate{}, fmt.Errorf("sign the subkey binding: %w", err)
		}
		sk.Bindings = append(sk.Bindings, verified(sig))
	}

	// Check the result as a reader would, before handing it out.
	if got, err := ent.LatestValidDirectSignature(now, nil); err != nil || got != direct {
		return ExpiryUpdate{}, errors.New("internal error: the new self-signature is not the one in effect")
	}
	out := ExpiryUpdate{Expires: expires}
	pub, err := stored.GetArmoredPublicKey()
	if err != nil {
		return ExpiryUpdate{}, err
	}
	out.Public = []byte(pub)
	armored, err := stored.Armor()
	if err != nil {
		return ExpiryUpdate{}, err
	}
	out.Private = []byte(armored)
	return out, nil
}

// signingTime returns the time for new self-signatures: now, or the current
// time if now is zero, which must be later than last so that the new
// signatures take precedence. With the real clock it waits for the next
// second if needed: signature times count whole seconds.
func signingTime(now, last time.Time) (time.Time, error) {
	if !now.IsZero() {
		if now.Unix() <= last.Unix() {
			return time.Time{}, fmt.Errorf("the new signatures must be later than the key's latest self-signature (%s)", last.UTC())
		}
		return now, nil
	}
	for i := 0; ; i++ {
		now = time.Now()
		if now.Unix() > last.Unix() {
			return now, nil
		}
		if i > 0 || last.Unix()-now.Unix() > 0 {
			return time.Time{}, fmt.Errorf("the key's latest self-signature (%s) is in the future; check the clock", last.UTC())
		}
		time.Sleep(time.Until(time.Unix(last.Unix()+1, 0)))
	}
}

// latestSelfSignature is the creation time of the key's newest
// self-signature: direct-key, user ID or subkey binding.
func latestSelfSignature(ent *openpgp.Entity) time.Time {
	var last time.Time
	see := func(sigs []*packet.VerifiableSignature) {
		for _, v := range sigs {
			if v.Packet.CreationTime.After(last) {
				last = v.Packet.CreationTime
			}
		}
	}
	see(ent.DirectSignatures)
	for _, ident := range ent.Identities {
		see(ident.SelfCertifications)
	}
	for _, sk := range ent.Subkeys {
		see(sk.Bindings)
	}
	return last
}

// newSignature starts a signature by key: no salt yet, so signing draws a
// fresh one.
func newSignature(key *packet.PublicKey, typ packet.SignatureType, hash gocrypto.Hash, now time.Time) *packet.Signature {
	return &packet.Signature{
		Version:           key.Version,
		SigType:           typ,
		PubKeyAlgo:        key.PubKeyAlgo,
		Hash:              hash,
		CreationTime:      now,
		IssuerKeyId:       &key.KeyId,
		IssuerKeyVersion:  uint8(key.Version), // #nosec G115 -- 4 or 6
		IssuerFingerprint: key.Fingerprint,
	}
}

// newSelfSignature starts a self-signature by primary that repeats old's
// key flags, preferences and features with keyLifetime seconds (0: never),
// without AES-128 in the preferences (see aes256Only).
func newSelfSignature(primary *packet.PublicKey, typ packet.SignatureType, old *packet.Signature, now time.Time, keyLifetime uint32) *packet.Signature {
	s := newSignature(primary, typ, old.Hash, now)
	s.KeyLifetimeSecs = &keyLifetime
	s.FlagsValid = old.FlagsValid
	s.FlagCertify, s.FlagSign = old.FlagCertify, old.FlagSign
	s.FlagEncryptCommunications, s.FlagEncryptStorage = old.FlagEncryptCommunications, old.FlagEncryptStorage
	s.FlagSplitKey, s.FlagAuthenticate, s.FlagGroupKey = old.FlagSplitKey, old.FlagAuthenticate, old.FlagGroupKey
	s.PreferredSymmetric = slices.Clone(old.PreferredSymmetric)
	s.PreferredHash = slices.Clone(old.PreferredHash)
	s.PreferredCompression = slices.Clone(old.PreferredCompression)
	s.PreferredCipherSuites = slices.Clone(old.PreferredCipherSuites)
	s.SEIPDv1, s.SEIPDv2 = old.SEIPDv1, old.SEIPDv2
	s.KeyserverPrefsValid, s.KeyserverPrefNoModify = old.KeyserverPrefsValid, old.KeyserverPrefNoModify
	s.PreferredKeyserver, s.PolicyURI = old.PreferredKeyserver, old.PolicyURI
	s.Notations = slices.Clone(old.Notations)
	aes256Only(s)
	return s
}

// verified wraps a signature this process has just made.
func verified(sig *packet.Signature) *packet.VerifiableSignature {
	v := packet.NewVerifiableSig(sig)
	ok := true
	v.Valid = &ok
	return v
}

// unlockedSubkey returns the unlocked private subkey with fingerprint fp.
func unlockedSubkey(signer *openpgp.Entity, fp []byte) *packet.PrivateKey {
	for _, sk := range signer.Subkeys {
		if bytes.Equal(sk.PublicKey.Fingerprint, fp) && sk.PrivateKey != nil && !sk.PrivateKey.Encrypted {
			return sk.PrivateKey
		}
	}
	return nil
}

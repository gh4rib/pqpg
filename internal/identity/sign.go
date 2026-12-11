package identity

import (
	"errors"
	"fmt"
	"time"

	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/gh4rib/pqpg/internal/pqkey"
)

// SignOptions configures Sign.
type SignOptions struct {
	// StateDir holds the second anti-rollback canary of a stateful key,
	// outside the key folder (see DefaultStateDir). Empty means only the
	// canary in the key folder is used.
	StateDir string

	// AcceptMissingCanary lets a stateful key that has already signed sign
	// again when no canary records it (ErrCanaryMissing), taking the key's
	// current counter as the new baseline. Set it only after the user
	// confirms that this is the newest copy of the key.
	AcceptMissingCanary bool

	// Now is the time the key's state is checked at; zero means time.Now().
	Now time.Time

	// revoking lets a revoked or expired key sign: only revocations do.
	revoking bool
	// renewing lets an expired key sign a new expiry for itself.
	renewing bool
}

func (o SignOptions) now() time.Time {
	if o.Now.IsZero() {
		return time.Now()
	}
	return o.Now
}

// Sign signs message with the identity in privDir and returns the signature
// and the identity's profile. A revoked or expired key does not sign
// (pqkey.ErrRevoked, pqkey.ErrExpired).
//
// A stateful (LMS/XMSS) key follows reserve-then-sign: under an exclusive
// lock on the identity Sign loads the key, checks its counter against the
// anti-rollback canaries, signs, writes the advanced key back to privDir
// and commits the new counter to the canaries, each durably (fsync), and
// only then returns the signature. If any step fails the signature is
// discarded; the one-time index it used is never released, so it is safe
// that a later signature skips it.
func Sign(privDir, passphrase string, opts SignOptions, message []byte) (sig []byte, prof *Profile, err error) {
	unlock, err := LockIdentity(privDir)
	if err != nil {
		return nil, nil, err
	}
	defer unlock()
	return signLocked(privDir, passphrase, opts, message)
}

// signLocked is Sign for a caller that holds the identity lock.
func signLocked(privDir, passphrase string, opts SignOptions, message []byte) (sig []byte, prof *Profile, err error) {
	kr, err := LoadKeyring(privDir, passphrase)
	if err != nil {
		return nil, nil, err
	}
	defer func() { crypto.Wipe(kr.KEMPrivKey); crypto.Wipe(kr.DSAPrivKey) }()
	prof = &kr.Profile
	if !opts.revoking {
		if err := prof.Info.UsableNow(opts.now()); err != nil && !(opts.renewing && errors.Is(err, pqkey.ErrExpired)) {
			return nil, nil, fmt.Errorf("your key %s cannot sign: %w", prof.Fingerprint, err)
		}
	}

	registry := crypto.NewRegistry()
	info, _ := crypto.PubKeyByName(prof.DSASuite)
	if !info.Stateful {
		dsa, err := registry.GetDSA(prof.DSASuite)
		if err != nil {
			return nil, nil, err
		}
		sig, err := dsa.Sign(kr.DSAPrivKey, message)
		return sig, prof, err
	}

	sdsa, err := registry.GetStatefulDSA(prof.DSASuite)
	if err != nil {
		return nil, nil, err
	}
	counter, err := sdsa.ExtractCounter(kr.DSAPrivKey)
	if err != nil {
		return nil, nil, fmt.Errorf("read the key's signature counter: %w", err)
	}
	canaries := CanaryPaths(privDir, opts.StateDir, prof.Fingerprint)
	err = CheckCounter(prof.Fingerprint, counter, passphrase, canaries)
	if errors.Is(err, ErrCanaryMissing) && opts.AcceptMissingCanary {
		err = nil
	}
	if err != nil {
		return nil, nil, err
	}

	sig, newPriv, err := sdsa.Sign(kr.DSAPrivKey, message, privDir)
	if err != nil {
		return nil, nil, fmt.Errorf("stateful signing failed (key exhausted?): %w", err)
	}
	newCounter, err := sdsa.ExtractCounter(newPriv)
	if err != nil {
		crypto.Wipe(newPriv)
		return nil, nil, fmt.Errorf("read the advanced counter: %w", err)
	}
	if newCounter <= counter {
		crypto.Wipe(newPriv)
		return nil, nil, fmt.Errorf("stateful key did not advance (counter %d -> %d); signature discarded", counter, newCounter)
	}

	// Reserve: the advanced key, then the canary, must be on disk before
	// the signature leaves this function.
	crypto.Wipe(kr.DSAPrivKey)
	kr.DSAPrivKey = newPriv
	if err := SaveKeyring(privDir, kr, passphrase); err != nil {
		return nil, nil, fmt.Errorf("signature discarded: %w", err)
	}
	if err := CommitCounter(prof.Fingerprint, newCounter, passphrase, canaries); err != nil {
		return nil, nil, fmt.Errorf("signature discarded: %w", err)
	}
	return sig, prof, nil
}

// Revoke revokes the identity in privDir: it signs a key revocation with
// reason and text as Sign does (a revoked or expired key may still revoke
// itself) and returns the identity's key with the revocation added.
//
// save must write the key to the identity's public_key.asc files. It is
// called with the identity lock held, which Revoke takes before it reads
// the key, so that no other process changes the key in between. If it is
// nil the caller does the writing, unprotected.
func Revoke(privDir, passphrase string, opts SignOptions, reason pqkey.RevocationReason, text string, save func(*pqkey.Key) error) (*pqkey.Key, error) {
	unlock, err := LockIdentity(privDir)
	if err != nil {
		return nil, err
	}
	defer unlock()
	prof, err := LoadProfile(privDir)
	if err != nil {
		return nil, err
	}
	opts.revoking = true
	at := opts.now()
	k := *prof.Key
	k.Revocations = append([]*pqkey.Signature(nil), prof.Key.Revocations...)
	if _, err := k.Revoke(reason, text, at, func(m []byte) ([]byte, error) {
		sig, signer, err := signLocked(privDir, passphrase, opts, m)
		if err == nil && signer.Fingerprint != prof.Fingerprint {
			return nil, errors.New("the private key does not belong to this identity's public key")
		}
		return sig, err
	}); err != nil {
		return nil, err
	}
	if _, err := ProfileFromKey(&k); err != nil {
		return nil, err
	}
	if save != nil {
		if err := save(&k); err != nil {
			return nil, err
		}
	}
	return &k, nil
}

// SetExpiry gives the identity in privDir a new expiry: valid for lifetime
// from now, or for ever if lifetime is 0. It signs a new direct-key
// self-signature as Sign does (an expired key may renew itself; a revoked
// one may not, pqkey.ErrRevoked) and returns the identity's key with it
// added, and the new expiry. A stateful key spends one one-time index. save
// is as in Revoke.
func SetExpiry(privDir, passphrase string, opts SignOptions, lifetime time.Duration, save func(*pqkey.Key) error) (*pqkey.Key, time.Time, error) {
	if lifetime < 0 || lifetime > pqkey.MaxLifetime || (lifetime > 0 && lifetime < time.Second) {
		return nil, time.Time{}, fmt.Errorf("key lifetime %v out of range", lifetime)
	}
	unlock, err := LockIdentity(privDir)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer unlock()
	prof, err := LoadProfile(privDir)
	if err != nil {
		return nil, time.Time{}, err
	}
	if prof.Info.RevokedNow() {
		return nil, time.Time{}, fmt.Errorf("your key %s: %w; a new expiry cannot bring it back", prof.Fingerprint, pqkey.ErrRevoked)
	}
	at, err := afterSecond(opts.Now, prof.Key.LatestSelfSignature())
	if err != nil {
		return nil, time.Time{}, err
	}
	opts.Now, opts.renewing = at, true
	var expires time.Time
	if lifetime > 0 {
		expires = at.Add(lifetime).Truncate(time.Second)
	}
	k := *prof.Key
	k.DirectSigs = append([]*pqkey.Signature(nil), prof.Key.DirectSigs...)
	if _, err := k.SetExpiry(expires, at, func(m []byte) ([]byte, error) {
		sig, signer, err := signLocked(privDir, passphrase, opts, m)
		if err == nil && signer.Fingerprint != prof.Fingerprint {
			return nil, errors.New("the private key does not belong to this identity's public key")
		}
		return sig, err
	}); err != nil {
		return nil, time.Time{}, err
	}
	p, err := ProfileFromKey(&k)
	if err != nil {
		return nil, time.Time{}, err
	}
	if !p.Info.Expires.Equal(expires) {
		return nil, time.Time{}, errors.New("internal error: the new self-signature is not the one in effect")
	}
	if save != nil {
		if err := save(&k); err != nil {
			return nil, time.Time{}, err
		}
	}
	return &k, expires, nil
}

// afterSecond returns now, or the current time if now is zero, checking
// that it falls in a later second than last: signature times count whole
// seconds, and only a later self-signature takes effect. With the current
// time it waits for the next second if needed.
func afterSecond(now, last time.Time) (time.Time, error) {
	if !now.IsZero() {
		if now.Unix() <= last.Unix() {
			return time.Time{}, pqkey.ErrNotNewer
		}
		return now, nil
	}
	now = time.Now()
	if d := last.Unix() - now.Unix(); d > 0 {
		return time.Time{}, fmt.Errorf("the key's latest self-signature (%s) is in the future; check the clock", last.UTC())
	} else if d == 0 {
		time.Sleep(time.Until(time.Unix(last.Unix()+1, 0)))
		now = time.Now()
	}
	return now, nil
}

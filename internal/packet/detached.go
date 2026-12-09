package packet

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/gh4rib/pqpg/internal/identity"
	"github.com/gh4rib/pqpg/internal/pqkey"
)

// Detached signatures are signature v3: one OpenPGP-style document
// signature packet (pqkey.DocumentSigner), armored as PQPG SIGNATURE. The
// signed data covers a random salt, the file, the signature's creation
// time and the signer's fingerprint, hashed with SHA3-512. Stateless and
// stateful (LMS/XMSS) keys use the same format.

// ErrOldSignatureFormat is returned for a detached signature written
// before signature v3 (JSON in a PQPG DETACHED SIGNATURE armor). PQPG no
// longer verifies those: their timestamp and hash choice were not signed.
var ErrOldSignatureFormat = errors.New("this signature uses the old format from before signature v3, which PQPG no longer verifies; ask the signer to sign the file again")

// oldDetachedHeader is the armor line of the old formats.
const oldDetachedHeader = "-----BEGIN PQPG DETACHED SIGNATURE-----"

// DetachedInfo describes a detached signature that verified.
type DetachedInfo struct {
	Created     time.Time
	Fingerprint string
}

// signDetached hashes in into a document signature by p's primary key made
// at created and signs it with sign.
func signDetached(in io.Reader, p *identity.Profile, created time.Time, sign pqkey.SignFunc) (string, error) {
	ds, err := pqkey.NewDocumentSigner(p.Key.Primary, created)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(ds, in); err != nil {
		return "", fmt.Errorf("file hashing interrupted: %w", err)
	}
	sig, err := ds.Sign(sign)
	if err != nil {
		return "", err
	}
	armored, err := pqkey.ArmorDocumentSignature(sig)
	if err != nil {
		return "", err
	}
	return string(armored), nil
}

// SignDetached signs the stream in with senderKr's stateless signature key
// and returns the armored signature v3. A revoked or expired key does not
// sign; a stateful key is refused (see SignStatefulDetached).
func SignDetached(in io.Reader, senderKr *identity.Keyring) (string, error) {
	p := &senderKr.Profile
	if err := checkUsable(p, "your"); err != nil {
		return "", err
	}
	dsa, err := crypto.NewRegistry().GetDSA(p.DSASuite)
	if err != nil {
		return "", fmt.Errorf("your identity has no stateless signature scheme: %w", err)
	}
	return signDetached(in, p, time.Now(), func(m []byte) ([]byte, error) {
		sig, err := dsa.Sign(senderKr.DSAPrivKey, m)
		if err != nil {
			return nil, fmt.Errorf("post-quantum signing failed: %w", err)
		}
		return sig, nil
	})
}

// StatefulSignOptions configures SignStatefulDetached; see
// identity.SignOptions.
type StatefulSignOptions = identity.SignOptions

// SignStatefulDetached signs the stream in with the stateful (LMS/XMSS)
// identity in privDir and returns the armored signature v3. The file is
// hashed first; the signature itself is made by identity.Sign, which
// follows reserve-then-sign: the advanced key and the anti-rollback
// canaries are on disk before the signature exists outside it. A revoked or
// expired key does not sign.
func SignStatefulDetached(in io.Reader, privDir, passphrase string, opts StatefulSignOptions) (string, error) {
	prof, err := identity.LoadProfile(privDir)
	if err != nil {
		return "", err
	}
	if info, _ := crypto.PubKeyByName(prof.DSASuite); !info.Stateful {
		return "", fmt.Errorf("identity does not use a stateful signature scheme (%s)", prof.DSASuite)
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	return signDetached(in, prof, opts.Now, func(m []byte) ([]byte, error) {
		sig, signer, err := identity.Sign(privDir, passphrase, opts, m)
		if err == nil && signer.Fingerprint != prof.Fingerprint {
			return nil, errors.New("the private key changed while signing")
		}
		return sig, err
	})
}

// VerifyDetached checks the stream in against the armored signature v3 by
// senderProf. The signature must name senderProf's key as its issuer, use
// its algorithm, be dated no earlier than the key and not in the future,
// and verify; the key must have been valid at the signed creation time
// (not expired then, and not revoked: a hard revocation voids every
// signature, a soft one those made at or after it).
func VerifyDetached(in io.Reader, armoredSig []byte, senderProf *identity.Profile) (DetachedInfo, error) {
	if strings.Contains(string(armoredSig), oldDetachedHeader) {
		return DetachedInfo{}, ErrOldSignatureFormat
	}
	sig, err := pqkey.ParseDocumentSignature(armoredSig)
	if err != nil {
		return DetachedInfo{}, err
	}
	v, err := pqkey.NewDocumentVerifier(sig, senderProf.Key.Primary, time.Now())
	if err != nil {
		return DetachedInfo{}, fmt.Errorf("signature does not belong to %s: %w", senderProf.UserID(), err)
	}
	if _, err := io.Copy(v, in); err != nil {
		return DetachedInfo{}, fmt.Errorf("file hashing interrupted: %w", err)
	}
	if err := v.Verify(); err != nil {
		return DetachedInfo{}, err
	}
	if err := checkSignedAt(senderProf, sig.Created.Unix()); err != nil {
		return DetachedInfo{}, err
	}
	return DetachedInfo{Created: sig.Created, Fingerprint: senderProf.Fingerprint}, nil
}

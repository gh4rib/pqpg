package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/gh4rib/pqpg/internal/identity"
	"github.com/gh4rib/pqpg/internal/pqkey"
)

// RevokeIdentity revokes the identity in the folder dir (keys_<name>) with
// its private key, for reason and text, and writes the revoked key to
// private/public_key.asc and public/public_key.asc (each replaced
// atomically, the old one kept as a backup). A stateful key spends one
// one-time index (reserve-then-sign, see identity.Sign); acceptMissingCanary
// is as in SignStateful.
func RevokeIdentity(dir string, passphrase []byte, reason pqkey.RevocationReason, text string, acceptMissingCanary bool) (KeyUpdate, error) {
	privDir, pubDir := filepath.Join(dir, "private"), filepath.Join(dir, "public")
	for _, p := range []string{filepath.Join(privDir, identity.PublicKeyFile), filepath.Join(pubDir, identity.PublicKeyFile)} {
		if _, err := os.Lstat(p); err != nil {
			return KeyUpdate{}, err
		}
	}
	stateDir, err := StateDir()
	if err != nil {
		return KeyUpdate{}, err
	}
	var u KeyUpdate
	err = waitForLock(func() error {
		_, err := identity.Revoke(privDir, string(passphrase), identity.SignOptions{StateDir: stateDir, AcceptMissingCanary: acceptMissingCanary}, reason, text,
			func(k *pqkey.Key) error { return u.writeIdentityKey(privDir, pubDir, k) })
		return err
	})
	return u, err
}

// SetIdentityExpiry gives the identity in the folder dir (keys_<name>) a
// new expiry: valid for lifetime from now, or for ever if lifetime is 0. It
// signs with the identity's private key (an expired key can be renewed, a
// revoked one cannot) and writes the key to private/public_key.asc and
// public/public_key.asc (each replaced atomically, the old one kept as a
// backup). A stateful key spends one one-time index; acceptMissingCanary is
// as in SignStateful. It returns the new expiry (zero: never).
func SetIdentityExpiry(dir string, passphrase []byte, lifetime time.Duration, acceptMissingCanary bool) (KeyUpdate, time.Time, error) {
	privDir, pubDir := filepath.Join(dir, "private"), filepath.Join(dir, "public")
	for _, p := range []string{filepath.Join(privDir, identity.PublicKeyFile), filepath.Join(pubDir, identity.PublicKeyFile)} {
		if _, err := os.Lstat(p); err != nil {
			return KeyUpdate{}, time.Time{}, err
		}
	}
	stateDir, err := StateDir()
	if err != nil {
		return KeyUpdate{}, time.Time{}, err
	}
	var u KeyUpdate
	var expires time.Time
	err = waitForLock(func() error {
		var err error
		_, expires, err = identity.SetExpiry(privDir, string(passphrase), identity.SignOptions{StateDir: stateDir, AcceptMissingCanary: acceptMissingCanary}, lifetime,
			func(k *pqkey.Key) error { return u.writeIdentityKey(privDir, pubDir, k) })
		return err
	})
	return u, expires, err
}

// ChangePassphrase gives the identity in privDir a new passphrase (see
// identity.ChangePassphrase). Backups of the key keep the old one.
func ChangePassphrase(privDir string, oldPass, newPass []byte) error {
	stateDir, err := StateDir()
	if err != nil {
		return err
	}
	return identity.ChangePassphrase(privDir, stateDir, string(oldPass), string(newPass))
}

// writeIdentityKey replaces both copies of an identity's public key with k,
// which was made from the private folder's copy. Revocations that only the
// public folder's copy has (a certificate applied to that file alone) are
// added to k first: replacing the copy must not undo them. The caller holds
// the identity lock.
func (u *KeyUpdate) writeIdentityKey(privDir, pubDir string, k *pqkey.Key) error {
	pub, err := identity.LoadProfile(pubDir)
	if err != nil {
		return err
	}
	if _, err := k.Merge(pub.Key); err != nil {
		return fmt.Errorf("the keys in %s and %s differ: %w", privDir, pubDir, err)
	}
	armored, err := pqkey.Armor(k.Encode())
	if err != nil {
		return err
	}
	for _, d := range []string{privDir, pubDir} {
		if err := u.replace(filepath.Join(d, identity.PublicKeyFile), armored); err != nil {
			return err
		}
	}
	return nil
}

// waitForLock runs update, which takes an identity lock before it does
// anything else, again for up to lockWait while another process holds it.
func waitForLock(update func() error) error {
	for deadline := time.Now().Add(lockWait); ; time.Sleep(50 * time.Millisecond) {
		if err := update(); !errors.Is(err, identity.ErrIdentityLocked) || time.Now().After(deadline) {
			return err
		}
	}
}

// lockKeyFile takes the identity lock (see lockIdentity) if the public key
// file at path belongs to a local identity, i.e. is in the private or public
// folder of one. Anybody else's key needs none.
func lockKeyFile(path string) (unlock func(), err error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	privDir := filepath.Join(filepath.Dir(abs), "..", "private")
	if base := filepath.Base(filepath.Dir(abs)); base != "private" && base != "public" || !fileExists(filepath.Join(privDir, identity.PrivateKeyFile)) {
		return func() {}, nil
	}
	return lockIdentity(privDir)
}

// ErrNotAPublicKey is returned when a file given as a key holds something
// else, e.g. a revocation certificate.
var ErrNotAPublicKey = errors.New("not a PQPG public key")

// keyFiles resolves a key path the user gave: a public_key.asc file, a
// folder holding one, or an identity folder (keys_<name>), whose private
// and public folders each hold a copy.
func keyFiles(keyPath string) ([]string, error) {
	fi, err := os.Stat(keyPath)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return []string{keyPath}, nil
	}
	if p := filepath.Join(keyPath, identity.PublicKeyFile); fileExists(p) {
		return []string{p}, nil
	}
	var files []string
	for _, d := range []string{"private", "public"} {
		if p := filepath.Join(keyPath, d, identity.PublicKeyFile); fileExists(p) {
			files = append(files, p)
		}
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("%s: no %s in this folder", keyPath, identity.PublicKeyFile)
	}
	return files, nil
}

// InspectKey reads and verifies the v2 public key at keyPath (a file, a
// folder holding public_key.asc, or an identity folder).
func InspectKey(keyPath string) (*identity.Profile, error) {
	files, err := keyFiles(keyPath)
	if err != nil {
		return nil, err
	}
	data, err := ReadKeyFile(files[len(files)-1])
	if err != nil {
		return nil, err
	}
	prof, err := identity.ParseProfile(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w: %w", files[len(files)-1], ErrNotAPublicKey, err)
	}
	return prof, nil
}

// ApplyRevocation adds the revocations in the certificate certPath that
// verify against the v2 public key at keyPath and replaces the key file
// with the revoked key, keeping a backup. keyPath is a public_key.asc file,
// a folder holding one, or an identity folder (keys_<name>), in which case
// both of its copies are revoked. A certificate made by another key changes
// nothing (pqkey.ErrNoValidRevocation). It returns the revoked key.
func ApplyRevocation(keyPath, certPath string) (KeyUpdate, *identity.Profile, error) {
	files, err := keyFiles(keyPath)
	if err != nil {
		return KeyUpdate{}, nil, err
	}
	certData, err := ReadKeyFile(certPath)
	if err != nil {
		return KeyUpdate{}, nil, err
	}
	cert, err := pqkey.Dearmor(certData)
	if err != nil {
		return KeyUpdate{}, nil, err
	}
	unlock, err := lockKeyFile(files[0])
	if err != nil {
		return KeyUpdate{}, nil, err
	}
	defer unlock()
	// Check every file before replacing any.
	revoked := make([][]byte, len(files))
	var prof *identity.Profile
	for i, f := range files {
		keyData, err := ReadKeyFile(f)
		if err != nil {
			return KeyUpdate{}, nil, err
		}
		p, err := identity.ParseProfile(keyData)
		if err != nil {
			return KeyUpdate{}, nil, fmt.Errorf("%s: %w: %w", f, ErrNotAPublicKey, err)
		}
		k := *p.Key
		k.Revocations = append([]*pqkey.Signature(nil), p.Key.Revocations...)
		if _, err := k.ApplyRevocationCertificate(cert); err != nil {
			return KeyUpdate{}, nil, err
		}
		if prof, err = identity.ProfileFromKey(&k); err != nil {
			return KeyUpdate{}, nil, err
		}
		if revoked[i], err = prof.Armored(); err != nil {
			return KeyUpdate{}, nil, err
		}
	}
	var u KeyUpdate
	for i, f := range files {
		if err := u.replace(f, revoked[i]); err != nil {
			return u, nil, err
		}
	}
	return u, prof, nil
}

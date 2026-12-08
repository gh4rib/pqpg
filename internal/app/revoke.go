package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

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
	k, err := identity.Revoke(privDir, string(passphrase), identity.SignOptions{StateDir: stateDir, AcceptMissingCanary: acceptMissingCanary}, reason, text)
	if err != nil {
		return KeyUpdate{}, err
	}
	armored, err := pqkey.Armor(k.Encode())
	if err != nil {
		return KeyUpdate{}, err
	}
	var u KeyUpdate
	for _, d := range []string{privDir, pubDir} {
		if err := u.replace(filepath.Join(d, identity.PublicKeyFile), armored); err != nil {
			return u, err
		}
	}
	return u, nil
}

// ErrNotAPublicKey is returned when a file given as a key holds something
// else, e.g. a revocation certificate.
var ErrNotAPublicKey = errors.New("not a PQPG public key")

// ApplyRevocation adds the revocations in the certificate certPath that
// verify against the v2 public key in keyPath (a public_key.asc file or a
// folder holding one) and replaces keyPath with the revoked key, keeping a
// backup. A certificate made by another key changes nothing
// (pqkey.ErrNoValidRevocation).
func ApplyRevocation(keyPath, certPath string) (KeyUpdate, *identity.Profile, error) {
	if fi, err := os.Stat(keyPath); err == nil && fi.IsDir() {
		keyPath = filepath.Join(keyPath, identity.PublicKeyFile)
	}
	keyData, err := ReadKeyFile(keyPath)
	if err != nil {
		return KeyUpdate{}, nil, err
	}
	prof, err := identity.ParseProfile(keyData)
	if err != nil {
		return KeyUpdate{}, nil, fmt.Errorf("%s: %w: %w", keyPath, ErrNotAPublicKey, err)
	}
	certData, err := ReadKeyFile(certPath)
	if err != nil {
		return KeyUpdate{}, nil, err
	}
	cert, err := pqkey.Dearmor(certData)
	if err != nil {
		return KeyUpdate{}, nil, err
	}
	k := *prof.Key
	if _, err := k.ApplyRevocationCertificate(cert); err != nil {
		return KeyUpdate{}, nil, err
	}
	revoked, err := identity.ProfileFromKey(&k)
	if err != nil {
		return KeyUpdate{}, nil, err
	}
	armored, err := revoked.Armored()
	if err != nil {
		return KeyUpdate{}, nil, err
	}
	var u KeyUpdate
	if err := u.replace(keyPath, armored); err != nil {
		return u, nil, err
	}
	return u, revoked, nil
}

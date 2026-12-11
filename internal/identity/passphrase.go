package identity

import (
	"crypto/hmac"
	"errors"
	"fmt"

	"github.com/gh4rib/pqpg/internal/crypto"
)

// ErrEmptyPassphrase is returned when a key would be left with an empty
// passphrase.
var ErrEmptyPassphrase = errors.New("an empty passphrase is not allowed")

// ChangePassphrase encrypts the private keys in privDir, and the
// anti-rollback canaries of a stateful key, under newPass instead of oldPass.
// The keys themselves, the public key and sessions.db do not change. stateDir
// is as in SignOptions.
//
// Nothing is written unless everything opens: the key with oldPass and each
// canary with oldPass or newPass. The canaries are written first and the key
// last, each durably, so the key file decides which passphrase counts. After
// an interruption the key still has oldPass, and a stateful key may refuse
// to sign because a canary already has newPass; running ChangePassphrase
// again with the same passphrases finishes the change.
//
// Other copies of the private key (backups) keep the old passphrase.
func ChangePassphrase(privDir, stateDir, oldPass, newPass string) error {
	if newPass == "" {
		return ErrEmptyPassphrase
	}
	unlock, err := LockIdentity(privDir)
	if err != nil {
		return err
	}
	defer unlock()

	kr, err := LoadKeyring(privDir, oldPass)
	if err != nil {
		return err
	}
	defer func() { crypto.Wipe(kr.KEMPrivKey); crypto.Wipe(kr.DSAPrivKey) }()

	canaries := map[string]map[string]uint64{}
	if info, _ := crypto.PubKeyByName(kr.Profile.DSASuite); info.Stateful {
		for _, path := range CanaryPaths(privDir, stateDir, kr.Profile.Fingerprint) {
			data, err := readCanary(path, oldPass)
			if err != nil {
				if data, err = readCanary(path, newPass); err != nil {
					return err
				}
			}
			if data != nil {
				canaries[path] = data
			}
		}
	}

	armored, err := protectKeys(kr.Profile.Key, kr.KEMPrivKey, kr.DSAPrivKey, newPass, kr.Profile.AEADSuite)
	if err != nil {
		return fmt.Errorf("encrypt the private keys: %w", err)
	}
	// The old file is about to go: check that the new one opens.
	kem, dsa, err := unprotectKeys(armored, kr.Profile.Key, newPass)
	if err != nil {
		return fmt.Errorf("check the encrypted private keys: %w", err)
	}
	same := hmac.Equal(kem, kr.KEMPrivKey) && hmac.Equal(dsa, kr.DSAPrivKey)
	crypto.Wipe(kem)
	crypto.Wipe(dsa)
	if !same {
		return errors.New("check the encrypted private keys: they differ")
	}

	for path, data := range canaries {
		if err := writeCanary(path, newPass, data); err != nil {
			return fmt.Errorf("encrypt the canary %s: %w", path, err)
		}
	}
	return savePrivateKey(privDir, armored)
}

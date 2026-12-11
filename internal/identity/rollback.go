package identity

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/gh4rib/pqpg/internal/crypto"
	"golang.org/x/crypto/argon2"
)

// Anti-rollback canary for stateful (LMS/XMSS) signing keys.
//
// A canary file records, per key fingerprint, the highest signature counter
// PQPG has committed. Before signing, the key's counter must not be below the
// recorded one; that catches a private key restored from an old backup,
// which would sign again with indexes it has already used.
//
// The canary is kept in two places: next to the key (privDir) and in a state
// directory outside it (DefaultStateDir). Restoring the key folder from a
// backup also restores the canary next to it, but not the one in the state
// directory, so the check uses the highest counter found in either. Restoring
// the whole home directory defeats both; nothing on one machine can prevent
// that.
//
// A canary file is a PEM block of type "PQPG ANTI-ROLLBACK CANARY" holding
// AES-256-GCM(Argon2id(passphrase, salt)) over a JSON map of fingerprint to
// counter. Version 2 (the "Version" header) stretches the passphrase as hard
// as key protection v2 does (3 passes, 256 MiB): a canary is encrypted under
// the key's passphrase, so a cheaper one would be the easier file to guess
// the passphrase from. Version 1 (no header; 1 pass, 64 MiB) is still read,
// and replaced by version 2 the next time the key signs.

const (
	canaryFileName  = "pqpg_system_canary.asc"
	canaryPEMType   = "PQPG ANTI-ROLLBACK CANARY"
	canarySaltField = "Argon2-Salt"
	canaryVerField  = "Version"
	canaryVersion   = "2"
	lockFileName    = "pqpg.lock"
)

var (
	// ErrRollback means the key's counter is below the committed counter:
	// the key has been restored from an older copy and must not sign.
	ErrRollback = errors.New("stateful key rollback detected")

	// ErrCanaryMissing means the key has already signed (counter > 0) but no
	// canary records it, so a rollback cannot be ruled out.
	ErrCanaryMissing = errors.New("no anti-rollback record for a stateful key that has already signed")

	// ErrIdentityLocked means another PQPG process holds the identity lock.
	ErrIdentityLocked = errors.New("identity is in use by another PQPG process")
)

// DefaultStateDir returns the directory for PQPG state that must not travel
// with a key folder: $XDG_STATE_HOME/pqpg, or ~/.local/state/pqpg.
func DefaultStateDir() (string, error) {
	if d := os.Getenv("XDG_STATE_HOME"); d != "" {
		return filepath.Join(d, "pqpg"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("cannot locate the PQPG state directory: %w", err)
	}
	return filepath.Join(home, ".local", "state", "pqpg"), nil
}

// CanaryPaths returns the canary files for a key: one in privDir and, when
// stateDir is not empty, one in stateDir named after the fingerprint.
func CanaryPaths(privDir, stateDir, fingerprint string) []string {
	paths := []string{filepath.Join(privDir, canaryFileName)}
	if stateDir != "" {
		sum := sha256.Sum256([]byte(fingerprint))
		paths = append(paths, filepath.Join(stateDir, "canary-"+hex.EncodeToString(sum[:16])+".asc"))
	}
	return paths
}

// canaryKey derives the key of a canary file. version is its Version header;
// "" is version 1.
func canaryKey(version, passphrase string, salt []byte) (cipher.AEAD, error) {
	var key []byte
	switch version {
	case "":
		key = argon2.IDKey([]byte(passphrase), salt, 1, 64*1024, 4, 32)
	case canaryVersion:
		key = argon2.IDKey([]byte(passphrase), salt, 3, 256*1024, 4, 32)
	default:
		return nil, fmt.Errorf("unknown canary version %q", version)
	}
	defer crypto.Wipe(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// readCanary decrypts one canary file. A missing file returns (nil, nil).
// Anything else that is not a valid canary for this passphrase is an error:
// an unreadable canary must stop signing, not reset the record.
func readCanary(path, passphrase string) (map[string]uint64, error) {
	armored, err := os.ReadFile(path) // #nosec G304 -- path from CanaryPaths
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read canary %s: %w", path, err)
	}
	block, _ := pem.Decode(armored)
	if block == nil || block.Type != canaryPEMType {
		return nil, fmt.Errorf("canary %s is corrupted (not a PQPG canary)", path)
	}
	salt, err := hex.DecodeString(block.Headers[canarySaltField])
	if err != nil || len(salt) == 0 {
		return nil, fmt.Errorf("canary %s has a missing or corrupted salt header", path)
	}
	gcm, err := canaryKey(block.Headers[canaryVerField], passphrase, salt)
	if err != nil {
		return nil, fmt.Errorf("canary %s: %w", path, err)
	}
	if len(block.Bytes) < gcm.NonceSize() {
		return nil, fmt.Errorf("canary %s is truncated", path)
	}
	nonce, ct := block.Bytes[:gcm.NonceSize()], block.Bytes[gcm.NonceSize():]
	plaintext, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, fmt.Errorf("canary %s failed authentication: tampered, or written with another passphrase (if a passphrase change was interrupted, run it again)", path)
	}
	data := map[string]uint64{}
	if err := json.Unmarshal(plaintext, &data); err != nil {
		return nil, fmt.Errorf("canary %s holds invalid data: %w", path, err)
	}
	return data, nil
}

func writeCanary(path, passphrase string, data map[string]uint64) error {
	plaintext, err := json.Marshal(data)
	if err != nil {
		return err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	gcm, err := canaryKey(canaryVersion, passphrase, salt)
	if err != nil {
		return err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	armored := pem.EncodeToMemory(&pem.Block{
		Type:    canaryPEMType,
		Headers: map[string]string{canaryVerField: canaryVersion, canarySaltField: hex.EncodeToString(salt)},
		Bytes:   gcm.Seal(nonce, nonce, plaintext, nil),
	})
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return writeFileAtomic(path, armored, 0600)
}

// CheckCounter verifies that counter, read from a stateful key that is about
// to sign, is not below the highest counter any canary in paths has recorded
// for fingerprint. It fails with ErrRollback if it is, with ErrCanaryMissing
// if no canary records a key whose counter is above 0, and with an error if
// any canary file exists but cannot be read.
//
// The caller must hold LockIdentity for the key's folder.
func CheckCounter(fingerprint string, counter uint64, passphrase string, paths []string) error {
	var saved uint64
	found := false
	for _, p := range paths {
		data, err := readCanary(p, passphrase)
		if err != nil {
			return err
		}
		if c, ok := data[fingerprint]; ok {
			found = true
			saved = max(saved, c)
		}
	}
	if !found {
		if counter == 0 {
			return nil // a fresh key: nothing to roll back to
		}
		return fmt.Errorf("%w (key counter %d)", ErrCanaryMissing, counter)
	}
	if counter < saved {
		return fmt.Errorf("%w: the key's counter is %d but %d signatures were already committed; "+
			"this key was restored from an older copy and is locked to prevent one-time key reuse",
			ErrRollback, counter, saved)
	}
	return nil
}

// CommitCounter records counter for fingerprint in every canary in paths,
// durably (see writeFileAtomic). It never lowers a recorded counter. The
// stateful key holding that counter must already be on disk: a crash between
// the two writes then leaves the key ahead of the canary, which CheckCounter
// accepts, instead of a canary ahead of the key.
//
// The caller must hold LockIdentity for the key's folder.
func CommitCounter(fingerprint string, counter uint64, passphrase string, paths []string) error {
	for _, p := range paths {
		data, err := readCanary(p, passphrase)
		if err != nil {
			return err
		}
		if data == nil {
			data = map[string]uint64{}
		}
		if c, ok := data[fingerprint]; ok && c > counter {
			return fmt.Errorf("%w: refusing to lower the committed counter from %d to %d", ErrRollback, c, counter)
		}
		data[fingerprint] = counter
		if err := writeCanary(p, passphrase, data); err != nil {
			return fmt.Errorf("commit canary %s: %w", p, err)
		}
	}
	return nil
}

package phantom

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/gh4rib/pqpg/internal/identity"
)

// UnlockVaultToRAM securely copies the encrypted vault files from the SSD into the tmpfs RAM-disk.
func UnlockVaultToRAM(privPath string, tmpfsPath string) error {
	// 1. Copy the encrypted private key block
	keyPath := filepath.Join(privPath, "private_key.asc")
	if _, err := os.Stat(keyPath); err == nil {
		if err := secureCopy(keyPath, filepath.Join(tmpfsPath, "private_key.asc")); err != nil {
			return fmt.Errorf("failed to load private key to RAM: %v", err)
		}
	} else {
		return fmt.Errorf("private key not found at %s", keyPath)
	}

	// 2. Copy the encrypted address book and replay cache (if it exists yet)
	dbPath := filepath.Join(privPath, "sessions.db")
	if _, err := os.Stat(dbPath); err == nil {
		if err := secureCopy(dbPath, filepath.Join(tmpfsPath, "sessions.db")); err != nil {
			return fmt.Errorf("failed to load sessions database to RAM: %v", err)
		}
	}

	// 4. CRITICAL FIX: Find and copy the public profile.json
	// The identity engine needs this to know which algorithms to use for decryption.
	profilePath := filepath.Join(privPath, "profile.json")
	if _, err := os.Stat(profilePath); os.IsNotExist(err) {
		// If it's not in the private folder, check the standard ../public/ folder on the SSD
		profilePath = filepath.Join(filepath.Dir(privPath), "public", "profile.json")
	}

	if _, err := os.Stat(profilePath); err == nil {
		// The engine expects profile.json directly in the workspace root
		if err := secureCopy(profilePath, filepath.Join(tmpfsPath, "profile.json")); err != nil {
			return fmt.Errorf("failed to copy profile.json to RAM: %v", err)
		}

		// NOTE: Some internal functions might still try to climb out via "../public/profile.json".
		// To guarantee we never hit an OS-level "no such file" panic, we recreate the public folder
		// INSIDE the RAM disk and put a copy there too. Total Phantom Isolation.
		ramPublicDir := filepath.Join(tmpfsPath, "public")
		if err := os.MkdirAll(ramPublicDir, 0700); err != nil {
			return err
		}
		if err := secureCopy(profilePath, filepath.Join(ramPublicDir, "profile.json")); err != nil {
			return err
		}

	} else {
		return fmt.Errorf("could not locate profile.json on SSD. Identity corrupted")
	}

	return nil
}

// LockRAMToVault writes the workspace's sessions.db (address book and replay
// cache) back to privPath, atomically and durably: after a crash privPath
// holds either the old or the new database. The caller must have closed the
// session store first.
//
// It never copies private_key.asc or the anti-rollback canary back: the
// workspace holds read-only copies of them. Stateful signing writes both
// straight to privPath under the identity lock (packet.SignStatefulDetached),
// and copying a workspace copy back could replace a newer key state with an
// older one.
func LockRAMToVault(tmpfsPath string, privPath string) error {
	data, err := os.ReadFile(filepath.Join(tmpfsPath, "sessions.db")) // #nosec G304 -- our workspace
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading the workspace database: %w", err)
	}
	if err := identity.WriteFileAtomic(filepath.Join(privPath, "sessions.db"), data, 0600); err != nil {
		return fmt.Errorf("saving sessions.db: %w", err)
	}
	return nil
}

// secureCopy copies src to a new file dst with mode 0600.
func secureCopy(src, dst string) error {
	sourceFile, err := os.Open(src) // #nosec G304 -- identity files chosen by the user
	if err != nil {
		return err
	}
	defer sourceFile.Close()

	destFile, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600) // #nosec G304 -- inside our workspace
	if err != nil {
		return err
	}
	if _, err := io.Copy(destFile, sourceFile); err != nil {
		destFile.Close()
		return err
	}
	return destFile.Close()
}

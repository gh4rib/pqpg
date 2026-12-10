package phantom

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/gh4rib/pqpg/internal/identity"
)

// UnlockVaultToRAM copies an identity's private folder into the RAM
// workspace tmpfsPath: the encrypted private key, the identity's own public
// key (which says which algorithms to use), and sessions.db if it exists.
func UnlockVaultToRAM(privPath string, tmpfsPath string) error {
	for _, name := range []string{identity.PrivateKeyFile, identity.PublicKeyFile} {
		src := filepath.Join(privPath, name)
		if _, err := os.Stat(src); err != nil {
			return fmt.Errorf("%s: %w", src, err)
		}
		if err := secureCopy(src, filepath.Join(tmpfsPath, name)); err != nil {
			return fmt.Errorf("copy %s to RAM: %w", name, err)
		}
	}
	return RefreshSessions(privPath, tmpfsPath)
}

// RefreshSessions copies sessions.db, if it exists, from an identity's
// private folder into the workspace, replacing the workspace's copy. Call it
// with the identity lock held before changing the database, so changes that
// another PQPG process saved since the workspace was unpacked are kept.
func RefreshSessions(privPath, tmpfsPath string) error {
	dbPath := filepath.Join(privPath, "sessions.db")
	if _, err := os.Stat(dbPath); err == nil {
		if err := secureCopy(dbPath, filepath.Join(tmpfsPath, "sessions.db")); err != nil {
			return fmt.Errorf("copy the sessions database to RAM: %w", err)
		}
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

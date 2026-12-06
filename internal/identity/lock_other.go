//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package identity

import (
	"errors"
	"os"
	"path/filepath"
)

// LockIdentity takes an exclusive lock on the identity in privDir (see the
// flock version). Without flock(2) the lock is a file created with O_EXCL;
// if PQPG crashes while holding it, delete privDir/pqpg.lock by hand.
func LockIdentity(privDir string) (unlock func(), err error) {
	path := filepath.Join(privDir, lockFileName)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600) // #nosec G304 -- fixed name in the identity folder
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, ErrIdentityLocked
		}
		return nil, err
	}
	f.Close()
	return func() { os.Remove(path) }, nil
}

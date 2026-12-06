//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package identity

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// LockIdentity takes an exclusive lock on the identity in privDir, so that
// only one PQPG process at a time can read, advance and write its stateful
// signing key. It does not wait: if another process holds the lock it
// returns ErrIdentityLocked. The lock is flock(2) on privDir/pqpg.lock, so
// the kernel releases it if the process dies; call unlock when done.
func LockIdentity(privDir string) (unlock func(), err error) {
	path := filepath.Join(privDir, lockFileName)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600) // #nosec G304 -- fixed name in the identity folder
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrIdentityLocked
		}
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}, nil
}

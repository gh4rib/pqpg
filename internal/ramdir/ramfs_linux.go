//go:build linux

package ramdir

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// tmpfsMagic is TMPFS_MAGIC from linux/magic.h.
const tmpfsMagic = 0x01021994

// checkRAMBacked returns an error unless path is on a tmpfs file system.
// tmpfs pages can still be swapped out; this only rules out a disk-backed
// file system.
func checkRAMBacked(path string) error {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return fmt.Errorf("cannot inspect %s: %w", path, err)
	}
	if uint64(st.Type) != tmpfsMagic { // #nosec G115 -- f_type is a magic number
		return fmt.Errorf("%s is not a tmpfs (RAM) file system", path)
	}
	return nil
}

// privateDir reports whether path is an absolute path to a directory (not a
// symlink) that belongs to this user and that nobody else can enter.
func privateDir(path string) bool {
	if !filepath.IsAbs(path) {
		return false
	}
	info, err := os.Lstat(path) // #nosec G703 -- only inspects the directory
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int64(st.Uid) == int64(os.Geteuid())
}

// lockDir locks a directory without waiting. The lock ends when the file is
// closed or the process ends.
func lockDir(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0) // #nosec G304 -- a workspace
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { // #nosec G115 -- a descriptor
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

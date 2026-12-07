//go:build linux

package phantom

import (
	"fmt"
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

package spool

import (
	"os"

	"golang.org/x/sys/unix"
)

// openUnnamed creates a file in dir that never has a name (O_TMPFILE), so no
// other process can open it and it is gone when PQPG exits, however it
// exits. O_EXCL forbids giving it a name later. Some file systems do not
// support it.
func openUnnamed(dir string) (*os.File, error) {
	fd, err := unix.Open(dir, unix.O_TMPFILE|unix.O_EXCL|unix.O_RDWR|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: dir, Err: err}
	}
	return os.NewFile(uintptr(fd), dir+"/(unnamed)"), nil // #nosec G115 -- a valid descriptor is not negative
}

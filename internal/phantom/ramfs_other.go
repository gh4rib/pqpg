//go:build !linux

package phantom

import "errors"

// checkRAMBacked always fails: outside Linux PQPG has no RAM file system it
// can check, and the workspace must not fall back to disk.
func checkRAMBacked(path string) error {
	return errors.New("the phantom workspace needs a Linux tmpfs (/dev/shm)")
}

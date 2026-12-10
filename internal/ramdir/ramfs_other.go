//go:build !linux

package ramdir

import (
	"errors"
	"os"
)

// checkRAMBacked always fails: outside Linux PQPG has no RAM file system it
// can check, and the workspace must not fall back to disk.
func checkRAMBacked(path string) error {
	return errors.New("the phantom workspace needs a Linux tmpfs")
}

func privateDir(string) bool { return false }

func lockDir(string) (*os.File, error) { return nil, errors.New("not supported") }

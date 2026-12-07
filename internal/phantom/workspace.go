package phantom

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// ramDiskBase is where workspaces are created.
const ramDiskBase = "/dev/shm"

// Workspace is a private directory on a RAM-backed file system that holds
// decrypted-at-rest copies of an identity's files for one operation.
//
// RAM-backed means tmpfs: its pages can still be written to swap, and Go
// may leave copies of secrets in memory it has freed. Destroy overwrites and
// removes the files on a best-effort basis.
type Workspace struct {
	MountPoint string
}

// NewWorkspace creates a workspace under /dev/shm. It refuses to run when
// /dev/shm is missing or not tmpfs, rather than falling back to a disk
// directory.
func NewWorkspace() (*Workspace, error) {
	return newWorkspaceIn(ramDiskBase)
}

func newWorkspaceIn(base string) (*Workspace, error) {
	if err := checkRAMBacked(base); err != nil {
		return nil, fmt.Errorf("refusing to create the phantom workspace: %w", err)
	}
	// MkdirTemp picks a random name, creates the directory exclusively
	// (so a directory planted in the shared /dev/shm is never reused) and
	// gives it mode 0700.
	dir, err := os.MkdirTemp(base, "pqpg_phantom_*")
	if err != nil {
		return nil, fmt.Errorf("failed to create phantom RAM directory: %w", err)
	}
	return &Workspace{MountPoint: dir}, nil
}

// Destroy overwrites every regular file in the workspace with zeros and
// removes the workspace. Errors are ignored: it runs on the way out.
func (w *Workspace) Destroy() {
	_ = filepath.WalkDir(w.MountPoint, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		f, err := os.OpenFile(path, os.O_WRONLY, 0) // #nosec G304 -- inside our own workspace
		if err != nil {
			return nil
		}
		zeros := make([]byte, 64*1024)
		for left := info.Size(); left > 0; {
			n := int64(len(zeros))
			if left < n {
				n = left
			}
			if _, err := f.Write(zeros[:n]); err != nil {
				break
			}
			left -= n
		}
		_ = f.Close()
		return nil
	})
	_ = os.RemoveAll(w.MountPoint)
}

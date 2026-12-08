package phantom

import (
	"fmt"
	"io/fs"
	"os"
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

// Check reports why NewWorkspace would refuse to run (/dev/shm missing or
// not tmpfs), or nil. It creates nothing. The answer can change before the
// next NewWorkspace, which checks again.
func Check() error {
	return checkRAMBacked(ramDiskBase)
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
// removes the workspace. Files are opened through an os.Root, so a symlink
// placed in the workspace cannot redirect the overwrite outside it. Errors
// are ignored: it runs on the way out.
func (w *Workspace) Destroy() {
	if root, err := os.OpenRoot(w.MountPoint); err == nil {
		_ = fs.WalkDir(root.FS(), ".", func(path string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() {
				return nil
			}
			zeroFile(root, path)
			return nil
		})
		_ = root.Close()
	}
	_ = os.RemoveAll(w.MountPoint)
}

// zeroFile overwrites the regular file at path inside root with zeros.
func zeroFile(root *os.Root, path string) {
	f, err := root.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return
	}
	zeros := make([]byte, 64*1024)
	for left := info.Size(); left > 0; {
		n := min(left, int64(len(zeros)))
		if _, err := f.Write(zeros[:n]); err != nil {
			return
		}
		left -= n
	}
}

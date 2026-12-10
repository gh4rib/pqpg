// Package ramdir makes private directories on a RAM file system (tmpfs) for
// files that must not reach a disk, and destroys them.
package ramdir

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// live holds the workspaces that exist, so DestroyAll can remove them when
// a signal ends the process.
var live = struct {
	sync.Mutex
	closed bool
	dirs   map[string]*Workspace
}{dirs: map[string]*Workspace{}}

// DestroyAll destroys every live workspace and refuses new ones. A process
// about to exit because of a signal calls it: exiting skips deferred calls.
func DestroyAll() {
	live.Lock()
	live.closed = true
	all := make([]*Workspace, 0, len(live.dirs))
	for _, w := range live.dirs {
		all = append(all, w)
	}
	live.Unlock()
	for _, w := range all {
		w.Destroy()
	}
}

// ramDiskBase is the shared RAM directory used without a private one.
const ramDiskBase = "/dev/shm"

// prefix starts the name of every workspace.
const prefix = "pqpg_phantom_"

// staleAfter protects a workspace another process has created but not locked
// yet from sweep.
const staleAfter = time.Minute

// baseDir returns where to create workspaces: the user's runtime directory
// (XDG_RUNTIME_DIR, usually /run/user/UID), which other users cannot enter
// and which the system deletes at logout, or else /dev/shm, where others
// can see a workspace's name and times but not its contents.
func baseDir() string {
	if d := os.Getenv("XDG_RUNTIME_DIR"); privateDir(d) && checkRAMBacked(d) == nil {
		return d
	}
	return ramDiskBase
}

// Workspace is a private directory on a RAM-backed file system.
//
// RAM-backed means tmpfs: its pages can still be written to swap, and Go
// may leave copies of secrets in memory it has freed. Destroy overwrites and
// removes the files on a best-effort basis.
type Workspace struct {
	MountPoint string
	lock       *os.File // held while the workspace is in use, see sweep
}

// NewWorkspace creates a workspace in the user's runtime directory or, if
// there is none on a tmpfs, in /dev/shm. It refuses to run when that is
// missing or not tmpfs too, rather than falling back to a disk directory.
func NewWorkspace() (*Workspace, error) {
	return newWorkspaceIn(baseDir())
}

// Check reports why NewWorkspace would refuse to run (no tmpfs directory),
// or nil. It creates nothing. The answer can change before the
// next NewWorkspace, which checks again.
func Check() error {
	return checkRAMBacked(baseDir())
}

func newWorkspaceIn(base string) (*Workspace, error) {
	if err := checkRAMBacked(base); err != nil {
		return nil, fmt.Errorf("refusing to create the phantom workspace: %w", err)
	}
	live.Lock()
	defer live.Unlock()
	if live.closed {
		return nil, errors.New("PQPG is exiting")
	}
	sweep(base)
	// MkdirTemp picks a random name, creates the directory exclusively
	// (so a directory planted in the shared /dev/shm is never reused) and
	// gives it mode 0700.
	dir, err := os.MkdirTemp(base, prefix+"*")
	if err != nil {
		return nil, fmt.Errorf("failed to create phantom RAM directory: %w", err)
	}
	w := &Workspace{MountPoint: dir}
	if w.lock, err = lockDir(dir); err != nil {
		_ = os.Remove(dir)
		return nil, fmt.Errorf("failed to lock phantom RAM directory: %w", err)
	}
	live.dirs[dir] = w
	return w, nil
}

// Destroy overwrites every regular file in the workspace with zeros and
// removes the workspace. Files are opened through an os.Root, so a symlink
// placed in the workspace cannot redirect the overwrite outside it. Errors
// are ignored: it runs on the way out.
func (w *Workspace) Destroy() {
	w.destroyFiles()
	live.Lock()
	delete(live.dirs, w.MountPoint)
	live.Unlock()
	if w.lock != nil {
		_ = w.lock.Close()
	}
}

// sweep destroys workspaces in base that a PQPG process of this user left
// behind because it was killed or crashed. A workspace in use is locked by
// its process; the lock ends with the process.
func sweep(base string) {
	entries, err := os.ReadDir(base)
	if err != nil {
		return
	}
	for _, e := range entries {
		dir := filepath.Join(base, e.Name())
		info, err := e.Info()
		if !strings.HasPrefix(e.Name(), prefix) || err != nil || time.Since(info.ModTime()) < staleAfter || !privateDir(dir) {
			continue
		}
		lock, err := lockDir(dir)
		if err != nil {
			continue // in use
		}
		(&Workspace{MountPoint: dir}).destroyFiles()
		_ = lock.Close()
	}
}

func (w *Workspace) destroyFiles() {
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

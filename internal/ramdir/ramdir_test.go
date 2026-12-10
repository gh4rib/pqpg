package ramdir

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWorkspaceRefusesNonTmpfs(t *testing.T) {
	// /proc is procfs on Linux; elsewhere every directory is refused.
	base := "/proc"
	if runtime.GOOS != "linux" {
		base = t.TempDir()
	}
	if w, err := newWorkspaceIn(base); err == nil {
		w.Destroy()
		t.Fatalf("workspace created on %s", base)
	}
	if _, err := newWorkspaceIn(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("workspace created in a missing directory")
	}
}

func newTestWorkspace(t *testing.T) *Workspace {
	t.Helper()
	if err := checkRAMBacked(ramDiskBase); err != nil {
		t.Skipf("no tmpfs at %s: %v", ramDiskBase, err)
	}
	w, err := NewWorkspace()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.Destroy)
	return w
}

func TestWorkspaceCreateAndDestroy(t *testing.T) {
	w := newTestWorkspace(t)
	info, err := os.Stat(w.MountPoint)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0700 {
		t.Errorf("workspace mode %v, want 0700", info.Mode().Perm())
	}
	if err := os.MkdirAll(filepath.Join(w.MountPoint, "public"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"a", "public/public_key.asc"} {
		if err := os.WriteFile(filepath.Join(w.MountPoint, f), []byte("secret"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	w.Destroy()
	if _, err := os.Stat(w.MountPoint); !os.IsNotExist(err) {
		t.Fatalf("workspace still exists: %v", err)
	}

	w2 := newTestWorkspace(t)
	if w2.MountPoint == w.MountPoint {
		t.Error("two workspaces got the same directory")
	}
}

// TestDestroyDoesNotFollowSymlinks: a symlink in the workspace must not make
// Destroy overwrite a file outside it.
func TestDestroyDoesNotFollowSymlinks(t *testing.T) {
	w := newTestWorkspace(t)
	outside := filepath.Join(t.TempDir(), "keep.txt")
	if err := os.WriteFile(outside, []byte("keep me"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(w.MountPoint, "link")); err != nil {
		t.Fatal(err)
	}
	w.Destroy()
	if b, _ := os.ReadFile(outside); string(b) != "keep me" {
		t.Errorf("file outside the workspace changed: %q", b)
	}
}

func TestDestroyAll(t *testing.T) {
	if err := Check(); err != nil {
		t.Skip(err)
	}
	defer func() { live.closed = false }()
	w, err := NewWorkspace()
	if err != nil {
		t.Fatal(err)
	}
	DestroyAll()
	if _, err := os.Stat(w.MountPoint); !os.IsNotExist(err) {
		t.Fatalf("workspace still there: %v", err)
	}
	if _, err := NewWorkspace(); err == nil {
		t.Fatal("a workspace was created after DestroyAll")
	}
}

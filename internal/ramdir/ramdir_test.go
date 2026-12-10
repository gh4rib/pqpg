package ramdir

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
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
	if err := Check(); err != nil {
		t.Skipf("no tmpfs: %v", err)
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

// TestBaseDir: the runtime directory is used only if it is this user's alone
// and in RAM.
func TestBaseDir(t *testing.T) {
	ws := newTestWorkspace(t)
	t.Setenv("XDG_RUNTIME_DIR", ws.MountPoint)
	if got := baseDir(); got != ws.MountPoint {
		t.Errorf("private tmpfs directory not used: %s", got)
	}
	inner, err := NewWorkspace()
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(inner.MountPoint) != ws.MountPoint {
		t.Errorf("workspace at %s", inner.MountPoint)
	}
	inner.Destroy()

	link := filepath.Join(ws.MountPoint, "link")
	open := filepath.Join(ws.MountPoint, "open")
	target := filepath.Join(ws.MountPoint, "target")
	for _, d := range []string{open, target} {
		if err := os.Mkdir(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(open, 0755); err != nil { // #nosec G302 -- the test needs an open directory
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"", "relative", "/nonexistent-pqpg", "/proc", link, open} {
		t.Setenv("XDG_RUNTIME_DIR", d)
		if got := baseDir(); got != ramDiskBase {
			t.Errorf("XDG_RUNTIME_DIR=%q: workspaces go to %s", d, got)
		}
	}
}

// TestSweep: workspaces of dead processes are destroyed; workspaces in use,
// new ones and other directories are kept.
func TestSweep(t *testing.T) {
	base := newTestWorkspace(t).MountPoint
	mk := func(name string, age time.Duration) string {
		d := filepath.Join(base, name)
		if err := os.Mkdir(d, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "key"), []byte("secret"), 0600); err != nil {
			t.Fatal(err)
		}
		then := time.Now().Add(-age)
		if err := os.Chtimes(d, then, then); err != nil {
			t.Fatal(err)
		}
		return d
	}
	dead := mk(prefix+"dead", time.Hour)
	fresh := mk(prefix+"fresh", 0)
	other := mk("other", time.Hour)
	inUse, err := newWorkspaceIn(base)
	if err != nil {
		t.Fatal(err)
	}
	defer inUse.Destroy()
	then := time.Now().Add(-time.Hour)
	if err := os.Chtimes(inUse.MountPoint, then, then); err != nil {
		t.Fatal(err)
	}
	sweep(base)
	if _, err := os.Stat(dead); !os.IsNotExist(err) {
		t.Errorf("a dead process's workspace was kept: %v", err)
	}
	for _, d := range []string{fresh, other, inUse.MountPoint} {
		if _, err := os.Stat(d); err != nil {
			t.Errorf("%s was removed: %v", d, err)
		}
	}
}

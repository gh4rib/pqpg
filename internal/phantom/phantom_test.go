package phantom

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

func TestUnlockAndLockRoundTrip(t *testing.T) {
	w := newTestWorkspace(t)
	priv := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(priv, 0700); err != nil {
		t.Fatal(err)
	}
	if err := UnlockVaultToRAM(priv, w.MountPoint); err == nil {
		t.Fatal("unlocked an empty folder")
	}
	files := map[string]string{
		filepath.Join(priv, "private_key.asc"): "key",
		filepath.Join(priv, "public_key.asc"):  "public key",
		filepath.Join(priv, "sessions.db"):     "db-v1",
	}
	for p, c := range files {
		if err := os.WriteFile(p, []byte(c), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := UnlockVaultToRAM(priv, w.MountPoint); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"private_key.asc", "public_key.asc", "sessions.db"} {
		info, err := os.Stat(filepath.Join(w.MountPoint, f))
		if err != nil {
			t.Fatalf("%s not copied: %v", f, err)
		}
		if info.Mode().Perm() != 0600 {
			t.Errorf("%s has mode %v, want 0600", f, info.Mode().Perm())
		}
	}

	// Changes to the key in the workspace are never copied back.
	if err := os.WriteFile(filepath.Join(w.MountPoint, "sessions.db"), []byte("db-v2"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(w.MountPoint, "private_key.asc"), []byte("old key"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := LockRAMToVault(w.MountPoint, priv); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(priv, "sessions.db")); string(b) != "db-v2" {
		t.Errorf("sessions.db = %q, want db-v2", b)
	}
	if b, _ := os.ReadFile(filepath.Join(priv, "private_key.asc")); string(b) != "key" {
		t.Errorf("private_key.asc was overwritten: %q", b)
	}
	if entries, _ := os.ReadDir(priv); len(entries) != len(files) {
		t.Errorf("temporary files left in the key folder: %d entries", len(entries))
	}

	// A write failure is reported, not ignored.
	if err := os.Chmod(priv, 0500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(priv, 0700)
	if os.Geteuid() != 0 {
		if err := LockRAMToVault(w.MountPoint, priv); err == nil {
			t.Error("LockRAMToVault into a read-only folder reported success")
		}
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

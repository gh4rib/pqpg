package phantom

import (
	"os"
	"path/filepath"
	"testing"
)

func newTestWorkspace(t *testing.T) *Workspace {
	t.Helper()
	if err := Check(); err != nil {
		t.Skip(err)
	}
	w, err := NewWorkspace()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.Destroy)
	return w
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

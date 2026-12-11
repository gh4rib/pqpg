package identity

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDefaultStateDir(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", "/state")
	if d, err := DefaultStateDir(); err != nil || d != "/state/pqpg" {
		t.Errorf("%q, %v", d, err)
	}
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("HOME", "/home/x")
	if d, err := DefaultStateDir(); err != nil || d != "/home/x/.local/state/pqpg" {
		t.Errorf("%q, %v", d, err)
	}
	t.Setenv("HOME", "")
	if _, err := DefaultStateDir(); err == nil {
		t.Error("no home folder, no error")
	}
}

// readOnly makes dir read-only until the test ends.
func readOnly(t *testing.T, dir string) (restore func()) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root writes everywhere")
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	restore = func() { _ = os.Chmod(dir, 0o700) }
	t.Cleanup(restore)
	return restore
}

func TestWriteFileAtomicFailures(t *testing.T) {
	dir := t.TempDir()
	if err := WriteFileAtomic(filepath.Join(dir, "missing", "f"), nil, 0o600); err == nil {
		t.Error("wrote into a missing folder")
	}
	if err := SyncDir(filepath.Join(dir, "missing")); err == nil {
		t.Error("synced a missing folder")
	}
	// A folder cannot be replaced; the temporary file must go.
	if err := os.Mkdir(filepath.Join(dir, "f"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(filepath.Join(dir, "f"), []byte("x"), 0o600); err == nil {
		t.Error("replaced a folder")
	}
	if e, _ := os.ReadDir(dir); len(e) != 1 {
		t.Errorf("%d entries left, want 1", len(e))
	}
	if err := writeNewFile(filepath.Join(dir, "f"), nil, 0o600); !errors.Is(err, os.ErrExist) {
		t.Errorf("writeNewFile over something: %v", err)
	}
}

// TestUnsavableKeySignsNothing: when the advanced LMS key or the record of it
// cannot be saved, no signature comes out, and later ones skip the index.
func TestUnsavableKeySignsNothing(t *testing.T) {
	privDir, stateDir := newIdentity(t, "LMS_H5_W4", time.Time{}, 0)
	opts := SignOptions{StateDir: stateDir}
	first, prof, err := Sign(privDir, testPass, opts, []byte("1"))
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{privDir, stateDir} {
		before := snapshot(t, privDir, stateDir)
		restore := readOnly(t, dir)
		sig, _, err := Sign(privDir, testPass, opts, []byte("2"))
		restore()
		if err == nil || sig != nil || !strings.Contains(err.Error(), "signature discarded") {
			t.Errorf("%s read-only: signature %d octets, %v", filepath.Base(dir), len(sig), err)
		}
		if dir == privDir {
			sameFiles(t, before, snapshot(t, privDir, stateDir))
		}
	}
	msg := []byte("3")
	sig, _, err := Sign(privDir, testPass, opts, msg)
	if err != nil {
		t.Fatal(err)
	}
	if string(sig[:4]) == string(first[:4]) {
		t.Error("a one-time key signed twice")
	}
	if !verifies(t, prof, msg, sig) {
		t.Error("bad signature")
	}
}

// TestUnwritableFolder: what cannot be saved is an error.
func TestUnwritableFolder(t *testing.T) {
	privDir, stateDir := newIdentity(t, "ML-DSA-65", time.Time{}, 0)
	kr, err := LoadKeyring(privDir, testPass)
	if err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, privDir)
	restore := readOnly(t, privDir)
	if err := SaveKeyring(privDir, kr, testPass); err == nil {
		t.Error("SaveKeyring reported success")
	}
	if err := ChangePassphrase(privDir, stateDir, testPass, newPass); err == nil {
		t.Error("ChangePassphrase reported success")
	}
	if _, err := GenerateIdentity(newTestIdentity("x"), privDir, testPass); err == nil {
		t.Error("GenerateIdentity reported success")
	}
	restore()
	after := snapshot(t, privDir)
	sameFiles(t, before, after)

	bad := *kr
	bad.Profile.AEADSuite = "none"
	if err := SaveKeyring(privDir, &bad, testPass); err == nil {
		t.Error("saved with an unknown AEAD")
	}
	if _, err := LoadKeyring(t.TempDir(), testPass); err == nil {
		t.Error("loaded from an empty folder")
	}
}

func TestInvalidContactsErrorText(t *testing.T) {
	e := &InvalidContactsError{Unreadable: 2, Forged: []string{"a", "b"}}
	for _, want := range []string{"2 unreadable", "2 keys that do not verify", "a, b"} {
		if !strings.Contains(e.Error(), want) {
			t.Errorf("%q lacks %q", e, want)
		}
	}
}

func TestSessionStoreRefusals(t *testing.T) {
	dir := t.TempDir()
	if _, err := OpenSessionStore(filepath.Join(dir, "missing"), testMasterKey()); err == nil {
		t.Error("opened in a missing folder")
	}
	if _, err := UpgradeSessionStore(filepath.Join(dir, "missing"), testMasterKey()); err == nil {
		t.Error("upgraded in a missing folder")
	}
	legacyStore(t, dir).Close()
	if _, err := UpgradeSessionStore(dir, nil); err == nil {
		t.Error("upgraded with no key")
	}
	if _, err := OpenSessionStore(dir, testMasterKey()); !errors.Is(err, ErrLegacySessionStore) {
		t.Errorf("after a failed upgrade: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, sessionFile), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSessionStore(dir, testMasterKey()); err == nil {
		t.Error("opened garbage")
	}
	s, err := OpenSessionStore(t.TempDir(), testMasterKey())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.CheckMessage(nil) == nil || s.RecordMessage(nil) == nil {
		t.Error("an empty message ID was accepted")
	}
}

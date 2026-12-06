package identity

import (
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

const canaryPass = "canary-test-passphrase"

// writeLegacyCanary writes a canary the way versions before the random salt
// did: fixed salt, no salt header.
func writeLegacyCanary(t *testing.T, path string, data map[string]uint64) {
	t.Helper()
	gcm, err := canaryKey(canaryPass, legacyCanarySalt)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, _ := json.Marshal(data)
	nonce := make([]byte, gcm.NonceSize())
	armored := pem.EncodeToMemory(&pem.Block{Type: canaryPEMType, Bytes: gcm.Seal(nonce, nonce, plaintext, nil)})
	if err := os.WriteFile(path, armored, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestCanaryCheckAndCommit(t *testing.T) {
	paths := CanaryPaths(t.TempDir(), filepath.Join(t.TempDir(), "state"), "FP")
	if len(paths) != 2 {
		t.Fatalf("CanaryPaths = %v", paths)
	}

	if err := CheckCounter("FP", 0, canaryPass, paths); err != nil {
		t.Fatalf("fresh key without canary: %v", err)
	}
	if err := CheckCounter("FP", 3, canaryPass, paths); !errors.Is(err, ErrCanaryMissing) {
		t.Fatalf("used key without canary: %v, want ErrCanaryMissing", err)
	}

	if err := CommitCounter("FP", 5, canaryPass, paths); err != nil {
		t.Fatal(err)
	}
	for _, c := range []uint64{5, 6} {
		if err := CheckCounter("FP", c, canaryPass, paths); err != nil {
			t.Errorf("counter %d after commit 5: %v", c, err)
		}
	}
	if err := CheckCounter("FP", 4, canaryPass, paths); !errors.Is(err, ErrRollback) {
		t.Errorf("counter 4 after commit 5: %v, want ErrRollback", err)
	}
	if err := CommitCounter("FP", 4, canaryPass, paths); !errors.Is(err, ErrRollback) {
		t.Errorf("lowering the committed counter: %v, want ErrRollback", err)
	}
	if err := CheckCounter("OTHER", 0, canaryPass, paths); err != nil {
		t.Errorf("another key's fresh counter: %v", err)
	}
	if err := CheckCounter("FP", 5, "wrong passphrase", paths); err == nil {
		t.Error("canary opened with the wrong passphrase")
	}
}

// TestCanaryUsesHighestCopy restores the canary next to the key to an older
// version; the copy in the state directory must still win.
func TestCanaryUsesHighestCopy(t *testing.T) {
	paths := CanaryPaths(t.TempDir(), t.TempDir(), "FP")
	if err := CommitCounter("FP", 2, canaryPass, paths); err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(paths[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := CommitCounter("FP", 7, canaryPass, paths); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths[0], old, 0600); err != nil {
		t.Fatal(err)
	}
	if err := CheckCounter("FP", 2, canaryPass, paths); !errors.Is(err, ErrRollback) {
		t.Fatalf("restored key-folder canary: %v, want ErrRollback", err)
	}
	if err := CheckCounter("FP", 7, canaryPass, paths); err != nil {
		t.Fatal(err)
	}
}

func TestCanaryReadsLegacyFormat(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, canaryFileName)
	writeLegacyCanary(t, path, map[string]uint64{"FP": 9})
	paths := []string{path}
	if err := CheckCounter("FP", 8, canaryPass, paths); !errors.Is(err, ErrRollback) {
		t.Fatalf("legacy canary: %v, want ErrRollback", err)
	}
	if err := CommitCounter("FP", 10, canaryPass, paths); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if block, _ := pem.Decode(b); block == nil || block.Headers[canarySaltField] == "" {
		t.Fatal("rewritten canary has no random salt")
	}
}

func TestCanaryCorruptionIsAnError(t *testing.T) {
	cases := map[string][]byte{
		"not PEM":   []byte("garbage"),
		"wrong PEM": pem.EncodeToMemory(&pem.Block{Type: "SOMETHING ELSE", Bytes: []byte{1, 2, 3}}),
		"bad salt":  pem.EncodeToMemory(&pem.Block{Type: canaryPEMType, Headers: map[string]string{canarySaltField: "zz"}, Bytes: make([]byte, 40)}),
		"truncated": pem.EncodeToMemory(&pem.Block{Type: canaryPEMType, Headers: map[string]string{canarySaltField: "00"}, Bytes: []byte{1}}),
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), canaryFileName)
			if err := os.WriteFile(path, content, 0600); err != nil {
				t.Fatal(err)
			}
			if err := CheckCounter("FP", 0, canaryPass, []string{path}); err == nil {
				t.Error("CheckCounter accepted a corrupt canary")
			}
			if err := CommitCounter("FP", 1, canaryPass, []string{path}); err == nil {
				t.Error("CommitCounter overwrote a corrupt canary")
			}
		})
	}
}

func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f")
	for _, content := range []string{"one", "two, longer"} {
		if err := writeFileAtomic(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(path)
		if err != nil || string(got) != content {
			t.Fatalf("content %q, err %v", got, err)
		}
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0600 {
		t.Errorf("mode %v, want 0600", info.Mode().Perm())
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("temporary files left behind: %d entries", len(entries))
	}
}

func TestLockIdentityIsExclusive(t *testing.T) {
	dir := t.TempDir()
	unlock, err := LockIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LockIdentity(dir); !errors.Is(err, ErrIdentityLocked) {
		t.Fatalf("second lock: %v, want ErrIdentityLocked", err)
	}
	unlock()
	unlock2, err := LockIdentity(dir)
	if err != nil {
		t.Fatalf("lock after unlock: %v", err)
	}
	unlock2()
}

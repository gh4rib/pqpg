package identity

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gh4rib/pqpg/internal/pqkey"
)

const newPass = "another passphrase"

// snapshot reads every file of the folders.
func snapshot(t *testing.T, dirs ...string) map[string]string {
	t.Helper()
	files := map[string]string{}
	for _, d := range dirs {
		entries, err := os.ReadDir(d)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if e.Name() == lockFileName {
				continue
			}
			b, err := os.ReadFile(filepath.Join(d, e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			files[filepath.Join(d, e.Name())] = string(b)
		}
	}
	return files
}

func sameFiles(t *testing.T, want, got map[string]string) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("%d files, want %d", len(got), len(want))
	}
	for f, b := range want {
		if got[f] != b {
			t.Errorf("%s changed", f)
		}
	}
}

func TestChangePassphrase(t *testing.T) {
	for _, dsa := range []string{"ML-DSA-65", "LMS_H5_W4"} {
		t.Run(dsa, func(t *testing.T) {
			privDir, stateDir := newIdentity(t, dsa, time.Time{}, 0)
			opts := SignOptions{StateDir: stateDir}
			if _, _, err := Sign(privDir, testPass, opts, []byte("1")); err != nil {
				t.Fatal(err)
			}
			before, err := LoadKeyring(privDir, testPass)
			if err != nil {
				t.Fatal(err)
			}

			// What is refused changes nothing.
			was := snapshot(t, privDir, stateDir)
			if err := ChangePassphrase(privDir, stateDir, "wrong", newPass); !errors.Is(err, pqkey.ErrWrongPassphrase) {
				t.Errorf("wrong passphrase: %v", err)
			}
			if err := ChangePassphrase(privDir, stateDir, testPass, ""); !errors.Is(err, ErrEmptyPassphrase) {
				t.Errorf("empty passphrase: %v", err)
			}
			unlock, err := LockIdentity(privDir)
			if err != nil {
				t.Fatal(err)
			}
			if err := ChangePassphrase(privDir, stateDir, testPass, newPass); !errors.Is(err, ErrIdentityLocked) {
				t.Errorf("locked identity: %v", err)
			}
			unlock()
			sameFiles(t, was, snapshot(t, privDir, stateDir))

			if err := ChangePassphrase(privDir, stateDir, testPass, newPass); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadKeyring(privDir, testPass); !errors.Is(err, pqkey.ErrWrongPassphrase) {
				t.Errorf("the old passphrase: %v", err)
			}
			after, err := LoadKeyring(privDir, newPass)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before.DSAPrivKey, after.DSAPrivKey) || !bytes.Equal(before.KEMPrivKey, after.KEMPrivKey) ||
				before.Profile.Fingerprint != after.Profile.Fingerprint {
				t.Error("the key changed")
			}
			msg := []byte("2")
			sig, prof, err := Sign(privDir, newPass, opts, msg)
			if err != nil {
				t.Fatal(err)
			}
			if !verifies(t, prof, msg, sig) {
				t.Error("bad signature")
			}
		})
	}
}

// TestChangePassphraseInterrupted: wherever a change stops, running it again
// finishes it, and the anti-rollback record is never lost.
func TestChangePassphraseInterrupted(t *testing.T) {
	privDir, stateDir := newIdentity(t, "LMS_H5_W4", time.Time{}, 0)
	opts := SignOptions{StateDir: stateDir}
	oldKey, err := os.ReadFile(filepath.Join(privDir, PrivateKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Sign(privDir, testPass, opts, []byte("1")); err != nil {
		t.Fatal(err)
	}
	prof, err := LoadProfile(privDir)
	if err != nil {
		t.Fatal(err)
	}
	paths := CanaryPaths(privDir, stateDir, prof.Fingerprint)
	start := snapshot(t, privDir, stateDir)
	for done := 0; done <= len(paths); done++ {
		for f, b := range start {
			if err := os.WriteFile(f, []byte(b), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		// The change stopped after done canaries.
		for _, p := range paths[:done] {
			data, err := readCanary(p, testPass)
			if err != nil {
				t.Fatal(err)
			}
			if err := writeCanary(p, newPass, data); err != nil {
				t.Fatal(err)
			}
		}
		if done > 0 {
			if _, _, err := Sign(privDir, testPass, opts, []byte("x")); err == nil {
				t.Fatalf("%d canaries done: signed without its record", done)
			}
		}
		if err := ChangePassphrase(privDir, stateDir, testPass, newPass); err != nil {
			t.Fatalf("%d canaries done: %v", done, err)
		}
		if _, _, err := Sign(privDir, newPass, opts, []byte("2")); err != nil {
			t.Fatalf("%d canaries done: sign: %v", done, err)
		}
	}

	// The record still catches an old copy of the key.
	if err := os.WriteFile(filepath.Join(privDir, PrivateKeyFile), oldKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ChangePassphrase(privDir, stateDir, testPass, newPass); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Sign(privDir, newPass, opts, []byte("3")); !errors.Is(err, ErrRollback) {
		t.Errorf("old copy of the key: %v", err)
	}

	// A canary that opens with neither passphrase stops the change.
	if err := writeCanary(paths[1], "a third one", map[string]uint64{prof.Fingerprint: 9}); err != nil {
		t.Fatal(err)
	}
	was := snapshot(t, privDir, stateDir)
	if err := ChangePassphrase(privDir, stateDir, newPass, "fourth"); err == nil {
		t.Error("an unreadable canary was ignored")
	}
	sameFiles(t, was, snapshot(t, privDir, stateDir))
}

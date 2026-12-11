package app

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/gh4rib/pqpg/internal/identity"
	openpgp_pqc "github.com/gh4rib/pqpg/internal/openpgp-pqc"
	"github.com/gh4rib/pqpg/internal/pqkey"
)

// together runs all updates at the same time.
func together(t *testing.T, updates ...func() error) {
	t.Helper()
	var wg sync.WaitGroup
	for i, f := range updates {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := f(); err != nil {
				t.Errorf("update %d: %v", i, err)
			}
		}()
	}
	wg.Wait()
}

// refusedWhileLocked checks that no update touches the key files in dir
// while another process holds the lock in lockDir.
func refusedWhileLocked(t *testing.T, lockDir string, files []string, updates map[string]func() error) {
	t.Helper()
	saved := lockWait
	lockWait = 0
	defer func() { lockWait = saved }()
	unlock, err := identity.LockIdentity(lockDir)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	var before [][]byte
	for _, f := range files {
		before = append(before, mustRead(t, f))
	}
	for name, f := range updates {
		if err := f(); !errors.Is(err, identity.ErrIdentityLocked) {
			t.Errorf("%s: %v, want ErrIdentityLocked", name, err)
		}
	}
	for i, f := range files {
		if !bytes.Equal(mustRead(t, f), before[i]) {
			t.Errorf("%s changed", f)
		}
	}
}

// TestConcurrentKeyUpdates: changes made to an identity's key at the same
// moment all last, in both copies of the key.
func TestConcurrentKeyUpdates(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	alice := generateIn(t, dir, "Alice")
	priv, pub := filepath.Join(alice, "private"), filepath.Join(alice, "public")
	cert := filepath.Join(priv, identity.RevocationFile)
	files := []string{filepath.Join(priv, identity.PublicKeyFile), filepath.Join(pub, identity.PublicKeyFile)}

	revoke := func(text string) func() error {
		return func() error {
			_, err := RevokeIdentity(alice, testPass, pqkey.ReasonSuperseded, text, false)
			return err
		}
	}
	apply := func(path string) func() error {
		return func() error { _, _, err := ApplyRevocation(path, cert); return err }
	}
	refusedWhileLocked(t, priv, files, map[string]func() error{
		"revoke": revoke("x"), "apply to the folder": apply(alice), "apply to a copy": apply(pub),
		"apply to a file": apply(files[1]),
		"expiry":          func() error { _, _, err := SetIdentityExpiry(alice, testPass, time.Hour, false); return err },
	})

	together(t, revoke("one"), revoke("two"), revoke("three"), apply(alice), apply(files[1]))
	for _, d := range []string{priv, pub} {
		p, err := identity.LoadProfile(d)
		if err != nil {
			t.Fatal(err)
		}
		if n := len(p.Info.Revocations); n != 4 {
			t.Errorf("%s has %d revocations, want 4", d, n)
		}
	}
}

// TestKeyUpdateKeepsPublicRevocation: a certificate applied to the public
// folder's copy alone is not undone by a later change of the key.
func TestKeyUpdateKeepsPublicRevocation(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	alice, bob := generateIn(t, dir, "Alice"), generateIn(t, dir, "Bob")
	pub := filepath.Join(alice, "public")
	if _, _, err := ApplyRevocation(pub, filepath.Join(alice, "private", identity.RevocationFile)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := SetIdentityExpiry(alice, testPass, time.Hour, false); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{pub, filepath.Join(alice, "private")} {
		if p, err := identity.LoadProfile(d); err != nil || !p.Info.RevokedNow() {
			t.Errorf("%s: the revocation is gone (%v)", d, err)
		}
	}

	// Another key in the public folder is not overwritten.
	other := mustRead(t, filepath.Join(bob, "public", identity.PublicKeyFile))
	file := filepath.Join(pub, identity.PublicKeyFile)
	if err := os.WriteFile(file, other, 0o644); err != nil {
		t.Fatal(err)
	}
	if u, err := RevokeIdentity(alice, testPass, pqkey.ReasonRetired, "", false); err == nil || len(u.Updated) != 0 {
		t.Errorf("revoked although the copies are different keys: %+v, %v", u, err)
	}
	if !bytes.Equal(mustRead(t, file), other) {
		t.Error("the other key was overwritten")
	}
}

// TestConcurrentPGPKeyUpdates is the same for an OpenPGP key folder.
func TestConcurrentPGPKeyUpdates(t *testing.T) {
	t.Chdir(t.TempDir())
	e := openpgp_pqc.NewEngine()
	alice, bob := newPGPKey(t, e, "Alice", 0), newPGPKey(t, e, "Bob", 0)
	files := []string{alice.PublicPath, alice.PrivatePath}
	revoke := func() error {
		_, err := PGPRevoke(e, alice.Dir, testPass, openpgp_pqc.ReasonSuperseded, "x")
		return err
	}
	apply := func() error { _, err := PGPApplyRevocation(alice.PublicPath, alice.RevocationPath); return err }
	certify := func() error {
		_, err := PGPCertify(e, alice.PublicPath, "", bob.PrivatePath, testPass)
		return err
	}
	refusedWhileLocked(t, alice.Dir, files, map[string]func() error{
		"revoke": revoke, "apply to a file": apply, "certify": certify,
		"apply to the folder": func() error { _, err := PGPApplyRevocation(alice.Dir, alice.RevocationPath); return err },
		"expiry":              func() error { _, _, err := PGPSetExpiry(e, alice.Dir, testPass, time.Hour); return err },
	})

	together(t, revoke, apply)
	if n := len(pgpInfo(t, alice.PublicPath).Revocations); n != 2 {
		t.Errorf("public key has %d revocations, want 2", n)
	}
	if n := len(pgpInfo(t, alice.PrivatePath).Revocations); n != 1 {
		t.Errorf("private key has %d revocations, want 1", n)
	}
}

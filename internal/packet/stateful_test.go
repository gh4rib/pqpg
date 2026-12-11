package packet

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/gh4rib/pqpg/internal/identity"
	"github.com/gh4rib/pqpg/internal/pqkey"
)

// statefulSuites are small, fast parameter sets of both stateful schemes.
var statefulSuites = []string{"LMS_H5_W4", "XMSSMT-SHA2_20/4_256"}

type statefulID struct {
	privDir, pubDir, stateDir string
	suite                     string
}

func newStatefulID(t *testing.T, suite string) *statefulID {
	t.Helper()
	dir, stateDir := t.TempDir(), t.TempDir()
	_, err := identity.GenerateIdentity(identity.NewIdentity{
		Name: "signer", Email: "signer@example.invalid", KEMSuite: "ML-KEM-768", DSASuite: suite,
		AEADSuite: "AES-256-GCM", XOFSuite: "SHAKE256", StateDir: stateDir,
	}, dir, testPassphrase)
	if err != nil {
		t.Fatalf("GenerateIdentity(%s): %v", suite, err)
	}
	return &statefulID{
		privDir:  filepath.Join(dir, "keys_signer", "private"),
		pubDir:   filepath.Join(dir, "keys_signer", "public"),
		stateDir: stateDir,
		suite:    suite,
	}
}

func (id *statefulID) opts() StatefulSignOptions {
	return StatefulSignOptions{StateDir: id.stateDir}
}

func (id *statefulID) sign(t *testing.T, msg []byte, opts StatefulSignOptions) (string, error) {
	t.Helper()
	return SignStatefulDetached(bytes.NewReader(msg), id.privDir, testPassphrase, opts)
}

func (id *statefulID) mustSign(t *testing.T, msg []byte) string {
	t.Helper()
	sig, err := id.sign(t, msg, id.opts())
	if err != nil {
		t.Fatalf("SignStatefulDetached: %v", err)
	}
	return sig
}

// diskCounter reads the signature counter of the key stored in privDir.
func (id *statefulID) diskCounter(t *testing.T) uint64 {
	t.Helper()
	kr, err := identity.LoadKeyring(id.privDir, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	sdsa, err := crypto.NewRegistry().GetStatefulDSA(kr.Profile.DSASuite)
	if err != nil {
		t.Fatal(err)
	}
	c, err := sdsa.ExtractCounter(kr.DSAPrivKey)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (id *statefulID) canaries(t *testing.T) []string {
	t.Helper()
	prof, err := identity.LoadProfile(id.pubDir)
	if err != nil {
		t.Fatal(err)
	}
	return identity.CanaryPaths(id.privDir, id.stateDir, prof.Fingerprint)
}

func (id *statefulID) verify(t *testing.T, msg []byte, sig string) error {
	t.Helper()
	prof, err := identity.LoadProfile(id.pubDir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = VerifyDetached(bytes.NewReader(msg), []byte(sig), prof)
	return err
}

func copyDir(t *testing.T, src, dst string) {
	t.Helper()
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dst, 0700); err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, e.Name()), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func forEachStatefulSuite(t *testing.T, f func(t *testing.T, id *statefulID)) {
	for i, suite := range statefulSuites {
		if testing.Short() && i > 0 {
			break // -short: LMS only; every signature costs several Argon2 runs
		}
		t.Run(suite, func(t *testing.T) { f(t, newStatefulID(t, suite)) })
	}
}

// TestStatefulSignAdvancesDurably checks that each signature verifies, uses
// a new index, and leaves the advanced key and both canaries on disk.
func TestStatefulSignAdvancesDurably(t *testing.T) {
	forEachStatefulSuite(t, func(t *testing.T, id *statefulID) {
		msgs := [][]byte{[]byte("release 1.0"), []byte("release 1.1"), []byte("release 1.2")}
		// The key's self-signatures spent the first indices.
		start := id.diskCounter(t)
		if start == 0 {
			t.Fatal("generation left the counter at 0")
		}
		for i, msg := range msgs {
			sig := id.mustSign(t, msg)
			if err := id.verify(t, msg, sig); err != nil {
				t.Fatalf("signature %d does not verify: %v", i, err)
			}
			if err := id.verify(t, []byte("other"), sig); err == nil {
				t.Fatalf("signature %d verified a different message", i)
			}
			if got := id.diskCounter(t); got != start+uint64(i+1) {
				t.Fatalf("after %d signatures the key on disk has counter %d", i+1, got)
			}
		}
		for _, p := range id.canaries(t) {
			if _, err := os.Stat(p); err != nil {
				t.Errorf("canary not written: %v", err)
			}
		}
		leftovers, _ := filepath.Glob(filepath.Join(id.privDir, ".*tmp-*"))
		if len(leftovers) != 0 {
			t.Errorf("temporary files left behind: %v", leftovers)
		}
	})
}

// TestStatefulRejectsRestoredBackup restores the whole key folder (key and
// its canary) from before a signature. The canary in the state directory
// still records the later counter, so signing must refuse.
func TestStatefulRejectsRestoredBackup(t *testing.T) {
	forEachStatefulSuite(t, func(t *testing.T, id *statefulID) {
		id.mustSign(t, []byte("first"))
		backup := t.TempDir()
		copyDir(t, id.privDir, backup)
		id.mustSign(t, []byte("second"))
		before := id.diskCounter(t)

		if err := os.RemoveAll(id.privDir); err != nil {
			t.Fatal(err)
		}
		copyDir(t, backup, id.privDir)

		sig, err := id.sign(t, []byte("third"), id.opts())
		if !errors.Is(err, identity.ErrRollback) || sig != "" {
			t.Fatalf("signing with a restored key: sig=%d bytes, err=%v; want ErrRollback", len(sig), err)
		}
		if got := id.diskCounter(t); got != before-1 {
			t.Fatalf("refused signing changed the restored key (counter %d)", got)
		}
	})
}

func TestStatefulMissingCanary(t *testing.T) {
	forEachStatefulSuite(t, func(t *testing.T, id *statefulID) {
		id.mustSign(t, []byte("first"))
		for _, p := range id.canaries(t) {
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
		}
		sig, err := id.sign(t, []byte("second"), id.opts())
		if !errors.Is(err, identity.ErrCanaryMissing) || sig != "" {
			t.Fatalf("no canary: sig=%d bytes, err=%v; want ErrCanaryMissing", len(sig), err)
		}

		opts := id.opts()
		opts.AcceptMissingCanary = true
		sig, err = id.sign(t, []byte("second"), opts)
		if err != nil {
			t.Fatalf("with AcceptMissingCanary: %v", err)
		}
		if err := id.verify(t, []byte("second"), sig); err != nil {
			t.Fatal(err)
		}
		// The baseline is recorded again, so the next signature needs no override.
		id.mustSign(t, []byte("third"))
	})
}

func TestStatefulCorruptCanaryStopsSigning(t *testing.T) {
	forEachStatefulSuite(t, func(t *testing.T, id *statefulID) {
		id.mustSign(t, []byte("first"))
		before := id.diskCounter(t)
		for i, p := range id.canaries(t) {
			t.Run([]string{"key folder", "state dir"}[i], func(t *testing.T) {
				orig, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				defer os.WriteFile(p, orig, 0600)
				if err := os.WriteFile(p, []byte("not a canary"), 0600); err != nil {
					t.Fatal(err)
				}
				if sig, err := id.sign(t, []byte("x"), id.opts()); err == nil || sig != "" {
					t.Fatalf("corrupt canary: sig=%d bytes, err=%v", len(sig), err)
				}
				if id.diskCounter(t) != before {
					t.Fatal("key advanced although signing was refused")
				}
			})
		}
	})
}

func TestStatefulIdentityLock(t *testing.T) {
	id := newStatefulID(t, statefulSuites[0])
	unlock, err := identity.LockIdentity(id.privDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := id.sign(t, []byte("x"), id.opts()); !errors.Is(err, identity.ErrIdentityLocked) {
		t.Fatalf("signing while another holder has the lock: %v", err)
	}
	unlock()
	id.mustSign(t, []byte("x"))
}

// TestStatefulFailedCommitReleasesNothing makes the canary commit fail after
// the key has advanced: no signature may be returned, and the next signature
// must use a new index rather than the discarded one.
func TestStatefulFailedCommitReleasesNothing(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	id := newStatefulID(t, statefulSuites[0])
	id.mustSign(t, []byte("first"))
	first := id.diskCounter(t)
	if err := os.Chmod(id.stateDir, 0500); err != nil {
		t.Fatal(err)
	}
	sig, err := id.sign(t, []byte("second"), id.opts())
	if err := os.Chmod(id.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err == nil || sig != "" || !strings.Contains(err.Error(), "signature discarded") {
		t.Fatalf("failed commit: sig=%d bytes, err=%v", len(sig), err)
	}
	if got := id.diskCounter(t); got != first+1 {
		t.Fatalf("key on disk has counter %d, want %d (advanced before the commit)", got, first+1)
	}
	id.mustSign(t, []byte("third"))
	if got := id.diskCounter(t); got != first+2 {
		t.Fatalf("next signature: counter %d, want %d", got, first+2)
	}
}

func TestStatefulRejectsWrongPassphraseAndStatelessKeys(t *testing.T) {
	id := newStatefulID(t, statefulSuites[0])
	if _, err := SignStatefulDetached(bytes.NewReader([]byte("x")), id.privDir, "wrong", id.opts()); err == nil {
		t.Error("wrong passphrase accepted")
	}

	// alice uses ML-DSA; copy her so the lock file stays out of the shared folder.
	priv := t.TempDir()
	copyDir(t, filepath.Join(testIdentityDir(t, "alice"), "private"), priv)
	if _, err := SignStatefulDetached(bytes.NewReader([]byte("x")), priv, testPassphrase, StatefulSignOptions{}); err == nil {
		t.Error("a stateless identity signed through the stateful path")
	}
}

// TestStatefulVerifyHonoursRevocation: once the signer's key is revoked
// for compromise, its earlier signatures no longer verify; and a revoked key
// signs nothing more.
func TestStatefulVerifyHonoursRevocation(t *testing.T) {
	id := newStatefulID(t, statefulSuites[0])
	msg := []byte("release 2.0")
	sig := id.mustSign(t, msg)
	k, err := identity.Revoke(id.privDir, testPassphrase, id.opts(), pqkey.ReasonCompromised, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := identity.ProfileFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyDetached(bytes.NewReader(msg), []byte(sig), p); !errors.Is(err, pqkey.ErrRevoked) {
		t.Errorf("signature by a key revoked for compromise: %v", err)
	}
	armored, _ := p.Armored()
	if err := os.WriteFile(filepath.Join(id.privDir, identity.PublicKeyFile), armored, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := id.sign(t, msg, id.opts()); !errors.Is(err, pqkey.ErrRevoked) {
		t.Errorf("a revoked stateful key signed: %v", err)
	}
}

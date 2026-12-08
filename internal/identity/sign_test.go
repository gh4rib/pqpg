package identity

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/gh4rib/pqpg/internal/pqkey"
)

// newIdentity generates an identity with the given signature suite in a
// fresh folder and returns its private folder and state folder.
func newIdentity(t *testing.T, dsa string, created time.Time, lifetime time.Duration) (privDir, stateDir string) {
	t.Helper()
	dir, stateDir := t.TempDir(), t.TempDir()
	req := newTestIdentity("signer")
	req.DSASuite, req.StateDir, req.Now, req.Lifetime = dsa, stateDir, created, lifetime
	if _, err := GenerateIdentity(req, dir, testPass); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "keys_signer", "private"), stateDir
}

func verifies(t *testing.T, p *Profile, msg, sig []byte) bool {
	t.Helper()
	r := crypto.NewRegistry()
	if info, _ := crypto.PubKeyByName(p.DSASuite); info.Stateful {
		s, _ := r.GetStatefulDSA(p.DSASuite)
		return s.Verify(p.DSAPubKey, msg, sig)
	}
	d, _ := r.GetDSA(p.DSASuite)
	return d.Verify(p.DSAPubKey, msg, sig)
}

func TestSign(t *testing.T) {
	for _, dsa := range []string{"ML-DSA-65", "LMS_H5_W4"} {
		t.Run(dsa, func(t *testing.T) {
			privDir, stateDir := newIdentity(t, dsa, time.Time{}, 0)
			opts := SignOptions{StateDir: stateDir}
			sig, p, err := Sign(privDir, testPass, opts, []byte("message"))
			if err != nil {
				t.Fatal(err)
			}
			if !verifies(t, p, []byte("message"), sig) {
				t.Fatal("signature does not verify")
			}
			if _, _, err := Sign(privDir, "wrong", opts, []byte("m")); err == nil {
				t.Error("wrong passphrase accepted")
			}
		})
	}
}

func TestSignRefusesExpiredKey(t *testing.T) {
	privDir, stateDir := newIdentity(t, "ML-DSA-65", time.Now().Add(-48*time.Hour), 24*time.Hour)
	if _, _, err := Sign(privDir, testPass, SignOptions{StateDir: stateDir}, []byte("m")); !errors.Is(err, pqkey.ErrExpired) {
		t.Fatalf("expired key: %v", err)
	}
	// An expired key may still revoke itself.
	if _, err := Revoke(privDir, testPass, SignOptions{StateDir: stateDir}, pqkey.ReasonRetired, ""); err != nil {
		t.Fatalf("revoke an expired key: %v", err)
	}
}

func TestRevoke(t *testing.T) {
	for _, dsa := range []string{"ML-DSA-65", "LMS_H5_W4"} {
		t.Run(dsa, func(t *testing.T) {
			privDir, stateDir := newIdentity(t, dsa, time.Time{}, 0)
			opts := SignOptions{StateDir: stateDir}
			before, _ := os.ReadFile(filepath.Join(privDir, PublicKeyFile))
			if _, err := Revoke(privDir, "wrong", opts, pqkey.ReasonSuperseded, "x"); err == nil {
				t.Fatal("revoked with a wrong passphrase")
			}
			k, err := Revoke(privDir, testPass, opts, pqkey.ReasonSuperseded, "new key")
			if err != nil {
				t.Fatal(err)
			}
			p, err := ProfileFromKey(k)
			if err != nil {
				t.Fatal(err)
			}
			if r := p.Info.Revocations; len(r) != 1 || r[0].Reason != pqkey.ReasonSuperseded || r[0].Text != "new key" {
				t.Fatalf("revocations %+v", r)
			}
			// Revoke does not write the key; the caller does.
			if after, _ := os.ReadFile(filepath.Join(privDir, PublicKeyFile)); string(after) != string(before) {
				t.Error("Revoke wrote the public key")
			}

			// Once the revoked key is saved, it no longer signs.
			armored, _ := p.Armored()
			if err := os.WriteFile(filepath.Join(privDir, PublicKeyFile), armored, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, _, err := Sign(privDir, testPass, opts, []byte("m")); !errors.Is(err, pqkey.ErrRevoked) {
				t.Fatalf("revoked key signed: %v", err)
			}
		})
	}
}

// TestRevokeStatefulReservesIndex: the revocation of a stateful key spends
// a one-time index through reserve-then-sign.
func TestRevokeStatefulReservesIndex(t *testing.T) {
	privDir, stateDir := newIdentity(t, "LMS_H5_W4", time.Time{}, 0)
	counter := func() uint64 {
		kr, err := LoadKeyring(privDir, testPass)
		if err != nil {
			t.Fatal(err)
		}
		s, _ := crypto.NewRegistry().GetStatefulDSA(kr.Profile.DSASuite)
		c, err := s.ExtractCounter(kr.DSAPrivKey)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	start := counter()
	k, err := Revoke(privDir, testPass, SignOptions{StateDir: stateDir}, pqkey.ReasonRetired, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := counter(); got != start+1 {
		t.Fatalf("counter %d after revoking, want %d", got, start+1)
	}
	fp := k.Primary.Fingerprint().String()
	for _, path := range CanaryPaths(privDir, stateDir, fp) {
		if data, err := readCanary(path, testPass); err != nil || data[fp] != start+1 {
			t.Errorf("%s: %v, %v", path, data, err)
		}
	}
}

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
	if _, err := Revoke(privDir, testPass, SignOptions{StateDir: stateDir}, pqkey.ReasonRetired, "", nil); err != nil {
		t.Fatalf("revoke an expired key: %v", err)
	}
}

func TestRevoke(t *testing.T) {
	for _, dsa := range []string{"ML-DSA-65", "LMS_H5_W4"} {
		t.Run(dsa, func(t *testing.T) {
			privDir, stateDir := newIdentity(t, dsa, time.Time{}, 0)
			opts := SignOptions{StateDir: stateDir}
			before, _ := os.ReadFile(filepath.Join(privDir, PublicKeyFile))
			if _, err := Revoke(privDir, "wrong", opts, pqkey.ReasonSuperseded, "x", nil); err == nil {
				t.Fatal("revoked with a wrong passphrase")
			}
			k, err := Revoke(privDir, testPass, opts, pqkey.ReasonSuperseded, "new key", nil)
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
	k, err := Revoke(privDir, testPass, SignOptions{StateDir: stateDir}, pqkey.ReasonRetired, "", nil)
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

func TestSetExpiry(t *testing.T) {
	// An expired key is renewed, and then signs again.
	privDir, stateDir := newIdentity(t, "ML-DSA-65", time.Now().Add(-48*time.Hour), 24*time.Hour)
	opts := SignOptions{StateDir: stateDir}
	if _, _, err := SetExpiry(privDir, "wrong", opts, time.Hour, nil); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	k, expires, err := SetExpiry(privDir, testPass, opts, 365*24*time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := ProfileFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Info.Expires.Equal(expires) || time.Until(expires) < 364*24*time.Hour {
		t.Fatalf("expires %v, reported %v", p.Info.Expires, expires)
	}
	armored, _ := p.Armored()
	if err := os.WriteFile(filepath.Join(privDir, PublicKeyFile), armored, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Sign(privDir, testPass, opts, []byte("m")); err != nil {
		t.Fatalf("the renewed key does not sign: %v", err)
	}
	// Never expires.
	k, expires, err = SetExpiry(privDir, testPass, opts, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := ProfileFromKey(k); !p.Info.Expires.IsZero() || !expires.IsZero() {
		t.Errorf("expires %v", p.Info.Expires)
	}
	for _, bad := range []time.Duration{-time.Second, time.Millisecond, pqkey.MaxLifetime + time.Second} {
		if _, _, err := SetExpiry(privDir, testPass, opts, bad, nil); err == nil {
			t.Errorf("lifetime %v accepted", bad)
		}
	}

	// A revoked key stays revoked.
	rk, err := Revoke(privDir, testPass, opts, pqkey.ReasonRetired, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	rp, _ := ProfileFromKey(rk)
	armored, _ = rp.Armored()
	if err := os.WriteFile(filepath.Join(privDir, PublicKeyFile), armored, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := SetExpiry(privDir, testPass, opts, time.Hour, nil); !errors.Is(err, pqkey.ErrRevoked) {
		t.Errorf("revoked key: %v", err)
	}
}

// TestSetExpiryStatefulReservesIndex: a stateful key spends exactly one
// one-time index, reserved before the signature exists.
func TestSetExpiryStatefulReservesIndex(t *testing.T) {
	privDir, stateDir := newIdentity(t, "LMS_H5_W4", time.Time{}, 24*time.Hour)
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
	k, _, err := SetExpiry(privDir, testPass, SignOptions{StateDir: stateDir}, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := counter(); got != start+1 {
		t.Fatalf("counter %d, want %d", got, start+1)
	}
	fp := k.Primary.Fingerprint().String()
	for _, path := range CanaryPaths(privDir, stateDir, fp) {
		if data, err := readCanary(path, testPass); err != nil || data[fp] != start+1 {
			t.Errorf("%s: %v, %v", path, data, err)
		}
	}
}

// TestKeyUpdateHoldsLock: Revoke and SetExpiry hold the identity lock from
// reading the key until save returns, and report an error of save.
func TestKeyUpdateHoldsLock(t *testing.T) {
	privDir, stateDir := newIdentity(t, "ML-DSA-65", time.Now().Add(-time.Hour), 0)
	opts := SignOptions{StateDir: stateDir}
	boom := errors.New("boom")
	calls := 0
	save := func(*pqkey.Key) error {
		calls++
		if _, err := LockIdentity(privDir); !errors.Is(err, ErrIdentityLocked) {
			t.Errorf("save runs without the lock: %v", err)
		}
		return boom
	}
	if _, err := Revoke(privDir, testPass, opts, pqkey.ReasonRetired, "", save); !errors.Is(err, boom) {
		t.Errorf("Revoke: %v", err)
	}
	if _, _, err := SetExpiry(privDir, testPass, opts, time.Hour, save); !errors.Is(err, boom) {
		t.Errorf("SetExpiry: %v", err)
	}
	if calls != 2 {
		t.Errorf("save ran %d times, want 2", calls)
	}
	unlock, err := LockIdentity(privDir)
	if err != nil {
		t.Fatalf("the lock was not released: %v", err)
	}
	defer unlock()
	if _, err := Revoke(privDir, testPass, opts, pqkey.ReasonRetired, "", nil); !errors.Is(err, ErrIdentityLocked) {
		t.Errorf("Revoke of a locked identity: %v", err)
	}
	if _, _, err := SetExpiry(privDir, testPass, opts, time.Hour, nil); !errors.Is(err, ErrIdentityLocked) {
		t.Errorf("SetExpiry of a locked identity: %v", err)
	}
}

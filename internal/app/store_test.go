package app

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha3"
	"errors"
	"hash"
	"os"
	"path/filepath"
	"testing"

	"github.com/gh4rib/pqpg/internal/identity"
	"go.etcd.io/bbolt"
)

// TestMain keeps the tests' state out of the real state folder.
func TestMain(m *testing.M) {
	state, err := os.MkdirTemp("", "pqpg-test-state-*")
	if err != nil {
		panic(err)
	}
	if err := os.Setenv("XDG_STATE_HOME", state); err != nil {
		panic(err)
	}
	status := m.Run()
	_ = os.RemoveAll(state)
	os.Exit(status)
}

// zeroKeyDB writes the sessions.db that PQPG 2.1.0 wrote, holding prof.
func zeroKeyDB(t *testing.T, path string, prof *identity.Profile) {
	t.Helper()
	zero := make([]byte, 32)
	block, err := aes.NewCipher(zero)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(func() hash.Hash { return sha3.New256() }, zero)
	mac.Write([]byte("PQPG-Blind-Index-v1"))
	mac.Write([]byte(prof.Fingerprint))
	nonce := make([]byte, 12)
	_ = os.Remove(path)
	db, err := bbolt.Open(path, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Update(func(tx *bbolt.Tx) error {
		if _, err := tx.CreateBucket(identity.BucketReplayCache); err != nil {
			return err
		}
		b, err := tx.CreateBucket(identity.BucketAddressBook)
		if err != nil {
			return err
		}
		return b.Put(mac.Sum(nil), gcm.Seal(nonce, nonce, prof.Key.Encode(), nil))
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestSessionDatabase: sessions.db is under the identity's own key, one of
// PQPG 2.1.0 is converted once, and one planted later is refused.
func TestSessionDatabase(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	dir := t.TempDir()
	alice := filepath.Join(generateIn(t, dir, "Alice"), "private")
	bob, err := LoadProfile(filepath.Join(generateIn(t, dir, "Bob"), "public"))
	if err != nil {
		t.Fatal(err)
	}
	unlock := func(upgraded int) *Session {
		t.Helper()
		s, err := Unlock(alice, testPass)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		if s.UpgradedContacts != upgraded {
			t.Fatalf("UpgradedContacts = %d, want %d", s.UpgradedContacts, upgraded)
		}
		return s
	}
	db := filepath.Join(alice, "sessions.db")
	zeroKeyDB(t, db, bob)
	legacy, err := os.ReadFile(db)
	if err != nil {
		t.Fatal(err)
	}

	// The first unlock converts and saves it.
	if c, hidden, err := unlock(1).Contacts(); err != nil || hidden != nil || len(c) != 1 || c[0].Name != "Bob" {
		t.Fatalf("contacts: %+v, %v, %v", c, hidden, err)
	}
	saved, err := os.ReadFile(db)
	if err != nil || bytes.Equal(saved, legacy) {
		t.Fatalf("not saved: %v", err)
	}
	s := unlock(0)
	if c, _, err := s.Contacts(); err != nil || len(c) != 1 {
		t.Fatalf("contacts after the upgrade: %d, %v", len(c), err)
	}

	// Planting an unprotected one again changes nothing and is refused,
	// but the identity can still sign.
	if err := os.WriteFile(db, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	s = unlock(0)
	if _, _, err := s.Contacts(); !errors.Is(err, identity.ErrLegacySessionStore) {
		t.Fatalf("planted database: %v", err)
	}
	if _, _, err := s.ImportContactKey(bob); !errors.Is(err, identity.ErrLegacySessionStore) {
		t.Fatalf("import into a planted database: %v", err)
	}
	if now, _ := os.ReadFile(db); !bytes.Equal(now, legacy) {
		t.Error("the planted database was changed")
	}
	if _, err := s.SignStream(bytes.NewReader([]byte("x"))); err != nil {
		t.Error(err)
	}
}

package identity

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"go.etcd.io/bbolt"
)

func testMasterKey() []byte { return bytes.Repeat([]byte{0x42}, 32) }

// TestOpenSessionStoreDropsRatchetBucket checks that opening a database made
// by a version with the Double Ratchet removes the old ratchet state (which
// held ephemeral private keys) and keeps the address book and replay cache.
func TestOpenSessionStoreDropsRatchetBucket(t *testing.T) {
	dir := t.TempDir()

	s, err := OpenSessionStore(dir, testMasterKey())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ImportContact(testProfile(t, "erin")); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckAndCacheMessage([]byte("message-1")); err != nil {
		t.Fatal(err)
	}
	s.Close()

	// Add a ratchet bucket the way older versions stored session state.
	db, err := bbolt.Open(filepath.Join(dir, "sessions.db"), 0600, &bbolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	err = db.Update(func(tx *bbolt.Tx) error {
		b, err := tx.CreateBucket(legacyBucketRatchet)
		if err != nil {
			return err
		}
		return b.Put([]byte("blinded-contact"), []byte("sealed ratchet state"))
	})
	db.Close()
	if err != nil {
		t.Fatal(err)
	}

	s, err = OpenSessionStore(dir, testMasterKey())
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s.Close()

	err = s.db.View(func(tx *bbolt.Tx) error {
		if tx.Bucket(legacyBucketRatchet) != nil {
			t.Error("legacy ratchet bucket still present")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	contacts, err := s.ListContacts()
	if err != nil || len(contacts) != 1 || contacts[0].Name != "erin" {
		t.Fatalf("address book after reopen: %v, %+v", err, contacts)
	}
	if err := s.CheckAndCacheMessage([]byte("message-1")); err == nil {
		t.Error("replay cache lost a seen message ID")
	}
	if err := s.CheckAndCacheMessage([]byte("message-2")); err != nil {
		t.Errorf("new message ID rejected: %v", err)
	}
}

func TestSessionStoreWrongKeyCannotReadContacts(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenSessionStore(dir, testMasterKey())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ImportContact(testProfile(t, "frank")); err != nil {
		t.Fatal(err)
	}
	s.Close()

	s, err = OpenSessionStore(dir, bytes.Repeat([]byte{0x43}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	contacts, err := s.ListContacts()
	var invalid *InvalidContactsError
	if !errors.As(err, &invalid) || invalid.Unreadable != 1 {
		t.Fatalf("ListContacts error = %v, want one unreadable entry", err)
	}
	if len(contacts) != 0 {
		t.Fatalf("a different master key decrypted %d contacts", len(contacts))
	}
}

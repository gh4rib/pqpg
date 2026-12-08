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

// TestOpenSessionStoreDropsLegacyBuckets checks that opening a database made
// by an older version removes the Double Ratchet state (which held ephemeral
// private keys) and the v1 address book, and keeps the v2 address book and
// the replay cache.
func TestOpenSessionStoreDropsLegacyBuckets(t *testing.T) {
	dir := t.TempDir()

	s, err := OpenSessionStore(dir, testMasterKey())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ImportContact(testProfile(t, "erin")); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordMessage([]byte("message-1")); err != nil {
		t.Fatal(err)
	}
	s.Close()

	// Add the buckets older versions wrote.
	db, err := bbolt.Open(filepath.Join(dir, "sessions.db"), 0600, &bbolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	err = db.Update(func(tx *bbolt.Tx) error {
		for _, name := range legacyBuckets {
			b, err := tx.CreateBucket(name)
			if err != nil {
				return err
			}
			if err := b.Put([]byte("blinded-contact"), []byte("sealed old state")); err != nil {
				return err
			}
		}
		return nil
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
		for _, name := range legacyBuckets {
			if tx.Bucket(name) != nil {
				t.Errorf("legacy bucket %s still present", name)
			}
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
	if err := s.CheckMessage([]byte("message-1")); !errors.Is(err, ErrReplay) {
		t.Errorf("replay cache lost a seen message ID: %v", err)
	}
	if err := s.CheckMessage([]byte("message-2")); err != nil {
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

func TestReplayCacheCheckDoesNotRecord(t *testing.T) {
	s, err := OpenSessionStore(t.TempDir(), testMasterKey())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	id := []byte("message-1")
	for i := 0; i < 2; i++ {
		if err := s.CheckMessage(id); err != nil {
			t.Fatalf("CheckMessage %d: %v", i, err)
		}
	}
	if err := s.RecordMessage(id); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckMessage(id); !errors.Is(err, ErrReplay) {
		t.Errorf("CheckMessage after record: %v, want ErrReplay", err)
	}
	if err := s.RecordMessage(id); !errors.Is(err, ErrReplay) {
		t.Errorf("second RecordMessage: %v, want ErrReplay", err)
	}
	if err := s.CheckMessage(nil); err == nil {
		t.Error("empty message ID accepted")
	}
}

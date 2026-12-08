package identity

import (
	"bytes"
	"errors"
	"testing"
)

func testMasterKey() []byte { return bytes.Repeat([]byte{0x42}, 32) }

// TestSessionStoreReopen: the address book and the replay cache survive
// closing and reopening the store.
func TestSessionStoreReopen(t *testing.T) {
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

	s, err = OpenSessionStore(dir, testMasterKey())
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s.Close()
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

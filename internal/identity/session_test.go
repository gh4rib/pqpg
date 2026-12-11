package identity

import (
	"bytes"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/gh4rib/pqpg/internal/pqkey"
	"go.etcd.io/bbolt"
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
	if _, _, err := s.ImportContact(testProfile(t, "erin")); err != nil {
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
	if _, _, err := s.ImportContact(testProfile(t, "frank")); err != nil {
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

// revokedCopy generates an identity and returns its profile before and after
// a revocation with reason.
func revokedCopy(t *testing.T, reason pqkey.RevocationReason) (orig, revoked *Profile, privDir string) {
	t.Helper()
	privDir, stateDir := newIdentity(t, "ML-DSA-65", time.Now().Add(-time.Hour), 0)
	orig, err := LoadProfile(privDir)
	if err != nil {
		t.Fatal(err)
	}
	k, err := Revoke(privDir, testPass, SignOptions{StateDir: stateDir}, reason, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if revoked, err = ProfileFromKey(k); err != nil {
		t.Fatal(err)
	}
	return orig, revoked, privDir
}

func importContact(t *testing.T, s *SessionStore, p *Profile) (*Profile, int) {
	t.Helper()
	stored, added, err := s.ImportContact(p)
	if err != nil {
		t.Fatal(err)
	}
	return stored, added
}

func onlyContact(t *testing.T, s *SessionStore) Profile {
	t.Helper()
	contacts, err := s.ListContacts()
	if err != nil || len(contacts) != 1 {
		t.Fatalf("ListContacts: %v, %d contacts", err, len(contacts))
	}
	return contacts[0]
}

// TestImportContactKeepsRevocations: importing an older copy of a revoked
// key does not drop the revocation, and a newer copy adds it.
func TestImportContactKeepsRevocations(t *testing.T) {
	orig, revoked, _ := revokedCopy(t, pqkey.ReasonCompromised)

	t.Run("revoked then original", func(t *testing.T) {
		s, err := OpenSessionStore(t.TempDir(), testMasterKey())
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if _, n := importContact(t, s, revoked); n != 1 {
			t.Errorf("first import added %d revocations, want 1", n)
		}
		stored, n := importContact(t, s, orig)
		if n != 0 || !stored.Info.RevokedNow() {
			t.Fatalf("re-import of the unrevoked copy: added %d, revoked %v", n, stored.Info.RevokedNow())
		}
		if c := onlyContact(t, s); !c.Info.RevokedNow() {
			t.Fatal("the address book lost the revocation")
		}
	})

	t.Run("original then revoked", func(t *testing.T) {
		s, err := OpenSessionStore(t.TempDir(), testMasterKey())
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if _, n := importContact(t, s, orig); n != 0 {
			t.Errorf("unrevoked key added %d revocations", n)
		}
		stored, n := importContact(t, s, revoked)
		if n != 1 || !stored.Info.RevokedNow() {
			t.Fatalf("revoked copy: added %d, revoked %v", n, stored.Info.RevokedNow())
		}
		if _, n := importContact(t, s, revoked); n != 0 {
			t.Errorf("the same revocation was added again (%d)", n)
		}
		if c := onlyContact(t, s); len(c.Info.Revocations) != 1 {
			t.Fatalf("%d revocations stored, want 1", len(c.Info.Revocations))
		}
	})
}

// TestImportContactConflict: a different key under the same primary key
// (here another user ID) is refused and the stored key is kept.
func TestImportContactConflict(t *testing.T) {
	orig, revoked, privDir := revokedCopy(t, pqkey.ReasonSuperseded)
	kr, err := LoadKeyring(privDir, testPass)
	if err != nil {
		t.Fatal(err)
	}
	dsa, err := crypto.NewRegistry().GetDSA(kr.Profile.DSASuite)
	if err != nil {
		t.Fatal(err)
	}
	ok := orig.Key
	sigInfo, _ := crypto.PubKeyByName(orig.DSASuite)
	kemInfo, _ := crypto.PubKeyByName(orig.KEMSuite)
	other, err := pqkey.Build(pqkey.NewKey{
		Created: ok.Primary.Created, Sign: sigInfo.ID, SignPublic: orig.DSAPubKey,
		KEM: kemInfo.ID, KEMPublic: orig.KEMPubKey, UserID: "Mallory <mallory@example.invalid>",
		AEAD: orig.Info.AEAD, Hash: orig.Info.Hash, Compression: orig.Info.Compression,
	}, func(m []byte) ([]byte, error) { return dsa.Sign(kr.DSAPrivKey, m) })
	if err != nil {
		t.Fatal(err)
	}
	otherProf, err := ProfileFromKey(other)
	if err != nil {
		t.Fatal(err)
	}
	if otherProf.Fingerprint != orig.Fingerprint {
		t.Fatal("test setup: fingerprints differ")
	}

	s, err := OpenSessionStore(t.TempDir(), testMasterKey())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	importContact(t, s, revoked)
	if _, _, err := s.ImportContact(otherProf); !errors.Is(err, ErrContactConflict) {
		t.Fatalf("conflicting key: %v", err)
	}
	if c := onlyContact(t, s); c.Key.UserID != orig.Key.UserID || !c.Info.RevokedNow() {
		t.Fatalf("stored key changed: %q, revoked %v", c.Key.UserID, c.Info.RevokedNow())
	}
}

// TestImportContactReplacesUnreadableEntry: an entry that no longer
// decrypts is replaced by the imported key.
func TestImportContactReplacesUnreadableEntry(t *testing.T) {
	p := testProfile(t, "erin")
	s, err := OpenSessionStore(t.TempDir(), testMasterKey())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket(BucketAddressBook).Put(s.blindIndex([]byte(p.Fingerprint)), []byte("garbage that does not decrypt"))
	}); err != nil {
		t.Fatal(err)
	}
	importContact(t, s, p)
	if c := onlyContact(t, s); c.Fingerprint != p.Fingerprint {
		t.Fatalf("stored %s", c.Fingerprint)
	}
}

// legacyStore makes the sessions.db that PQPG 2.0.0 and 2.1.0 wrote: no
// format marker, and every entry under an all-zero key.
func legacyStore(t *testing.T, dir string) *SessionStore {
	t.Helper()
	s, err := OpenSessionStore(dir, testMasterKey())
	if err != nil {
		t.Fatal(err)
	}
	s.masterKey = make([]byte, masterKeySize)
	if err := s.db.Update(func(tx *bbolt.Tx) error { return tx.DeleteBucket(bucketFormat) }); err != nil {
		t.Fatal(err)
	}
	return s
}

// TestSessionStoreOwnsItsKey: the caller wipes its key right after opening
// the store, which must not change the key the entries are under.
func TestSessionStoreOwnsItsKey(t *testing.T) {
	dir := t.TempDir()
	key := testMasterKey()
	s, err := OpenSessionStore(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	crypto.Wipe(key)
	if _, _, err := s.ImportContact(testProfile(t, "erin")); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if s, err = OpenSessionStore(dir, testMasterKey()); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if c, err := s.ListContacts(); err != nil || len(c) != 1 {
		t.Fatalf("contacts with the real key: %d, %v", len(c), err)
	}
	s.masterKey = make([]byte, masterKeySize)
	if c, _ := s.ListContacts(); len(c) != 0 {
		t.Fatal("an all-zero key reads the address book")
	}
	for _, bad := range [][]byte{nil, make([]byte, 16), make([]byte, 32)} {
		if _, err := OpenSessionStore(t.TempDir(), bad); err == nil {
			t.Errorf("opened with the key %x", bad)
		}
	}
}

func TestUpgradeSessionStore(t *testing.T) {
	dir := t.TempDir()
	old := legacyStore(t, dir)
	if _, _, err := old.ImportContact(testProfile(t, "erin")); err != nil {
		t.Fatal(err)
	}
	if err := old.RecordMessage([]byte("seen before")); err != nil {
		t.Fatal(err)
	}
	if err := old.db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket(BucketAddressBook).Put([]byte("damaged"), []byte("entry"))
	}); err != nil {
		t.Fatal(err)
	}
	old.Close()

	if _, err := OpenSessionStore(dir, testMasterKey()); !errors.Is(err, ErrLegacySessionStore) {
		t.Fatalf("a legacy database opened: %v", err)
	}
	if n, err := UpgradeSessionStore(dir, testMasterKey()); err != nil || n != 2 {
		t.Fatalf("upgrade: %d, %v", n, err)
	}
	if _, err := UpgradeSessionStore(dir, testMasterKey()); err == nil {
		t.Error("upgraded twice")
	}
	if e, _ := os.ReadDir(dir); len(e) != 1 {
		t.Errorf("%d files left", len(e))
	}

	s, err := OpenSessionStore(dir, testMasterKey())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c, err := s.ListContacts()
	var invalid *InvalidContactsError
	if !errors.As(err, &invalid) || invalid.Unreadable != 1 || len(c) != 1 || c[0].Name != "erin" {
		t.Fatalf("contacts: %+v, %v", c, err)
	}
	if err := s.CheckMessage([]byte("seen before")); !errors.Is(err, ErrReplay) {
		t.Errorf("an old message can be replayed: %v", err)
	}
	if err := s.RecordMessage([]byte("seen before")); !errors.Is(err, ErrReplay) {
		t.Errorf("an old message was recorded again: %v", err)
	}
	if err := s.CheckMessage([]byte("new")); err != nil {
		t.Error(err)
	}
	// Importing the contact again finds the converted entry.
	if _, _, err := s.ImportContact(testProfile(t, "erin")); err != nil {
		t.Fatal(err)
	}
	if c, _ := s.ListContacts(); len(c) != 1 {
		t.Errorf("%d contacts after importing the same one again", len(c))
	}
}

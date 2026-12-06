package identity

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"go.etcd.io/bbolt"
)

const testPass = "pqpg-identity-test"

var (
	testProfilesOnce sync.Once
	testProfiles     map[string]*Profile
	testProfilesErr  error
	testProfilesDir  string
)

// testProfile returns a fresh copy of a generated test identity's public
// profile ("erin" or "frank"); both are generated once per test binary.
func testProfile(t *testing.T, name string) *Profile {
	t.Helper()
	testProfilesOnce.Do(func() {
		testProfilesDir, testProfilesErr = os.MkdirTemp("", "pqpg-identity-test-*")
		if testProfilesErr != nil {
			return
		}
		testProfiles = map[string]*Profile{}
		for _, n := range []string{"erin", "frank"} {
			if testProfilesErr = GenerateIdentity(n, n+"@example.invalid", "", "ML-KEM-768", "ML-DSA-65",
				"AES-256-GCM", "SHAKE256", testProfilesDir, testPass); testProfilesErr != nil {
				return
			}
			var p *Profile
			if p, testProfilesErr = LoadProfile(testPublicDir(n)); testProfilesErr != nil {
				return
			}
			testProfiles[n] = p
		}
	})
	if testProfilesErr != nil {
		t.Fatalf("generate test identities: %v", testProfilesErr)
	}
	p := *testProfiles[name]
	p.KEMPubKey = bytes.Clone(p.KEMPubKey)
	p.DSAPubKey = bytes.Clone(p.DSAPubKey)
	return &p
}

func testPublicDir(name string) string {
	return filepath.Join(testProfilesDir, "keys_"+name, "public")
}

func TestMain(m *testing.M) {
	code := m.Run()
	if testProfilesDir != "" {
		os.RemoveAll(testProfilesDir)
	}
	os.Exit(code)
}

func writeProfile(t *testing.T, p *Profile) string {
	t.Helper()
	dir := t.TempDir()
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "profile.json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestLoadProfileAcceptsGenuineProfile(t *testing.T) {
	p := testProfile(t, "erin")
	got, err := LoadProfile(writeProfile(t, p))
	if err != nil {
		t.Fatalf("LoadProfile: %v", err)
	}
	if got.Fingerprint != p.Fingerprint {
		t.Fatal("fingerprint changed on load")
	}
	if _, err := LoadKeyring(filepath.Join(testProfilesDir, "keys_erin", "private"), testPass); err != nil {
		t.Fatalf("LoadKeyring of a genuine identity: %v", err)
	}
}

// TestLoadProfileRejectsForgery covers each way of making a profile claim a
// fingerprint it does not have.
func TestLoadProfileRejectsForgery(t *testing.T) {
	frank := testProfile(t, "frank")

	cases := map[string]func(p *Profile){
		// frank's keys under erin's fingerprint: the attack this check exists for
		"other keys, victim's fingerprint": func(p *Profile) {
			p.KEMPubKey, p.DSAPubKey = frank.KEMPubKey, frank.DSAPubKey
		},
		"KEM key changed":  func(p *Profile) { p.KEMPubKey[0] ^= 1 },
		"DSA key changed":  func(p *Profile) { p.DSAPubKey[len(p.DSAPubKey)-1] ^= 1 },
		"name changed":     func(p *Profile) { p.Name = "erin2" },
		"email changed":    func(p *Profile) { p.Email = "attacker@example.invalid" },
		"KEM suite":        func(p *Profile) { p.KEMSuite = "ML-KEM-1024" },
		"XOF suite":        func(p *Profile) { p.XOFSuite = "SHA3-512" },
		"fingerprint edit": func(p *Profile) { p.Fingerprint = frank.Fingerprint },
		"unknown XOF":      func(p *Profile) { p.XOFSuite = "No-Such-XOF" },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			p := testProfile(t, "erin")
			edit(p)
			if _, err := LoadProfile(writeProfile(t, p)); err == nil {
				t.Fatal("forged profile accepted")
			}
		})
	}

	// Documented gap: the AEAD suite is not covered by the fingerprint.
	p := testProfile(t, "erin")
	p.AEADSuite = "ChaCha20-Poly1305"
	if _, err := LoadProfile(writeProfile(t, p)); err != nil {
		t.Fatalf("AEAD-only change: %v (if this now fails, update VerifyFingerprint's doc)", err)
	}
}

func TestLoadProfileFillsMissingFingerprint(t *testing.T) {
	p := testProfile(t, "erin")
	want := p.Fingerprint
	p.Fingerprint = ""
	got, err := LoadProfile(writeProfile(t, p))
	if err != nil {
		t.Fatalf("LoadProfile: %v", err)
	}
	if got.Fingerprint != want {
		t.Fatalf("filled fingerprint %q, want %q", got.Fingerprint, want)
	}
}

func TestImportContactRejectsForgery(t *testing.T) {
	s, err := OpenSessionStore(t.TempDir(), testMasterKey())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	forged := testProfile(t, "frank")
	forged.Fingerprint = testProfile(t, "erin").Fingerprint
	if err := s.ImportContact(forged); !errors.Is(err, ErrFingerprintMismatch) {
		t.Fatalf("ImportContact(forged) = %v, want ErrFingerprintMismatch", err)
	}
	contacts, err := s.ListContacts()
	if err != nil || len(contacts) != 0 {
		t.Fatalf("address book after refused import: %v, %d contacts", err, len(contacts))
	}
}

// putContactUnchecked stores a profile the way ImportContact did before it
// verified fingerprints, to model an address book written by older versions.
func putContactUnchecked(t *testing.T, s *SessionStore, p *Profile) {
	t.Helper()
	plaintext, _ := json.Marshal(p)
	block, _ := aes.NewCipher(s.masterKey)
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	err := s.db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket(BucketAddressBook).Put(s.blindIndex([]byte(p.Fingerprint)), gcm.Seal(nonce, nonce, plaintext, nil))
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestListContactsHidesForgedEntries(t *testing.T) {
	s, err := OpenSessionStore(t.TempDir(), testMasterKey())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if err := s.ImportContact(testProfile(t, "frank")); err != nil {
		t.Fatal(err)
	}
	forged := testProfile(t, "frank")
	forged.Name = "mallory"
	forged.Fingerprint = testProfile(t, "erin").Fingerprint
	putContactUnchecked(t, s, forged)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket(BucketAddressBook).Put([]byte("garbage-key"), []byte("short"))
	})
	if err != nil {
		t.Fatal(err)
	}

	contacts, err := s.ListContacts()
	var invalid *InvalidContactsError
	if !errors.As(err, &invalid) {
		t.Fatalf("ListContacts error = %v, want *InvalidContactsError", err)
	}
	if invalid.Unreadable != 1 || len(invalid.Forged) != 1 || invalid.Forged[0] != "mallory" {
		t.Fatalf("invalid = %+v", invalid)
	}
	if len(contacts) != 1 || contacts[0].Name != "frank" {
		t.Fatalf("contacts = %+v", contacts)
	}
}

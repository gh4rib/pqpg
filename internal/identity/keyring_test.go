package identity

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/gh4rib/pqpg/internal/pqkey"
	"go.etcd.io/bbolt"
)

const testPass = "pqpg-identity-test"

var (
	testProfilesOnce sync.Once
	testProfiles     map[string]*Profile
	testProfilesErr  error
	testProfilesDir  string
)

func newTestIdentity(name string) NewIdentity {
	return NewIdentity{
		Name: name, Email: name + "@example.invalid", KEMSuite: "ML-KEM-768", DSASuite: "ML-DSA-65",
		AEADSuite: "AES-256-GCM", XOFSuite: "SHAKE256",
	}
}

// testProfile returns a generated test identity's profile ("erin" or
// "frank"); both are generated once per test binary. Callers must not
// change it.
func testProfile(t *testing.T, name string) *Profile {
	t.Helper()
	testProfilesOnce.Do(func() {
		testProfilesDir, testProfilesErr = os.MkdirTemp("", "pqpg-identity-test-*")
		if testProfilesErr != nil {
			return
		}
		testProfiles = map[string]*Profile{}
		for _, n := range []string{"erin", "frank"} {
			var p *Profile
			if p, testProfilesErr = GenerateIdentity(newTestIdentity(n), testProfilesDir, testPass); testProfilesErr != nil {
				return
			}
			testProfiles[n] = p
		}
	})
	if testProfilesErr != nil {
		t.Fatalf("generate test identities: %v", testProfilesErr)
	}
	return testProfiles[name]
}

func TestMain(m *testing.M) {
	code := m.Run()
	if testProfilesDir != "" {
		os.RemoveAll(testProfilesDir)
	}
	os.Exit(code)
}

func TestGenerateIdentity(t *testing.T) {
	dir := t.TempDir()
	req := newTestIdentity("Erin Example")
	req.Comment, req.Lifetime = "work", 90*24*time.Hour
	p, err := GenerateIdentity(req, dir, testPass)
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "Erin Example" || p.Comment != "work" || p.Email != "Erin Example@example.invalid" ||
		p.UserID() != "Erin Example (work) <Erin Example@example.invalid>" ||
		p.KEMSuite != "ML-KEM-768" || p.DSASuite != "ML-DSA-65" || p.AEADSuite != "AES-256-GCM" || p.XOFSuite != "SHAKE256" {
		t.Errorf("profile %+v", p)
	}
	if d := p.Info.Expires.Sub(p.Info.Created); d != req.Lifetime {
		t.Errorf("lifetime %v", d)
	}
	if p.Fingerprint != p.Info.Fingerprint.String() || p.Fingerprint != p.Key.Primary.Fingerprint().String() {
		t.Error("fingerprint fields disagree")
	}

	base := filepath.Join(dir, "keys_Erin_Example")
	files := map[string]os.FileMode{
		"public/public_key.asc":   0o644,
		"private/public_key.asc":  0o600,
		"private/private_key.asc": 0o600,
		"private/revocation.asc":  0o600,
		"private":                 0o700 | os.ModeDir,
	}
	for f, mode := range files {
		fi, err := os.Stat(filepath.Join(base, f))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode()&(os.ModeDir|os.ModePerm) != mode {
			t.Errorf("%s: mode %v, want %v", f, fi.Mode(), mode)
		}
	}
	pub, _ := os.ReadFile(filepath.Join(base, "public", PublicKeyFile))
	priv, _ := os.ReadFile(filepath.Join(base, "private", PublicKeyFile))
	if !bytes.Equal(pub, priv) || !bytes.HasPrefix(pub, []byte("-----BEGIN PQPG PUBLIC KEY BLOCK-----")) {
		t.Error("the two public key copies differ or are not armored v2 keys")
	}
	kr, err := LoadKeyring(filepath.Join(base, "private"), testPass)
	if err != nil {
		t.Fatal(err)
	}
	if kr.Profile.Fingerprint != p.Fingerprint || len(kr.DSAPrivKey) == 0 || len(kr.KEMPrivKey) == 0 {
		t.Error("keyring does not match the generated profile")
	}
	if _, err := LoadKeyring(filepath.Join(base, "private"), "wrong"); err == nil {
		t.Error("wrong passphrase accepted")
	}

	// The revocation certificate is not applied, and revokes a copy of
	// the key (hard: every signature is void).
	if len(p.Info.Revocations) != 0 {
		t.Error("the new key is revoked")
	}
	cert, _ := os.ReadFile(filepath.Join(base, "private", RevocationFile))
	raw, err := pqkey.Dearmor(cert)
	if err != nil {
		t.Fatal(err)
	}
	k := *p.Key
	if n, err := k.ApplyRevocationCertificate(raw); err != nil || n != 1 {
		t.Fatalf("apply the certificate: %d, %v", n, err)
	}
	revoked, err := ProfileFromKey(&k)
	if err != nil {
		t.Fatal(err)
	}
	if r := revoked.Info.Revocations; len(r) != 1 || r[0].Reason != pqkey.ReasonNone || !revoked.Info.Revoked(p.Info.Created) {
		t.Errorf("revocations %+v", r)
	}

	// Never overwrites.
	if _, err := GenerateIdentity(req, dir, testPass); err == nil {
		t.Error("generated over an existing identity")
	}
	if again, _ := os.ReadFile(filepath.Join(base, "public", PublicKeyFile)); !bytes.Equal(again, pub) {
		t.Error("a refused generation changed the public key")
	}
}

func TestGenerateIdentityRefuses(t *testing.T) {
	dir := t.TempDir()
	for name, mod := range map[string]func(*NewIdentity){
		"angle bracket": func(r *NewIdentity) { r.Name = "Eve <x>" },
		"no email":      func(r *NewIdentity) { r.Email = "" },
		"KEM as DSA":    func(r *NewIdentity) { r.DSASuite = "ML-KEM-768" },
		"unknown AEAD":  func(r *NewIdentity) { r.AEADSuite = "No-Such-AEAD" },
	} {
		req := newTestIdentity("eve")
		mod(&req)
		if _, err := GenerateIdentity(req, dir, testPass); err == nil {
			t.Errorf("%s: generated", name)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("refused generations left %d entries", len(entries))
	}
}

// TestStatefulGeneration: the self-signatures spend one-time keys; the saved
// key and both canaries account for them.
func TestStatefulGeneration(t *testing.T) {
	dir, stateDir := t.TempDir(), t.TempDir()
	req := newTestIdentity("lms")
	req.DSASuite, req.StateDir = "LMS_H10_W2", stateDir
	p, err := GenerateIdentity(req, dir, testPass)
	if err != nil {
		t.Fatal(err)
	}
	privDir := filepath.Join(dir, "keys_lms", "private")
	kr, err := LoadKeyring(privDir, testPass)
	if err != nil {
		t.Fatal(err)
	}
	sdsa, _ := crypto.NewRegistry().GetStatefulDSA("LMS_H10_W2")
	counter, err := sdsa.ExtractCounter(kr.DSAPrivKey)
	if err != nil {
		t.Fatal(err)
	}
	if counter != 4 {
		t.Fatalf("counter %d after generation, want 4 (three self-signatures and the revocation certificate)", counter)
	}
	paths := CanaryPaths(privDir, stateDir, p.Fingerprint)
	for _, path := range paths {
		data, err := readCanary(path, testPass)
		if err != nil || data[p.Fingerprint] != counter {
			t.Errorf("%s: %v, %v", path, data, err)
		}
	}
	if err := CheckCounter(p.Fingerprint, counter-1, testPass, paths); !errors.Is(err, ErrRollback) {
		t.Errorf("a key restored to before its self-signatures: %v", err)
	}
}

func TestLoadProfileRejectsTampering(t *testing.T) {
	erin, frank := testProfile(t, "erin"), testProfile(t, "frank")
	write := func(t *testing.T, data []byte) string {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, PublicKeyFile), data, 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	armor := func(k *pqkey.Key) []byte {
		b, err := pqkey.Armor(k.Encode())
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	good, _ := erin.Armored()
	if p, err := LoadProfile(write(t, good)); err != nil || p.Fingerprint != erin.Fingerprint {
		t.Fatalf("genuine key: %v", err)
	}
	if p, err := LoadProfile(write(t, erin.Key.Encode())); err != nil || p.Fingerprint != erin.Fingerprint {
		t.Fatalf("genuine binary key: %v", err)
	}

	cases := map[string][]byte{
		"empty":           nil,
		"v1 profile.json": []byte(`{"name":"erin","kem_suite":"ML-KEM-768"}`),
		"OpenPGP armor":   []byte(strings.ReplaceAll(string(good), "PQPG PUBLIC KEY BLOCK", "PGP PUBLIC KEY BLOCK")),
	}
	swap := *erin.Key
	swap.Subkey = frank.Key.Subkey // frank's KEM key under erin's identity
	cases["other subkey"] = armor(&swap)
	uid := *erin.Key
	uid.UserID = "erin <attacker@example.invalid>"
	cases["changed user ID"] = armor(&uid)
	prefs := *erin.Key
	prefs.DirectSigs = frank.Key.DirectSigs // frank's preferences
	cases["other self-signature"] = armor(&prefs)
	raw := erin.Key.Encode()
	flipped := bytes.Clone(raw)
	flipped[len(flipped)/3] ^= 1
	cases["flipped bit"] = flipped

	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadProfile(write(t, data)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestContactsRoundTrip(t *testing.T) {
	s, err := OpenSessionStore(t.TempDir(), testMasterKey())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, n := range []string{"erin", "frank", "erin"} {
		if _, _, err := s.ImportContact(testProfile(t, n)); err != nil {
			t.Fatal(err)
		}
	}
	contacts, err := s.ListContacts()
	if err != nil || len(contacts) != 2 {
		t.Fatalf("ListContacts = %d, %v", len(contacts), err)
	}
	for _, c := range contacts {
		if c.Fingerprint != testProfile(t, c.Name).Fingerprint {
			t.Errorf("%s: fingerprint changed", c.Name)
		}
	}
}

// putContactUnchecked stores raw plaintext in the address book, to model a
// damaged or forged entry.
func putContactUnchecked(t *testing.T, s *SessionStore, id string, plaintext []byte) {
	t.Helper()
	block, _ := aes.NewCipher(s.masterKey)
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	err := s.db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket(BucketAddressBook).Put(s.blindIndex([]byte(id)), gcm.Seal(nonce, nonce, plaintext, nil))
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestListContactsHidesInvalidEntries(t *testing.T) {
	s, err := OpenSessionStore(t.TempDir(), testMasterKey())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if _, _, err := s.ImportContact(testProfile(t, "frank")); err != nil {
		t.Fatal(err)
	}
	forged := *testProfile(t, "frank").Key
	forged.UserID = "mallory <mallory@example.invalid>"
	putContactUnchecked(t, s, "forged", forged.Encode())
	putContactUnchecked(t, s, "json", []byte(`{"name":"v1"}`))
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
	if invalid.Unreadable != 2 || len(invalid.Forged) != 1 || invalid.Forged[0] != forged.UserID {
		t.Fatalf("invalid = %+v", invalid)
	}
	if len(contacts) != 1 || contacts[0].Name != "frank" {
		t.Fatalf("contacts = %+v", contacts)
	}
}

// TestPrivateKeyProtection: key protection v2 decrypts only with the right
// passphrase and only for its own public key, and SaveKeyring round-trips.
func TestPrivateKeyProtection(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"Pat", "Quinn"} {
		if _, err := GenerateIdentity(newTestIdentity(n), dir, testPass); err != nil {
			t.Fatal(err)
		}
	}
	pat := filepath.Join(dir, "keys_Pat", "private")
	quinn := filepath.Join(dir, "keys_Quinn", "private")
	data, err := os.ReadFile(filepath.Join(pat, PrivateKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(data), "-----BEGIN PQPG PRIVATE KEY BLOCK-----") {
		t.Fatalf("private key armor: %.40q", data)
	}
	if _, err := LoadKeyring(pat, "wrong"); !errors.Is(err, pqkey.ErrWrongPassphrase) {
		t.Errorf("wrong passphrase: %v", err)
	}
	kr, err := LoadKeyring(pat, testPass)
	if err != nil {
		t.Fatal(err)
	}
	// Quinn's folder with Pat's private key file: refused.
	if err := os.WriteFile(filepath.Join(quinn, PrivateKeyFile), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKeyring(quinn, testPass); err == nil {
		t.Error("a private key file was accepted for another public key")
	}
	// Re-encrypting under a new passphrase.
	if err := SaveKeyring(pat, kr, "new passphrase"); err != nil {
		t.Fatal(err)
	}
	again, err := LoadKeyring(pat, "new passphrase")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(again.KEMPrivKey, kr.KEMPrivKey) || !bytes.Equal(again.DSAPrivKey, kr.DSAPrivKey) {
		t.Error("keys changed across SaveKeyring")
	}
	// The format before key protection v2 is refused with its own error.
	old := "-----BEGIN PQPG PROTECTED PRIVATE KEY-----\neyJ9\n-----END PQPG PROTECTED PRIVATE KEY-----\n"
	if err := os.WriteFile(filepath.Join(pat, PrivateKeyFile), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKeyring(pat, testPass); !errors.Is(err, pqkey.ErrOldPrivateKey) {
		t.Errorf("old private key: %v", err)
	}
}

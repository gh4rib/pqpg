package app

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/gh4rib/pqpg/internal/identity"
	"github.com/gh4rib/pqpg/internal/packet"
)

var testPass = []byte("correct horse battery staple")

func testSuite(t *testing.T) crypto.Suite {
	t.Helper()
	s, ok := crypto.SuiteFor("Hybrid-ML-KEM-768+X25519", "Hybrid-ML-DSA-87+Ed448", "AES-256-GCM", "SHA3-512")
	if !ok {
		t.Fatal("test suite missing")
	}
	return s
}

func generateIn(t *testing.T, dir, name string) string {
	t.Helper()
	_, folder, err := GenerateIdentity(NewIdentity{
		Name: name, Email: name + "@example.invalid", Passphrase: testPass, Suite: testSuite(t), Dir: dir,
	})
	if err != nil {
		t.Fatalf("generate %s: %v", name, err)
	}
	return folder
}

func TestIdentityDir(t *testing.T) {
	if got, err := IdentityDir("Alice Smith"); err != nil || got != "keys_Alice_Smith" {
		t.Fatalf("IdentityDir = %q, %v", got, err)
	}
	for _, bad := range []string{"", "../x", `a\b`, "a/b", "a\nb", "a\x7fb"} {
		if _, err := IdentityDir(bad); err == nil {
			t.Errorf("IdentityDir(%q) accepted", bad)
		}
	}
}

func TestGenerateIdentityNeverOverwrites(t *testing.T) {
	dir := t.TempDir()
	folder := generateIn(t, dir, "Alice")
	key := filepath.Join(folder, "private", "private_key.asc")
	before, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = GenerateIdentity(NewIdentity{Name: "Alice", Passphrase: testPass, Suite: testSuite(t), Dir: dir})
	if !errors.Is(err, ErrIdentityExists) {
		t.Fatalf("second identity: err = %v, want ErrIdentityExists", err)
	}
	after, err := os.ReadFile(key)
	if err != nil || string(after) != string(before) {
		t.Fatal("the first identity's key changed")
	}
}

func TestUnlockWrongPassphrase(t *testing.T) {
	folder := generateIn(t, t.TempDir(), "Alice")
	_, err := Unlock(filepath.Join(folder, "private"), []byte("wrong"))
	var denied *AccessDeniedError
	if !errors.As(err, &denied) {
		t.Fatalf("err = %v, want *AccessDeniedError", err)
	}
}

func TestSendReceiveAndSignaturesDoNotOverwrite(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	alice := generateIn(t, dir, "Alice")
	bob := generateIn(t, dir, "Bob")
	aliceProf, err := LoadProfile(filepath.Join(alice, "public"))
	if err != nil {
		t.Fatal(err)
	}
	bobProf, err := LoadProfile(filepath.Join(bob, "public"))
	if err != nil {
		t.Fatal(err)
	}

	msg := filepath.Join(dir, "msg.txt")
	if err := os.WriteFile(msg, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}

	as, err := Unlock(filepath.Join(alice, "private"), testPass)
	if err != nil {
		t.Fatal(err)
	}
	defer as.Close()
	env, err := as.Send([]*identity.Profile{bobProf}, msg, CompressZstd)
	if err != nil {
		t.Fatalf("send: %v", err)
	}

	// Detached signatures never replace an existing file.
	sig, err := as.SignDetached(msg)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if _, err := VerifyDetached(aliceProf, msg, sig); err != nil {
		t.Fatalf("verify: %v", err)
	}
	first, err := os.ReadFile(sig)
	if err != nil {
		t.Fatal(err)
	}
	sig2, err := as.SignDetached(msg)
	if err != nil {
		t.Fatalf("second sign: %v", err)
	}
	if sig2 == sig {
		t.Fatal("second signature reused the first file name")
	}
	if again, _ := os.ReadFile(sig); string(again) != string(first) {
		t.Fatal("second signature overwrote the first")
	}

	bs, err := Unlock(filepath.Join(bob, "private"), testPass)
	if err != nil {
		t.Fatal(err)
	}
	defer bs.Close()
	// Alice is not in Bob's address book yet.
	if _, err := bs.Receive(env); !errors.Is(err, packet.ErrUnknownSigner) {
		t.Fatalf("receive from an unknown sender: %v", err)
	}
	if _, _, err := bs.ImportContact(filepath.Join(alice, "public")); err != nil {
		t.Fatal(err)
	}
	got, err := bs.Receive(env)
	if err != nil {
		t.Fatalf("receive: %v", err)
	}
	if got.Signer.Fingerprint != aliceProf.Fingerprint {
		t.Fatalf("signer %s", got.Signer.Fingerprint)
	}
	b, err := os.ReadFile(got.Output)
	if err != nil || string(b) != "hello" {
		t.Fatalf("received %q, %v", b, err)
	}

	// A replayed envelope is refused and leaves no output behind.
	entries, _ := os.ReadDir(dir)
	if _, err := bs.Receive(env); err == nil {
		t.Fatal("replay accepted")
	}
	if after, _ := os.ReadDir(dir); len(after) != len(entries) {
		t.Fatal("refused envelope left a file behind")
	}
}

// TestConcurrentSessions: two sessions of one identity, unlocked before
// either changes anything, must not overwrite each other's address book.
func TestConcurrentSessions(t *testing.T) {
	dir := t.TempDir()
	gen := func(name string) string {
		_, out, err := GenerateIdentity(NewIdentity{Name: name, Email: name + "@example.invalid", Passphrase: testPass, Suite: testSuite(t), Dir: dir})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	hub, one, two := gen("Hub"), gen("One"), gen("Two")
	open := func() *Session {
		s, err := Unlock(filepath.Join(hub, "private"), testPass)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		return s
	}
	s1, s2 := open(), open()
	if _, _, err := s1.ImportContact(filepath.Join(one, "public")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s2.ImportContact(filepath.Join(two, "public")); err != nil {
		t.Fatal(err)
	}
	contacts, _, err := open().Contacts()
	if err != nil || len(contacts) != 2 {
		t.Fatalf("%d contacts (%v), want 2", len(contacts), err)
	}

	// While another process holds the identity, a change waits, then fails.
	saved := lockWait
	lockWait = 0
	defer func() { lockWait = saved }()
	unlock, err := identity.LockIdentity(filepath.Join(hub, "private"))
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if _, _, err := s1.ImportContact(filepath.Join(two, "public")); !errors.Is(err, identity.ErrIdentityLocked) {
		t.Fatalf("got %v, want ErrIdentityLocked", err)
	}
}

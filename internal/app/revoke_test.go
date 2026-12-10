package app

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gh4rib/pqpg/internal/identity"
	"github.com/gh4rib/pqpg/internal/pqkey"
)

func TestRevokeIdentityAndApply(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	alice := generateIn(t, dir, "Alice")
	bob := generateIn(t, dir, "Bob")

	// Bob keeps a copy of Alice's public key.
	contact := filepath.Join(dir, "alice-contact.asc")
	pub, err := os.ReadFile(filepath.Join(alice, "public", identity.PublicKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(contact, pub, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ApplyRevocation(contact, filepath.Join(bob, "private", identity.RevocationFile)); !errors.Is(err, pqkey.ErrNoValidRevocation) {
		t.Errorf("Bob's certificate on Alice's key: %v", err)
	}
	if b, _ := os.ReadFile(contact); !bytes.Equal(b, pub) {
		t.Error("a refused certificate changed the file")
	}
	if m, _ := filepath.Glob(contact + ".*.bak"); len(m) != 0 {
		t.Errorf("a refused certificate left backups: %v", m)
	}
	if _, _, err := ApplyRevocation(filepath.Join(alice, "private", identity.RevocationFile), contact); !errors.Is(err, ErrNotAPublicKey) {
		t.Errorf("a certificate as the key: %v", err)
	}

	if _, err := RevokeIdentity(alice, []byte("wrong"), pqkey.ReasonRetired, "", false); err == nil {
		t.Fatal("revoked with a wrong passphrase")
	}
	u, err := RevokeIdentity(alice, testPass, pqkey.ReasonSuperseded, "new key", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(u.Updated) != 2 || len(u.Backups) != 2 {
		t.Fatalf("update %+v", u)
	}
	for _, d := range []string{"private", "public"} {
		p, err := identity.LoadProfile(filepath.Join(alice, d))
		if err != nil {
			t.Fatal(err)
		}
		if r := p.Info.Revocations; len(r) != 1 || r[0].Reason != pqkey.ReasonSuperseded {
			t.Errorf("%s key not revoked: %+v", d, r)
		}
	}

	// Alice's pre-made certificate revokes Bob's copy (hard), once.
	_, p, err := ApplyRevocation(contact, filepath.Join(alice, "private", identity.RevocationFile))
	if err != nil {
		t.Fatal(err)
	}
	if r := p.Info.Revocations; len(r) != 1 || r[0].Reason != pqkey.ReasonNone {
		t.Errorf("contact revocations %+v", r)
	}
	if _, _, err := ApplyRevocation(dir+"/alice-contact.asc", filepath.Join(alice, "private", identity.RevocationFile)); err != nil {
		t.Errorf("applying the same certificate again: %v", err)
	}
	if p, _ := identity.ParseProfile(mustRead(t, contact)); len(p.Info.Revocations) != 1 {
		t.Error("a certificate applied twice added two revocations")
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestApplyRevocationToIdentityFolder: a certificate applied to an identity
// folder revokes both copies of the key; InspectKey reads all three path
// forms.
func TestApplyRevocationToIdentityFolder(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	alice := generateIn(t, dir, "Alice")
	for _, p := range []string{alice, filepath.Join(alice, "public"), filepath.Join(alice, "private", identity.PublicKeyFile)} {
		prof, err := InspectKey(p)
		if err != nil || prof.Info.RevokedNow() {
			t.Fatalf("InspectKey(%s): %v", p, err)
		}
	}
	if _, err := InspectKey(filepath.Join(alice, "private", identity.RevocationFile)); !errors.Is(err, ErrNotAPublicKey) {
		t.Errorf("InspectKey of a certificate: %v", err)
	}
	if _, err := InspectKey(dir); err == nil {
		t.Error("InspectKey of a folder without a key succeeded")
	}

	u, _, err := ApplyRevocation(alice, filepath.Join(alice, "private", identity.RevocationFile))
	if err != nil {
		t.Fatal(err)
	}
	if len(u.Updated) != 2 {
		t.Fatalf("updated %v, want both copies", u.Updated)
	}
	for _, d := range []string{"private", "public"} {
		if p, err := InspectKey(filepath.Join(alice, d)); err != nil || !p.Info.RevokedNow() {
			t.Errorf("%s copy not revoked: %v", d, err)
		}
	}
}

// TestSetIdentityExpiry: both copies of the key get the new expiry, and a
// contact who imports the updated key sees it.
func TestSetIdentityExpiry(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	alice := generateIn(t, dir, "Alice")
	bob := generateIn(t, dir, "Bob")
	bs, err := Unlock(filepath.Join(bob, "private"), testPass)
	if err != nil {
		t.Fatal(err)
	}
	defer bs.Close()
	if _, _, err := bs.ImportContact(filepath.Join(alice, "public")); err != nil {
		t.Fatal(err)
	}

	if _, _, err := SetIdentityExpiry(alice, []byte("wrong"), time.Hour, false); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	u, expires, err := SetIdentityExpiry(alice, testPass, 90*24*time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(u.Updated) != 2 || len(u.Backups) != 2 {
		t.Fatalf("update %+v", u)
	}
	for _, d := range []string{"private", "public"} {
		p, err := identity.LoadProfile(filepath.Join(alice, d))
		if err != nil {
			t.Fatal(err)
		}
		if !p.Info.Expires.Equal(expires) || expires.IsZero() {
			t.Errorf("%s key expires %v, want %v", d, p.Info.Expires, expires)
		}
	}

	stored, _, err := bs.ImportContact(filepath.Join(alice, "public"))
	if err != nil {
		t.Fatal(err)
	}
	if !stored.Info.Expires.Equal(expires) {
		t.Errorf("Bob's copy expires %v, want %v", stored.Info.Expires, expires)
	}
}

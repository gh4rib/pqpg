package app

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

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

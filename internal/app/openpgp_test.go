package app

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	openpgp_pqc "github.com/gh4rib/pqpg/internal/openpgp-pqc"
)

func newPGPKey(t *testing.T, e *openpgp_pqc.OpenPGPEngine, name string, lifetime time.Duration) PGPKeyPair {
	t.Helper()
	kp, err := GeneratePGPKey(e, NewPGPKey{Name: name, Email: strings.ToLower(name) + "@example.org", Passphrase: testPass, Lifetime: lifetime})
	if err != nil {
		t.Fatal(err)
	}
	return kp
}

func pgpInfo(t *testing.T, path string) openpgp_pqc.KeyInfo {
	t.Helper()
	info, err := PGPInspect(path, ".")
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func TestGeneratePGPKey(t *testing.T) {
	t.Chdir(t.TempDir())
	e := openpgp_pqc.NewEngine()
	kp := newPGPKey(t, e, "Alice", openpgp_pqc.DefaultLifetime)
	for path, perm := range map[string]os.FileMode{kp.PublicPath: 0644, kp.PrivatePath: 0600, kp.RevocationPath: 0600} {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != perm {
			t.Errorf("%s: mode %v, want %v", path, fi.Mode().Perm(), perm)
		}
	}
	if d := time.Until(kp.Info.Expires); d < openpgp_pqc.DefaultLifetime-time.Minute || d > openpgp_pqc.DefaultLifetime {
		t.Errorf("expires in %v", d)
	}
	if _, err := GeneratePGPKey(e, NewPGPKey{Name: "Alice"}); !errors.Is(err, ErrIdentityExists) {
		t.Errorf("second Alice: %v", err)
	}
	keys, err := ListPGPKeys(".")
	if err != nil || len(keys) != 1 || keys[0].PrivatePath == "" || keys[0].Info.Fingerprint != kp.Info.Fingerprint {
		t.Fatalf("ListPGPKeys = %+v, %v", keys, err)
	}
}

func TestReplaceKeyFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "k.asc")
	if err := os.WriteFile(path, []byte("old"), 0o640); err != nil {
		t.Fatal(err)
	}
	backup, err := ReplaceKeyFile(path, []byte("new"))
	if err != nil {
		t.Fatal(err)
	}
	backup2, err := ReplaceKeyFile(path, []byte("newer"))
	if err != nil {
		t.Fatal(err)
	}
	if backup == backup2 {
		t.Fatal("two replacements share a backup")
	}
	for p, want := range map[string]string{path: "newer", backup: "old", backup2: "new"} {
		b, err := os.ReadFile(p)
		if err != nil || string(b) != want {
			t.Errorf("%s = %q, %v; want %q", p, b, err, want)
		}
		if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o640 {
			t.Errorf("%s: mode %v", p, fi.Mode().Perm())
		}
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 3 {
		t.Errorf("leftover files: %v", entries)
	}
	if _, err := ReplaceKeyFile(filepath.Join(dir, "missing.asc"), []byte("x")); err == nil {
		t.Error("replaced a missing file")
	}
	if _, err := ReplaceKeyFile(dir, []byte("x")); err == nil {
		t.Error("replaced a directory")
	}
}

func TestPGPRevokeAndApply(t *testing.T) {
	t.Chdir(t.TempDir())
	e := openpgp_pqc.NewEngine()
	alice := newPGPKey(t, e, "Alice", 0)
	bob := newPGPKey(t, e, "Bob", 0)

	// Bob keeps a copy of Alice's public key and later receives her
	// revocation certificate.
	contact := "alice-contact.asc"
	pub, _ := os.ReadFile(alice.PublicPath)
	if err := os.WriteFile(contact, pub, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := PGPApplyRevocation(contact, bob.RevocationPath); err == nil {
		t.Error("Bob's certificate revoked Alice's key")
	}
	if b, _ := os.ReadFile(contact); !bytes.Equal(b, pub) {
		t.Error("a refused certificate changed the file")
	}
	if matches, _ := filepath.Glob(contact + ".*.bak"); len(matches) != 0 {
		t.Errorf("a refused certificate left backups: %v", matches)
	}

	if _, err := PGPRevoke(e, alice.Dir, []byte("wrong"), openpgp_pqc.ReasonRetired, ""); err == nil {
		t.Fatal("revoked with a wrong passphrase")
	}
	u, err := PGPRevoke(e, alice.Dir, testPass, openpgp_pqc.ReasonSuperseded, "new key")
	if err != nil {
		t.Fatal(err)
	}
	if len(u.Updated) != 2 || len(u.Backups) != 2 {
		t.Fatalf("update %+v", u)
	}
	for _, p := range []string{alice.PublicPath, alice.PrivatePath} {
		info := pgpInfo(t, p)
		if !info.Revoked || info.Revocations[0].Reason != openpgp_pqc.ReasonSuperseded {
			t.Errorf("%s not revoked: %+v", p, info.Revocations)
		}
	}
	if !pgpInfo(t, alice.PrivatePath).Private {
		t.Error("the private key file lost its private key")
	}

	// The stored certificate applies to Bob's copy.
	if _, err := PGPApplyRevocation(contact, alice.RevocationPath); err != nil {
		t.Fatal(err)
	}
	if !pgpInfo(t, contact).Revoked {
		t.Error("contact copy not revoked")
	}
}

func TestPGPCertifyAndMessages(t *testing.T) {
	t.Chdir(t.TempDir())
	e := openpgp_pqc.NewEngine()
	alice := newPGPKey(t, e, "Alice", 0)
	bob := newPGPKey(t, e, "Bob", 0)
	carol := newPGPKey(t, e, "Carol", 0)

	if _, err := PGPCertify(e, bob.PrivatePath, "", alice.PrivatePath, testPass); err == nil {
		t.Error("certified into a private key file")
	}
	if _, err := PGPCertify(e, bob.PublicPath, "", alice.PrivatePath, testPass); err != nil {
		t.Fatal(err)
	}
	certs := pgpInfo(t, bob.PublicPath).UserIDs[0].Certifications
	if len(certs) != 1 || !certs[0].Verified || certs[0].Signer != "Alice <alice@example.org>" {
		t.Errorf("certifications %+v", certs)
	}

	if err := os.WriteFile("msg.txt", []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := PGPEncrypt(e, PGPEncryptRequest{
		Path: "msg.txt", RecipientFiles: []string{bob.PublicPath, carol.PublicPath}, Password: []byte("pw for all"),
		SignerPrivPath: alice.PrivatePath, Passphrase: testPass, EncryptToSelf: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, req := range []PGPDecryptRequest{
		{PrivatePath: alice.PrivatePath, Passphrase: testPass},
		{PrivatePath: bob.PrivatePath, Passphrase: testPass},
		{PrivatePath: carol.PrivatePath, Passphrase: testPass},
		{Password: []byte("pw for all")},
	} {
		req.Path, req.SenderFiles = out, []string{alice.PublicPath}
		got, err := PGPDecrypt(e, req)
		if err != nil {
			t.Fatalf("decrypt: %v", err)
		}
		if b, _ := os.ReadFile(got); string(b) != "hello" {
			t.Errorf("%s = %q", got, b)
		}
	}

	// A failed decryption leaves no file.
	before, _ := os.ReadDir(".")
	if _, err := PGPDecrypt(e, PGPDecryptRequest{Path: out, Password: []byte("wrong"), SenderFiles: []string{alice.PublicPath}}); err == nil {
		t.Error("wrong password accepted")
	}
	if after, _ := os.ReadDir("."); len(after) != len(before) {
		t.Error("failed decryption left a file")
	}
}

func TestPGPSetExpiry(t *testing.T) {
	t.Chdir(t.TempDir())
	e := openpgp_pqc.NewEngine()
	a := newPGPKey(t, e, "Alice", 24*time.Hour)
	b := newPGPKey(t, e, "Bob", 0)

	if _, _, err := PGPSetExpiry(e, a.Dir, []byte("wrong"), time.Hour); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	u, expires, err := PGPSetExpiry(e, a.Dir, testPass, 400*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(u.Updated) != 2 || len(u.Backups) != 2 {
		t.Fatalf("update %+v", u)
	}
	for _, p := range []string{a.PublicPath, a.PrivatePath} {
		if info := pgpInfo(t, p); !info.Expires.Equal(expires) {
			t.Errorf("%s expires %v, want %v", p, info.Expires, expires)
		}
	}
	for _, bak := range u.Backups {
		if info := pgpInfo(t, bak); info.Expires.Equal(expires) {
			t.Errorf("backup %s has the new expiry", bak)
		}
	}

	// A folder whose public key is another key's is left alone.
	before, _ := os.ReadFile(a.PrivatePath)
	if err := os.WriteFile(a.PublicPath, mustReadFile(t, b.PublicPath), 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := PGPSetExpiry(e, a.Dir, testPass, time.Hour); err == nil {
		t.Error("mismatched key folder accepted")
	}
	if after, _ := os.ReadFile(a.PrivatePath); !bytes.Equal(before, after) {
		t.Error("the private key file changed after a failure")
	}

	// A revoked key keeps its revocation.
	if _, err := PGPApplyRevocation(b.Dir, b.RevocationPath); err != nil {
		t.Fatal(err)
	}
	if _, _, err := PGPSetExpiry(e, b.Dir, testPass, time.Hour); !errors.Is(err, openpgp_pqc.ErrKeyRevoked) {
		t.Errorf("revoked key: %v", err)
	}
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path) // #nosec G304 -- test file
	if err != nil {
		t.Fatal(err)
	}
	return b
}

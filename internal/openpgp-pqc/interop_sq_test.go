package openpgp_pqc

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Interoperability with Sequoia (sq 1.x, RFC 9580 + RFC 9980). Skipped when
// sq is not installed. sq runs with a throwaway --home, so the user's own
// certificate and key stores are never touched.

type sqEnv struct {
	t   *testing.T
	dir string
}

func newSq(t *testing.T) *sqEnv {
	t.Helper()
	if _, err := exec.LookPath("sq"); err != nil {
		t.Skip("sq (Sequoia) not installed")
	}
	return &sqEnv{t: t, dir: t.TempDir()}
}

// file writes data into the test directory and returns its path.
func (s *sqEnv) file(name string, data []byte) string {
	s.t.Helper()
	p := filepath.Join(s.dir, name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		s.t.Fatal(err)
	}
	return p
}

func (s *sqEnv) read(name string) []byte {
	s.t.Helper()
	b, err := os.ReadFile(filepath.Join(s.dir, name))
	if err != nil {
		s.t.Fatal(err)
	}
	return b
}

// run runs sq and returns its combined output; fail says whether a
// non-zero exit is a test failure.
func (s *sqEnv) run(fail bool, args ...string) string {
	s.t.Helper()
	all := append([]string{"--home", filepath.Join(s.dir, "home"), "--batch", "--cert-store=none", "--key-store=none",
		"--password-file", s.file("passphrase", passphrase)}, args...)
	cmd := exec.Command("sq", all...) // #nosec G204 -- test helper, fixed binary
	cmd.Dir = s.dir
	out, err := cmd.CombinedOutput()
	if err != nil && fail {
		s.t.Fatalf("sq %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func TestSqReadsOurMessages(t *testing.T) {
	s := newSq(t)
	e := NewEngine()
	alice, bob := testKeys(t, false)
	carol := generate(t, KeyOptions{})

	var msg bytes.Buffer
	if err := e.Encrypt(strings.NewReader("to bob and carol"), &msg, EncryptOptions{
		Recipients: [][]byte{bob.pub, carol.pub}, SignerPriv: alice.priv, Passphrase: passphrase,
	}); err != nil {
		t.Fatal(err)
	}
	s.file("msg.asc", msg.Bytes())
	for name, k := range map[string]keyPair{"bob": bob, "carol": carol} {
		s.run(true, "decrypt", "--recipient-file", s.file(name+".key", k.priv), "--signer-file", s.file("alice.pub", alice.pub),
			"--output", name+".out", "msg.asc")
		if got := string(s.read(name + ".out")); got != "to bob and carol" {
			t.Errorf("sq as %s decrypted %q", name, got)
		}
	}

	// A password message, decrypted by sq with the same password file it
	// uses for keys.
	msg.Reset()
	if err := e.Encrypt(strings.NewReader("by password"), &msg, EncryptOptions{Password: passphrase}); err != nil {
		t.Fatal(err)
	}
	s.file("pw.asc", msg.Bytes())
	s.run(true, "decrypt", "--output", "pw.out", "pw.asc")
	if got := string(s.read("pw.out")); got != "by password" {
		t.Errorf("sq decrypted the password message as %q", got)
	}
}

func TestWeReadSqMessages(t *testing.T) {
	s := newSq(t)
	e := NewEngine()
	alice, bob := testKeys(t, false)

	s.file("hello.txt", []byte("from sq"))
	s.run(true, "encrypt", "--for-file", s.file("bob.pub", bob.pub), "--signer-file", s.file("alice.key", alice.priv),
		"--output", "msg.asc", "hello.txt")
	var out bytes.Buffer
	if err := e.Decrypt(bytes.NewReader(s.read("msg.asc")), &out, DecryptOptions{PrivateKey: bob.priv, Passphrase: passphrase, Senders: [][]byte{alice.pub}}); err != nil || out.String() != "from sq" {
		t.Fatalf("sq key message: %q, %v", out.String(), err)
	}

	s.run(true, "encrypt", "--with-password-file", s.file("pw", []byte("shared secret")), "--without-signature",
		"--output", "pw.asc", "hello.txt")
	out.Reset()
	if err := e.Decrypt(bytes.NewReader(s.read("pw.asc")), &out, DecryptOptions{Password: []byte("shared secret"), AllowUnsigned: true}); err != nil || out.String() != "from sq" {
		t.Fatalf("sq password message: %q, %v", out.String(), err)
	}
	if err := e.Decrypt(bytes.NewReader(s.read("pw.asc")), &out, DecryptOptions{Password: []byte("shared secret"), Senders: [][]byte{alice.pub}}); err == nil {
		t.Error("unsigned sq message passed signature verification")
	}
}

func TestSqRevocationInterop(t *testing.T) {
	s := newSq(t)
	e := NewEngine()
	k := generate(t, KeyOptions{})

	// sq sees our revocations, with the reason.
	cert, err := e.Revoke(k.priv, passphrase, ReasonCompromised, "laptop stolen")
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := ApplyRevocation(k.pub, cert)
	if err != nil {
		t.Fatal(err)
	}
	out := s.run(true, "inspect", s.file("revoked.asc", revoked))
	if !strings.Contains(strings.ToLower(out), "revoked") || !strings.Contains(out, "laptop stolen") {
		t.Errorf("sq does not see the revocation:\n%s", out)
	}
	out = s.run(true, "inspect", s.file("pregenerated.asc", mustApply(t, k.pub, k.rev)))
	if !strings.Contains(strings.ToLower(out), "revoked") {
		t.Errorf("sq does not see the pre-generated revocation:\n%s", out)
	}

	// We take sq's revocation certificates for sq's RFC 9980 keys.
	s.run(true, "key", "generate", "--own-key", "--profile", "rfc9580", "--cipher-suite", "mldsa65-ed25519",
		"--name", "Sq", "--email", "sq@example.org", "--without-password", "--expiration", "never",
		"--output", "sq.key", "--rev-cert", "sq.rev")
	sqKey := s.read("sq.key")
	if _, err := PublicKey(sqKey); err != nil {
		t.Fatalf("sq's RFC 9980 key refused: %v", err)
	}
	if info := inspect(t, mustApply(t, sqKey, s.read("sq.rev"))); !info.Revoked {
		t.Error("sq's revocation certificate not applied")
	}
	s.run(true, "key", "revoke", "--cert-file", "sq.key", "--revoker-file", "sq.key", "--reason", "retired",
		"--message", "done", "--output", "sq.revoked")
	info := inspect(t, mustApply(t, sqKey, s.read("sq.revoked")))
	if len(info.Revocations) != 1 || info.Revocations[0].Reason != ReasonRetired || info.Revocations[0].Text != "done" {
		t.Errorf("sq revocation read as %+v", info.Revocations)
	}
	// sq's revocation of its own key does not apply to ours.
	if _, err := ApplyRevocation(k.pub, s.read("sq.revoked")); err == nil {
		t.Error("sq's certificate for another key applied to ours")
	}
}

func mustApply(t *testing.T, key, cert []byte) []byte {
	t.Helper()
	out, err := ApplyRevocation(key, cert)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSqCertificationInterop(t *testing.T) {
	s := newSq(t)
	e := NewEngine()
	alice, bob := testKeys(t, false)
	s.file("alice.pub", alice.pub)
	s.file("bob.key", bob.priv)

	// We read sq's certification.
	s.run(true, "pki", "vouch", "add", "--certifier-file", "bob.key", "--cert-file", "alice.pub",
		"--userid", "Alice <alice@example.org>", "--expiration", "never", "--output", "by-sq.asc")
	certs := inspect(t, s.read("by-sq.asc"), bob.pub).UserIDs[0].Certifications
	if len(certs) != 1 || !certs[0].Verified || certs[0].Signer != "Bob <bob@example.org>" {
		t.Errorf("sq certification read as %+v", certs)
	}

	// sq reads ours.
	ours, err := e.Certify(alice.pub, "", bob.priv, passphrase)
	if err != nil {
		t.Fatal(err)
	}
	out := s.run(true, "inspect", "--certifications", s.file("by-us.asc", ours))
	bobFP := strings.ToUpper(mustKey(t, bob.pub).GetFingerprint())
	if !strings.Contains(strings.ToUpper(strings.ReplaceAll(out, " ", "")), bobFP) {
		t.Errorf("sq does not list Bob's certification:\n%s", out)
	}
}

// TestSqExpiryInterop: sq sees the expiry we set, on our keys and on sq's
// own keys, whose subkeys carry their own expiry and whose signing subkey
// needs a back-signature.
func TestSqExpiryInterop(t *testing.T) {
	s := newSq(t)
	e := NewEngine()
	k := generate(t, KeyOptions{Lifetime: 24 * time.Hour, Created: time.Now().Add(-48 * time.Hour)})
	u, err := e.SetExpiry(k.priv, passphrase, 400*24*time.Hour, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	want := u.Expires.UTC().Format(time.DateOnly)
	out := s.run(true, "inspect", s.file("ours.asc", u.Public))
	if strings.Contains(strings.ToLower(out), "expired") || !strings.Contains(out, want) {
		t.Errorf("sq does not see the new expiry %s:\n%s", want, out)
	}

	s.run(true, "key", "generate", "--own-key", "--profile", "rfc9580", "--cipher-suite", "mldsa65-ed25519",
		"--name", "Sq", "--email", "sq@example.org", "--expiration", "1d", "--new-password-file", "passphrase", "--output", "sq.key", "--rev-cert", "sq.rev")
	u, err = e.SetExpiry(s.read("sq.key"), passphrase, 400*24*time.Hour, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	want = u.Expires.UTC().Format(time.DateOnly)
	s.file("sq-new.key", u.Private)
	out = s.run(true, "inspect", "sq-new.key")
	if n := strings.Count(out, "Expiration time: "+want); n < 3 {
		t.Errorf("sq sees the new expiry on %d keys, want the primary key and every subkey:\n%s", n, out)
	}
	// Once sq's own expiry has passed, the key still works for sq.
	future := time.Now().Add(3 * 24 * time.Hour).UTC().Format(time.RFC3339)
	s.file("data.txt", []byte("still valid"))
	s.run(true, "--time", future, "sign", "--signer-file", "sq-new.key", "--signature-file", "data.sig", "data.txt")
	s.run(true, "--time", future, "verify", "--signer-file", "sq-new.key", "--signature-file", "data.sig", "data.txt")
	s.run(true, "--time", future, "encrypt", "--for-file", "sq-new.key", "--without-signature", "--output", "data.pgp", "data.txt")
	s.run(true, "--time", future, "decrypt", "--recipient-file", "sq-new.key", "--output", "data.out", "data.pgp")
	if got := string(s.read("data.out")); got != "still valid" {
		t.Errorf("sq decrypted %q", got)
	}
	// And for us.
	var msg bytes.Buffer
	if err := e.Encrypt(strings.NewReader("x"), &msg, EncryptOptions{Recipients: [][]byte{u.Public}, Password: []byte("p")}); err != nil {
		t.Errorf("encrypt to sq's key with the new expiry: %v", err)
	}
}

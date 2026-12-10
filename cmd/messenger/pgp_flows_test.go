package main

import (
	"bufio"
	"os"
	"strings"
	"testing"
	"time"

	openpgp_pqc "github.com/gh4rib/pqpg/internal/openpgp-pqc"
)

func TestParseLifetime(t *testing.T) {
	day := 24 * time.Hour
	for in, want := range map[string]time.Duration{
		"": openpgp_pqc.DefaultLifetime, "0": 0, "never": 0, "NEVER": 0,
		"90": 90 * day, "90d": 90 * day, "2w": 14 * day, "18m": 540 * day, "3y": 3 * 365 * day,
	} {
		if got, err := parseLifetime(in); err != nil || got != want {
			t.Errorf("parseLifetime(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, bad := range []string{"-1", "0d", "1x", "y", "1.5y", "100y", "99999999999d"} {
		if got, err := parseLifetime(bad); err == nil {
			t.Errorf("parseLifetime(%q) = %v, want an error", bad, got)
		}
	}
}

// TestOpenPGPFlows drives the OpenPGP menu handlers as a user would. The
// key folders are listed alphabetically: 1 Alice, 2 Bob, 3 Carol.
func TestOpenPGPFlows(t *testing.T) {
	t.Chdir(t.TempDir())
	e := openpgp_pqc.NewEngine()
	run := func(h func(*bufio.Reader, *openpgp_pqc.OpenPGPEngine), input string) string {
		t.Helper()
		return runFlow(t, func(r *bufio.Reader) { h(r, e) }, input)
	}
	writeFile(t, "msg.txt", []byte("hello pgp"))

	t.Run("generate", func(t *testing.T) {
		out := run(handlePGPGenerateKey, lines("Alice", "alice@example.invalid", "1", "1y", testPass, testPass))
		mustContain(t, out, "ML-DSA-65+Ed25519 / ML-KEM-768+X25519", "Expires:", "revocation.asc (revocation certificate)")
		out = run(handlePGPGenerateKey, lines("Bob", "bob@example.invalid", "2", "0", testPass, testPass))
		mustContain(t, out, "ML-DSA-87+Ed448 / ML-KEM-1024+X448", "Expires:     never")
		out = run(handlePGPGenerateKey, lines("Carol", "carol@example.invalid", "1", "", testPass, testPass))
		mustContain(t, out, "Fingerprint:")
		out = run(handlePGPGenerateKey, lines("Alice"))
		mustContain(t, out, "never overwrites keys")
		out = run(handlePGPGenerateKey, lines("Dave", "dave@example.invalid", "1", "5x"))
		mustContain(t, out, "is not a lifetime")
	})

	t.Run("inspect and certify", func(t *testing.T) {
		out := run(handlePGPInspect, lines("1"))
		mustContain(t, out, "1) Alice <alice@example.invalid>", "User ID:     Alice <alice@example.invalid>", "Expires:")

		out = run(handlePGPCertify, lines("2", "no"))
		mustContain(t, out, "Cancelled")
		out = run(handlePGPCertify, lines("2", "yes", "1", testPass))
		mustContain(t, out, "Updated Bob_openpgp_keys/public_key.asc (previous version kept as", "Certified.")
		out = run(handlePGPInspect, lines("2"))
		mustContain(t, out, "certified by Alice <alice@example.invalid>")
	})

	t.Run("messages", func(t *testing.T) {
		out := run(handlePGPEncryptSign, lines("2 3", "n", "1", testPass, "y", "msg.txt"))
		mustContain(t, out, "Encrypted file saved to: msg.txt.pgp")
		out = run(handlePGPDecryptVerify, lines("1", "3", testPass, "1", "msg.txt.pgp"))
		mustContain(t, out, "Signature valid. Decrypted file saved to: decrypted_msg.txt")
		if b := mustRead(t, "decrypted_msg.txt"); string(b) != "hello pgp" {
			t.Fatalf("decrypted %q", b)
		}
		// Bob's signature is not Alice's.
		out = run(handlePGPDecryptVerify, lines("1", "2", testPass, "2", "msg.txt.pgp"))
		mustContain(t, out, "Failed:")
		// A message to keys needs a signer; a key decryption needs a sender.
		out = run(handlePGPEncryptSign, lines("2", "n", ""))
		mustContain(t, out, "always signed")
		out = run(handlePGPDecryptVerify, lines("1", "2", testPass, ""))
		mustContain(t, out, "A sender key is required")
	})

	t.Run("password messages", func(t *testing.T) {
		pw := "message password"
		out := run(handlePGPEncryptSign, lines("", "y", pw, pw, "", "msg.txt"))
		mustContain(t, out, "Encrypted file saved to: msg.txt (1).pgp")
		out = run(handlePGPDecryptVerify, lines("2", pw, "", "no"))
		mustContain(t, out, "cannot tell who wrote the message", "Cancelled")
		out = run(handlePGPDecryptVerify, lines("2", pw, "", "UNSIGNED", "msg.txt (1).pgp"))
		mustContain(t, out, "Decrypted (no signature checked). Saved to: decrypted_msg.txt (1)")
		out = run(handlePGPDecryptVerify, lines("2", "wrong password", "", "UNSIGNED", "msg.txt (1).pgp"))
		mustContain(t, out, "Failed:")
		out = run(handlePGPEncryptSign, lines("", "y", "short", "short"))
		mustContain(t, out, "Password too short")
	})

	t.Run("signatures", func(t *testing.T) {
		out := run(handlePGPDetachedSign, lines("1", testPass, "msg.txt"))
		mustContain(t, out, "Detached signature saved to: msg.txt.sig")
		out = run(handlePGPDetachedVerify, lines("1", "msg.txt", "msg.txt.sig"))
		mustContain(t, out, "Signature valid.")
		out = run(handlePGPDetachedVerify, lines("2", "msg.txt", "msg.txt.sig"))
		mustContain(t, out, "Failed:")
	})

	t.Run("expiry", func(t *testing.T) {
		out := run(handlePGPSetExpiry, lines("3", "soon"))
		mustContain(t, out, "not a lifetime")
		out = run(handlePGPSetExpiry, lines("3", "2y", "wrong"))
		mustContain(t, out, "Changing the expiry failed")
		out = run(handlePGPSetExpiry, lines("3", "2y", testPass))
		mustContain(t, out, "Updated Carol_openpgp_keys/private_key.asc", "Updated Carol_openpgp_keys/public_key.asc", "The key now expires "+time.Now().Add(2*365*24*time.Hour).Format(time.DateOnly))
		out = run(handlePGPInspect, lines("3"))
		mustContain(t, out, time.Now().Add(2*365*24*time.Hour).Format(time.DateOnly))
	})

	t.Run("revocation", func(t *testing.T) {
		// Dave keeps a copy of Carol's key, then gets her certificate.
		pub := mustRead(t, "Carol_openpgp_keys/public_key.asc")
		writeFile(t, "carol-copy.asc", pub)

		out := run(handlePGPRevoke, lines("3", "1", "laptop stolen", "no"))
		mustContain(t, out, "Cancelled")
		out = run(handlePGPRevoke, lines("3", "1", "laptop stolen", "REVOKE", testPass))
		mustContain(t, out, "Updated Carol_openpgp_keys/public_key.asc", "Updated Carol_openpgp_keys/private_key.asc", "Key revoked.")
		out = run(handlePGPInspect, lines("3"))
		mustContain(t, out, "3) Carol <carol@example.invalid>", "REVOKED", `compromised ("laptop stolen")`)

		// A revoked key is offered but refused.
		out = run(handlePGPEncryptSign, lines("3"))
		mustContain(t, out, "[unavailable: revoked]", "cannot be used here: revoked")
		out = run(handlePGPRevoke, lines("3"))
		mustContain(t, out, "cannot be used here: revoked")

		// The pre-generated certificate revokes the copy; Bob's does not.
		out = run(handlePGPApplyRevocation, lines("carol-copy.asc", "Bob_openpgp_keys/revocation.asc"))
		mustContain(t, out, "no revocation signature made by this key")
		out = run(handlePGPApplyRevocation, lines("carol-copy.asc", "Carol_openpgp_keys/revocation.asc"))
		mustContain(t, out, "Updated carol-copy.asc", "now revoked")
		out = run(handlePGPInspect, lines("carol-copy.asc"))
		mustContain(t, out, "REVOKED")
	})
	if _, err := os.Stat("Carol_openpgp_keys/private_key.asc"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(mustRead(t, "carol-copy.asc")), "PRIVATE KEY") {
		t.Fatal("the contact copy gained private key material")
	}
}

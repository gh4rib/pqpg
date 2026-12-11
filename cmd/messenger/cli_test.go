package main

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/gh4rib/pqpg/internal/identity"
	"github.com/gh4rib/pqpg/internal/pqkey"
)

// pqpg runs one command line and returns the exit status, stdout and stderr.
func pqpg(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	status := runCLI(args, strings.NewReader(stdin), &out, &errOut, nil)
	return status, out.String(), errOut.String()
}

// mustRun runs a command that must succeed and returns its stdout.
func mustRun(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	status, out, errOut := pqpg(t, stdin, args...)
	if status != 0 {
		t.Fatalf("pqpg %s: status %d\n%s", strings.Join(args, " "), status, errOut)
	}
	return out
}

// mustFail runs a command that must exit with status and mention want.
func mustFail(t *testing.T, status int, want, stdin string, args ...string) string {
	t.Helper()
	got, out, errOut := pqpg(t, stdin, args...)
	if got != status {
		t.Fatalf("pqpg %s: status %d, want %d\n%s", strings.Join(args, " "), got, status, errOut)
	}
	if !strings.Contains(errOut, want) {
		t.Fatalf("pqpg %s: stderr lacks %q:\n%s", strings.Join(args, " "), want, errOut)
	}
	return out
}

func TestCLI(t *testing.T) {
	t.Chdir(t.TempDir())
	writeFile(t, "a.pw", []byte(testPass+"\n"))
	writeFile(t, "b.pw", []byte("bob's passphrase\r\n"))
	a := []string{"--passphrase-file", "a.pw"}
	b := []string{"--passphrase-file", "b.pw"}
	args := func(base []string, more ...string) []string { return append(append([]string{}, base...), more...) }

	fpA := strings.TrimSpace(mustRun(t, "", args([]string{"gen-key", "--name", "Alice", "--email", "alice@example.invalid"}, a...)...))
	mustRun(t, "", args([]string{"gen-key", "--name", "Bob", "--email", "bob@example.invalid", "--suite", "1", "--lifetime", "1y"}, b...)...)
	if len(fpA) != 64 {
		t.Fatalf("gen-key printed %q, want a fingerprint", fpA)
	}
	mustFail(t, 1, "exists", "", args([]string{"gen-key", "--name", "Alice", "--email", "x@example.invalid"}, a...)...)

	t.Run("usage", func(t *testing.T) {
		mustFail(t, 2, "unknown command", "", "frob")
		mustFail(t, 2, "--name and --email are required", "", "gen-key", "--name", "X")
		mustFail(t, 2, "at least one -r", "", args([]string{"encrypt", "-k", "Alice"}, a...)...)
		mustFail(t, 2, "unknown compression", "", "encrypt", "-r", "Bob", "-z", "lzma")
		mustFail(t, 2, "2 identities here", "", args([]string{"export"}, a...)...)
		mustFail(t, 2, "expected 1 to 1 arguments", "", "inspect")
		mustFail(t, 1, "no passphrase", "", "contacts", "-k", "Alice")
		mustFail(t, 2, "only one of", "", "contacts", "-k", "Alice", "--passphrase-fd", "0", "--passphrase-file", "a.pw")
		mustFail(t, 1, "wrong passphrase", "", args([]string{"contacts", "-k", "Alice"}, b...)...)
		if s, out, _ := pqpg(t, "", "help"); s != 0 || !strings.Contains(out, "vault-unlock") {
			t.Fatalf("help: status %d\n%s", s, out)
		}
		for _, v := range []string{"version", "--version"} {
			if s, out, _ := pqpg(t, "", v); s != 0 || out != "pqpg 2.1.1\n" {
				t.Fatalf("%s: status %d, %q", v, s, out)
			}
		}
	})

	list := mustRun(t, "", "list-keys")
	mustContain(t, list, fpA+"  keys_Alice  Alice <alice@example.invalid>", "keys_Bob  Bob <bob@example.invalid>")
	writeFile(t, "bob.asc", []byte(mustRun(t, "", "export", "-k", "Bob")))
	mustContain(t, mustRun(t, "", "inspect", "bob.asc"), "User ID:     Bob <bob@example.invalid>", "Status:      valid")
	mustRun(t, "", args([]string{"import", "-k", "Alice", "bob.asc"}, a...)...)
	mustRun(t, "", args([]string{"import", "-k", "keys_Bob", "keys_Alice"}, b...)...)
	mustContain(t, mustRun(t, "", args([]string{"contacts", "-k", "Alice"}, a...)...), "Bob <bob@example.invalid>")

	plain := strings.Repeat("attack at dawn\n", 5000)
	writeFile(t, "msg.txt", []byte(plain))

	t.Run("encrypt and decrypt", func(t *testing.T) {
		mustRun(t, "", args([]string{"encrypt", "-k", "Alice", "-r", "BOB@example.invalid", "-r", fpA[48:], "msg.txt"}, a...)...)
		armored := string(mustRead(t, "msg.txt.asc"))
		if !strings.HasPrefix(armored, "-----BEGIN PQPG MESSAGE-----") {
			t.Fatalf("not an armored message:\n%.80s", armored)
		}
		mustFail(t, 1, "already exists", "", args([]string{"encrypt", "-k", "Alice", "-r", "Bob", "msg.txt"}, a...)...)

		out := mustRun(t, armored, args([]string{"decrypt", "-k", "Bob"}, b...)...)
		if out != plain {
			t.Fatal("Bob decrypted something else")
		}
		// Alice was a recipient too; she writes to a file.
		mustRun(t, "", args([]string{"decrypt", "-k", "Alice", "-o", "out.txt", "msg.txt.asc"}, a...)...)
		if string(mustRead(t, "out.txt")) != plain {
			t.Fatal("Alice decrypted something else")
		}
		if out := mustFail(t, 1, "replay refused", armored, args([]string{"decrypt", "-k", "Bob"}, b...)...); out != "" {
			t.Fatal("a replayed message wrote output")
		}

		// stdin to stdout, without compression; status line on stderr.
		ct := mustRun(t, "short", args([]string{"encrypt", "-k", "Bob", "-r", "Alice", "-z", "none"}, b...)...)
		s, out, errOut := pqpg(t, ct, args([]string{"decrypt", "-k", "Alice"}, a...)...)
		if s != 0 || out != "short" {
			t.Fatalf("decrypt from stdin: status %d, output %q\n%s", s, out, errOut)
		}
		mustContain(t, errOut, "good signature from Bob <bob@example.invalid>")

		// A changed message releases nothing.
		ct = mustRun(t, plain, args([]string{"encrypt", "-k", "Bob", "-r", "Alice"}, b...)...)
		lines := strings.Split(ct, "\n")
		mid := lines[len(lines)/2]
		lines[len(lines)/2] = strings.Map(func(r rune) rune {
			if r == 'A' {
				return 'B'
			}
			return r
		}, mid)
		if lines[len(lines)/2] == mid {
			lines[len(lines)/2] = "B" + mid[1:]
		}
		if out := mustFail(t, 1, "", strings.Join(lines, "\n"), args([]string{"decrypt", "-k", "Alice"}, a...)...); out != "" {
			t.Fatal("a changed message wrote output")
		}
		// Not for Bob: Bob is no recipient.
		mustFail(t, 1, "", ct, args([]string{"decrypt", "-k", "Bob"}, b...)...)
	})

	t.Run("recipients", func(t *testing.T) {
		mustFail(t, 1, "no key matches", "x", args([]string{"encrypt", "-k", "Alice", "-r", "carol"}, a...)...)
		// Part of a name or address might mean somebody else.
		for _, part := range []string{"Bo", "bob@", "example.invalid"} {
			mustFail(t, 1, "similar: ", "x", args([]string{"encrypt", "-k", "Alice", "-r", part}, a...)...)
		}
		mustRun(t, "x", args([]string{"encrypt", "-k", "Alice", "-r", "Bob <bob@example.invalid>"}, a...)...)
		// Importing your own key does not make you match twice.
		mustRun(t, "", args([]string{"import", "-k", "Alice", "keys_Alice"}, a...)...)
		for _, me := range []string{"Alice", fpA} {
			mustRun(t, "x", args([]string{"encrypt", "-k", "Alice", "-r", me}, a...)...)
		}
		// A key file need not be imported.
		mustRun(t, "x", args([]string{"encrypt", "-k", "Alice", "-r", "bob.asc"}, a...)...)
	})

	t.Run("robustness", func(t *testing.T) {
		// A folder with a contact's name does not take the contact's place.
		if err := os.MkdirAll("Bob", 0o700); err != nil {
			t.Fatal(err)
		}
		writeFile(t, "Bob/public_key.asc", mustRead(t, "keys_Alice/public/public_key.asc"))
		_, _, errOut := pqpg(t, "x", args([]string{"encrypt", "-k", "Alice", "-r", "Bob"}, a...)...)
		mustContain(t, errOut, "encrypted to Bob <bob@example.invalid>")

		// The passphrase on the first line of stdin, the data after it.
		ct := mustRun(t, testPass+"\ndata", "encrypt", "-k", "Alice", "-r", "Alice", "--passphrase-fd", "0")
		if out := mustRun(t, ct, args([]string{"decrypt", "-k", "Alice"}, a...)...); out != "data" {
			t.Fatalf("decrypted %q", out)
		}
		// Space around a passphrase is ignored, as in the menu.
		writeFile(t, "sp.pw", []byte("  "+testPass+" \n"))
		mustRun(t, "", "contacts", "-k", "Alice", "--passphrase-file", "sp.pw")

		mustFail(t, 2, "not defined: -bogus", "", "list-keys", "-bogus")
		mustFail(t, 1, "stat -x", "", "inspect", "--", "-x")
		if s, out, _ := pqpg(t, "", "encrypt", "-h"); s != 0 || !strings.Contains(out, "passphrase-file") {
			t.Fatalf("-h: status %d\n%s", s, out)
		}
	})

	t.Run("sign and verify", func(t *testing.T) {
		mustRun(t, "", args([]string{"sign", "-k", "Alice", "msg.txt"}, a...)...)
		mustFail(t, 1, "already exists", "", args([]string{"sign", "-k", "Alice", "msg.txt"}, a...)...)
		writeFile(t, "alice.asc", []byte(mustRun(t, "", "export", "-k", "Alice")))
		_, _, errOut := pqpg(t, "", "verify", "--signer", "alice.asc", "msg.txt.pqc_sig")
		mustContain(t, errOut, "good signature from Alice <alice@example.invalid>")
		mustRun(t, "", "verify", "--signer", "Alice", "msg.txt.pqc_sig", "msg.txt")
		mustFail(t, 1, "does not belong to Bob", "", "verify", "--signer", "bob.asc", "msg.txt.pqc_sig")
		writeFile(t, "other.txt", []byte(plain+"!"))
		mustFail(t, 1, "bad signature", "", "verify", "--signer", "Alice", "msg.txt.pqc_sig", "other.txt")
		mustFail(t, 2, "--signer is required", "", "verify", "msg.txt.pqc_sig")
	})

	t.Run("vault", func(t *testing.T) {
		mustRun(t, "", args([]string{"vault-lock", "-k", "Bob", "msg.txt"}, b...)...)
		if out := mustRun(t, "", args([]string{"vault-unlock", "-k", "Bob", "msg.txt.pq_vault"}, b...)...); out != plain {
			t.Fatal("vault round trip failed")
		}
		mustFail(t, 1, "", "", args([]string{"vault-unlock", "-k", "Alice", "msg.txt.pq_vault"}, a...)...)
		mustFail(t, 1, "is a folder", "", args([]string{"vault-lock", "-k", "Bob", "keys_Bob"}, b...)...)
	})

	t.Run("stateful", func(t *testing.T) {
		lms := suiteID(t, "Hybrid-ML-KEM-768+X25519", "LMS_H10_W4", "ChaCha20-Poly1305", "SHA3-512")
		mustRun(t, "", args([]string{"gen-key", "--name", "Rel", "--email", "rel@example.invalid", "--suite", lms}, a...)...)
		mustFail(t, 1, "", "x", args([]string{"encrypt", "-k", "Rel", "-r", "Bob"}, a...)...)
		mustRun(t, "", args([]string{"sign", "-k", "Rel", "msg.txt"}, a...)...)
		if _, err := os.Stat("msg.txt.lms_sig"); err != nil {
			t.Fatal(err)
		}
		mustRun(t, "", "verify", "--signer", "keys_Rel", "msg.txt.lms_sig")
	})
}

// TestFindProfileAmbiguous: a name that two keys share is refused, their
// addresses are not.
func TestFindProfileAmbiguous(t *testing.T) {
	t.Chdir(t.TempDir())
	prof := func(email string) *identity.Profile {
		id := "Bob <" + email + ">"
		return &identity.Profile{Name: "Bob", Email: email, Key: &pqkey.Key{UserID: id}}
	}
	one, two := prof("bob@example.invalid"), prof("bob@example.net")
	cands := []*identity.Profile{one, two}
	if _, err := findProfile("bob", cands); err == nil || !strings.Contains(err.Error(), "matches 2 keys") {
		t.Errorf("shared name: %v", err)
	}
	if p, err := findProfile("BOB@example.net", cands); err != nil || p != two {
		t.Errorf("address: %v, %v", p, err)
	}
}

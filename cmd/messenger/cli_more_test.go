package main

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"os"
	"strings"
	"testing"
	"time"
)

func TestPrintable(t *testing.T) {
	if got := printable("Al\x1b[31mice\u009b\u202eé\n"); strings.ContainsAny(got, "\x1b\u009b\u202e\n") || !strings.Contains(got, "é") {
		t.Fatalf("got %q", got)
	}
}

func TestCLIRevoke(t *testing.T) {
	t.Chdir(t.TempDir())
	writeFile(t, "a.pw", []byte(testPass))
	pw := []string{"--passphrase-file", "a.pw"}
	run := func(more ...string) []string { return append(more, pw...) }
	for _, n := range []string{"Alice", "Bob"} {
		mustRun(t, "", run("gen-key", "--name", n, "--email", strings.ToLower(n)+"@example.invalid")...)
	}
	mustFail(t, 2, "--lifetime is required", "", run("set-expiry", "-k", "Alice")...)
	mustFail(t, 2, "not a lifetime", "", run("set-expiry", "-k", "Alice", "--lifetime", "soon")...)
	_, _, errOut := pqpg(t, "", run("set-expiry", "-k", "Alice", "--lifetime", "90d")...)
	mustContain(t, errOut, "the identity now expires "+time.Now().Add(90*24*time.Hour).Format(time.DateOnly),
		"updated keys_Alice/private/public_key.asc", "updated keys_Alice/public/public_key.asc")
	mustContain(t, mustRun(t, "", "inspect", "keys_Alice"), time.Now().Add(90*24*time.Hour).Format(time.DateOnly))
	_, _, errOut = pqpg(t, "", run("set-expiry", "-k", "Alice", "--lifetime", "0")...)
	mustContain(t, errOut, "the identity now never expires")
	mustFail(t, 2, "--reason must be", "", run("revoke", "-k", "Alice", "--yes")...)
	mustFail(t, 2, "cannot be undone", "", run("revoke", "-k", "Alice", "--reason", "retired")...)
	if strings.Contains(mustRun(t, "", "list-keys"), "revoked") {
		t.Fatal("a refused revocation revoked the key")
	}
	mustRun(t, "", run("revoke", "-k", "Alice", "--reason", "retired", "--text", "bye", "--yes")...)
	mustContain(t, mustRun(t, "", "inspect", "keys_Alice"), "Status:      revoked", `"bye"`)
	mustFail(t, 1, "revoked", "x", run("encrypt", "-k", "Bob", "-r", "keys_Alice/public/public_key.asc")...)
	mustFail(t, 1, "revoked", "", run("set-expiry", "-k", "Alice", "--lifetime", "1y")...)

	// Bob's stored certificate revokes his key, not Alice's.
	cert := "keys_Bob/private/revocation.asc"
	mustFail(t, 1, "", "", "apply-revocation", "Alice", cert)
	mustRun(t, "", "apply-revocation", "Bob", cert)
	for _, d := range []string{"private", "public"} {
		mustContain(t, mustRun(t, "", "inspect", "keys_Bob/"+d), "revoked")
	}
}

// wavCarrier is a 16-bit mono PCM WAV file with n samples.
func wavCarrier(n int) []byte {
	var b bytes.Buffer
	le := func(v any) { _ = binary.Write(&b, binary.LittleEndian, v) }
	b.WriteString("RIFF")
	le(uint32(36 + 2*n))
	b.WriteString("WAVEfmt ")
	le(uint32(16))
	le([]uint16{1, 1})
	le([]uint32{44100, 88200})
	le([]uint16{2, 16})
	b.WriteString("data")
	le(uint32(2 * n))
	for i := range n {
		le(int16(i*37%20000 - 10000))
	}
	return b.Bytes()
}

func TestCLIStego(t *testing.T) {
	t.Chdir(t.TempDir())
	img := image.NewNRGBA(image.Rect(0, 0, 64, 64))
	for i := range 64 * 64 {
		img.Set(i%64, i/64, color.NRGBA{uint8(i), uint8(i / 3), uint8(i / 7), 255})
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	writeFile(t, "pic.png", b.Bytes())
	writeFile(t, "snd.wav", wavCarrier(40000))
	payload := strings.Repeat("hidden ", 100)
	writeFile(t, "p", []byte(payload))

	for _, c := range []struct{ carrier, out string }{
		{"pic.png", "pic_stego.png"}, {"pic.png", "x.bmp"}, {"snd.wav", "snd_stego.wav"}, {"snd.wav", "x.aiff"},
	} {
		args := []string{"stego-hide", "p", c.carrier}
		if strings.HasPrefix(c.out, "x.") {
			args = append(args, "-o", c.out)
		}
		mustRun(t, "", args...)
		if got := mustRun(t, "", "stego-extract", c.out); got != payload {
			t.Errorf("%s: extracted %d bytes, want %d", c.out, len(got), len(payload))
		}
		mustFail(t, 1, "already exists", "", args...)
	}
	mustFail(t, 1, "does not fit the carrier", "", "stego-hide", "-o", "y.jpg", "p", "pic.png")
	writeFile(t, "big", make([]byte, 1<<20))
	mustFail(t, 1, "", "", "stego-hide", "-o", "z.png", "big", "pic.png")
	if _, err := os.Stat("z.png"); err == nil {
		t.Error("a failed embedding left a file")
	}
}

func TestCLIPGP(t *testing.T) {
	t.Chdir(t.TempDir())
	writeFile(t, "a.pw", []byte(testPass+"\n"))
	writeFile(t, "m.pw", []byte("message password\n"))
	pw := []string{"--passphrase-file", "a.pw"}
	run := func(more ...string) []string { return append(more, pw...) }

	fp := strings.TrimSpace(mustRun(t, "", run("pgp-gen-key", "--name", "Ann", "--email", "ann@example.invalid")...))
	mustRun(t, "", run("pgp-gen-key", "--name", "Ben", "--email", "ben@example.invalid", "--high", "--lifetime", "1y")...)
	mustRun(t, "", "pgp-gen-key", "--name", "Open", "--email", "open@example.invalid", "--unprotected")
	mustFail(t, 1, "exists", "", run("pgp-gen-key", "--name", "Ann", "--email", "x@example.invalid")...)
	mustContain(t, mustRun(t, "", "pgp-list-keys"), fp+"  Ann_openpgp_keys  Ann <ann@example.invalid>")
	writeFile(t, "ann.asc", []byte(mustRun(t, "", "pgp-export", "-k", "Ann")))
	mustContain(t, mustRun(t, "", "pgp-inspect", "ann.asc"), fp, "public key")
	if out := mustFail(t, 1, "holds a private key", "", "pgp-export", "-k", "Ann_openpgp_keys/private_key.asc"); out != "" {
		t.Fatal("a private key was printed")
	}

	plain := strings.Repeat("attack at dawn\n", 5000)
	writeFile(t, "f.txt", []byte(plain))

	t.Run("messages", func(t *testing.T) {
		mustFail(t, 2, "choose one with -k", "", run("pgp-encrypt", "-r", "Ben", "f.txt")...)
		mustRun(t, "", run("pgp-encrypt", "-k", "Ann", "-r", "Ben", "f.txt")...)
		ct := string(mustRead(t, "f.txt.pgp"))
		mustFail(t, 1, "already exists", "", run("pgp-encrypt", "-k", "Ann", "-r", "Ben", "f.txt")...)
		for _, k := range []string{"Ann", "Ben"} { // Ann encrypted to herself too
			if out := mustRun(t, ct, run("pgp-decrypt", "-k", k, "--signer", "ann.asc")...); out != plain {
				t.Errorf("%s decrypted something else", k)
			}
		}
		for _, args := range [][]string{
			{"-k", "Ben", "--signer", "Ben"},  // another signer
			{"-k", "Open", "--signer", "Ann"}, // not a recipient
		} {
			if out := mustFail(t, 1, "", ct, run(append([]string{"pgp-decrypt"}, args...)...)...); out != "" {
				t.Errorf("%v: output released", args)
			}
		}
		mustFail(t, 2, "--signer is required", ct, run("pgp-decrypt", "-k", "Ben")...)

		// --no-self; an unprotected signing key.
		writeFile(t, "empty", nil)
		ct = mustRun(t, "x", "pgp-encrypt", "-k", "Open", "-r", "Ben", "--no-self", "--passphrase-file", "empty")
		mustFail(t, 1, "", ct, "pgp-decrypt", "-k", "Open", "--signer", "Open", "--passphrase-file", "empty")
		mustRun(t, ct, run("pgp-decrypt", "-k", "Ben", "--signer", "Open")...)

		// Password messages.
		ct = mustRun(t, "pw", "pgp-encrypt", "--unsigned", "--password-file", "m.pw")
		if out := mustRun(t, ct, "pgp-decrypt", "--unsigned", "--password-file", "m.pw"); out != "pw" {
			t.Errorf("password message: %q", out)
		}
		mustFail(t, 1, "", ct, "pgp-decrypt", "--unsigned", "--password-file", "a.pw")
		mustFail(t, 2, "only for a password message", ct, run("pgp-decrypt", "-k", "Ben", "--unsigned")...)
		mustFail(t, 2, "always signed", "", "pgp-encrypt", "--unsigned", "-r", "Ben", "f.txt")
	})

	t.Run("signatures", func(t *testing.T) {
		mustRun(t, "", run("pgp-sign", "-k", "Ann", "f.txt")...)
		_, _, errOut := pqpg(t, "", "pgp-verify", "--signer", "Ann", "f.txt.sig")
		mustContain(t, errOut, "good signature from Ann <ann@example.invalid>", fp)
		mustFail(t, 1, "", "", "pgp-verify", "--signer", "Ben", "f.txt.sig")
		writeFile(t, "g.txt", []byte(plain+"!"))
		mustFail(t, 1, "", "", "pgp-verify", "--signer", "Ann", "f.txt.sig", "g.txt")

		signed := mustRun(t, "hello\n- dash", run("pgp-clearsign", "-k", "Ann")...)
		mustContain(t, mustRun(t, signed, "pgp-verify-clear", "--signer", "Ann"), "hello", "- dash")
		if out := mustFail(t, 1, "", strings.Replace(signed, "hello", "hallo", 1), "pgp-verify-clear", "--signer", "Ann"); out != "" {
			t.Error("a changed message was printed")
		}
	})

	t.Run("certify and revoke", func(t *testing.T) {
		mustFail(t, 2, fp, "", run("pgp-certify", "-k", "Ben", "ann.asc")...)
		mustRun(t, "", run("pgp-certify", "-k", "Ben", "--yes", "ann.asc")...)
		mustContain(t, mustRun(t, "", "pgp-inspect", "ann.asc"), "certified by Ben")
		mustFail(t, 2, "--lifetime is required", "", run("pgp-set-expiry", "-k", "Ann")...)
		mustFail(t, 2, "not a lifetime", "", run("pgp-set-expiry", "-k", "Ann", "--lifetime", "soon")...)
		_, _, errOut := pqpg(t, "", run("pgp-set-expiry", "-k", "Ann", "--lifetime", "0")...)
		mustContain(t, errOut, "never expires", "updated Ann_openpgp_keys/private_key.asc", "updated Ann_openpgp_keys/public_key.asc")
		mustContain(t, mustRun(t, "", "pgp-list-keys"), "no expiry")
		mustRun(t, "", run("pgp-set-expiry", "-k", "Ann", "--lifetime", "90d")...)
		mustContain(t, mustRun(t, "", "pgp-inspect", "Ann"), time.Now().Add(90*24*time.Hour).Format(time.DateOnly))
		mustFail(t, 2, "cannot be undone", "", run("pgp-revoke", "-k", "Ann", "--reason", "retired")...)
		mustRun(t, "", run("pgp-revoke", "-k", "Ann", "--reason", "retired", "--yes")...)
		mustContain(t, mustRun(t, "", "pgp-list-keys"), "REVOKED")
		mustFail(t, 1, "", "x", run("pgp-encrypt", "-k", "Ben", "-r", "Ann")...)
		mustFail(t, 1, "", "", "pgp-apply-revocation", "Ben", "Open_openpgp_keys/revocation.asc")
		mustRun(t, "", "pgp-apply-revocation", "Ben", "Ben_openpgp_keys/revocation.asc")
		mustFail(t, 1, "", "", run("pgp-set-expiry", "-k", "Ben", "--lifetime", "1y")...)
		for _, f := range []string{"public_key.asc", "private_key.asc"} {
			mustContain(t, mustRun(t, "", "pgp-inspect", "Ben_openpgp_keys/"+f), "REVOKED")
		}
	})
}

// TestChangePassphrase: from the command line and the menu.
func TestChangePassphrase(t *testing.T) {
	t.Chdir(t.TempDir())
	writeFile(t, "old.pw", []byte(testPass+"\n"))
	writeFile(t, "new.pw", []byte("new one\n"))
	writeFile(t, "empty.pw", nil)
	mustRun(t, "", "gen-key", "--name", "Alice", "--email", "alice@example.invalid", "--passphrase-file", "old.pw")
	vault := mustRun(t, "data", "vault-lock", "-k", "Alice", "--passphrase-file", "old.pw", "-")

	change := func(old, pass string) []string {
		return []string{"change-passphrase", "-k", "Alice", "--passphrase-file", old, "--new-passphrase-file", pass}
	}
	mustFail(t, 1, "wrong passphrase", "", change("new.pw", "old.pw")...)
	mustFail(t, 1, "empty passphrase", "", change("old.pw", "empty.pw")...)
	mustFail(t, 1, "no new-passphrase", "", "change-passphrase", "-k", "Alice", "--passphrase-file", "old.pw")
	mustRun(t, "", change("old.pw", "new.pw")...)
	mustFail(t, 1, "wrong passphrase", "", "contacts", "-k", "Alice", "--passphrase-file", "old.pw")
	if out := mustRun(t, vault, "vault-unlock", "-k", "Alice", "--passphrase-file", "new.pw", "-"); out != "data" {
		t.Fatalf("vault: %q", out)
	}
	// Both on stdin, one per line.
	mustRun(t, "new one\nthird\n", "change-passphrase", "-k", "Alice", "--passphrase-fd", "0", "--new-passphrase-fd", "0")

	menu := func(l ...string) string {
		return runFlow(t, handleChangePassphrase, lines(append([]string{"keys_Alice/private"}, l...)...))
	}
	mustContain(t, menu("third", "a", "b"), "do not match. Nothing was changed")
	mustContain(t, menu("wrong", "a", "a"), "[-] Changing the passphrase failed")
	mustContain(t, menu("third", testPass, testPass), "[+] Done", "backups")
	mustRun(t, "", "contacts", "-k", "Alice", "--passphrase-file", "old.pw")
}

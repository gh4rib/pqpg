package main

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/gh4rib/pqpg/internal/crypto"
	openpgp_pqc "github.com/gh4rib/pqpg/internal/openpgp-pqc"
)

// Tests for the user features no other test drives: the Tink AEAD suites end
// to end, identity generation from the OQS menu, the OpenPGP cleartext menu
// and the encyclopedia. They use fast algorithms so that go test stays
// cheap.

// messageAEADName returns the name of the AEAD in an armored PQPG MESSAGE:
// the second octet of its encrypted-data packet (tag 18).
func messageAEADName(t *testing.T, armored string) string {
	t.Helper()
	var b64 strings.Builder
	in := false
	for _, l := range strings.Split(armored, "\n") {
		l = strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(l, "-----BEGIN "):
			in = true
		case strings.HasPrefix(l, "-----END "):
			in = false
		case in && l != "" && !strings.Contains(l, ": ") && !strings.HasPrefix(l, "="):
			b64.WriteString(l)
		}
	}
	raw, err := base64.StdEncoding.DecodeString(b64.String())
	if err != nil {
		t.Fatalf("armor: %v", err)
	}
	for len(raw) > 2 {
		tag, l0 := raw[0]&0x3F, int(raw[1])
		var hdr, n int
		switch {
		case l0 < 192:
			hdr, n = 2, l0
		case l0 < 224:
			hdr, n = 3, (l0-192)<<8+int(raw[2])+192
		case l0 == 255:
			hdr, n = 6, int(raw[2])<<24|int(raw[3])<<16|int(raw[4])<<8|int(raw[5])
		default: // a partial length: the body starts right after
			hdr = 2
		}
		if tag == 18 {
			a, ok := crypto.AEADByID(crypto.AEADAlgo(raw[hdr+1]))
			if !ok {
				t.Fatalf("unknown AEAD %d", raw[hdr+1])
			}
			return a.Name
		}
		if l0 >= 224 && l0 < 255 {
			t.Fatal("partial length before the encrypted data")
		}
		raw = raw[hdr+n:]
	}
	t.Fatal("no encrypted data packet")
	return ""
}

// TestTinkSuites: identities on the three Tink AEADs send each other
// messages that use that AEAD, sign, and lock vaults.
func TestTinkSuites(t *testing.T) {
	t.Chdir(t.TempDir())
	writeFile(t, "a.pw", []byte(testPass))
	pw := []string{"--passphrase-file", "a.pw"}
	run := func(more ...string) []string { return append(more, pw...) }
	people := []struct{ name, aead string }{
		{"Gcm", "Tink-AES-256-GCM-SIV"},
		{"Siv", "Tink-AES-256-SIV"},
		{"Ctr", "Tink-AES-256-CTR-HMAC-SHA256"},
	}
	for _, p := range people {
		var id string
		for _, s := range crypto.Suites(crypto.EngineCore) {
			if _, sig, aead, _ := s.Names(); aead == p.aead && strings.Contains(sig, "ML-DSA") {
				id = fmt.Sprint(s.ID)
				break
			}
		}
		if id == "" {
			t.Fatalf("no Core suite with %s and ML-DSA", p.aead)
		}
		mustRun(t, "", run("gen-key", "--name", p.name, "--email", strings.ToLower(p.name)+"@example.invalid", "--suite", id)...)
	}
	for _, p := range people {
		for _, q := range people {
			if p != q {
				mustRun(t, "", run("import", "-k", p.name, "keys_"+q.name+"/public")...)
			}
		}
	}
	// A message to one recipient uses the recipient's AEAD.
	for i, from := range people {
		to := people[(i+1)%len(people)]
		text := "from " + from.name + " to " + to.name
		msg := mustRun(t, text, run("encrypt", "-k", from.name, "-r", to.name)...)
		if got := messageAEADName(t, msg); got != to.aead {
			t.Errorf("message to %s uses %s, want %s", to.name, got, to.aead)
		}
		if got := mustRun(t, msg, run("decrypt", "-k", to.name)...); got != text {
			t.Errorf("%s decrypted %q", to.name, got)
		}
	}
	writeFile(t, "notes.txt", []byte("vault"))
	for _, p := range people {
		mustRun(t, "", run("vault-lock", "-k", p.name, "-o", p.name+".pq_vault", "notes.txt")...)
		if got := mustRun(t, "", run("vault-unlock", "-k", p.name, p.name+".pq_vault")...); got != "vault" {
			t.Errorf("%s vault: %q", p.name, got)
		}
	}
	mustRun(t, "", run("sign", "-k", "Gcm", "notes.txt")...)
	mustRun(t, "", "verify", "--signer", "keys_Gcm/public", "notes.txt.pqc_sig")
}

// TestOQSMenuGenerate: the OQS menu makes OQS identities, which then send
// and receive.
func TestOQSMenuGenerate(t *testing.T) {
	if !crypto.OQSAvailable {
		t.Skip("this build has no liboqs")
	}
	t.Chdir(t.TempDir())
	suite := func(aead string) string {
		for _, s := range crypto.Suites(crypto.EngineOQS) {
			if k, sig, a, _ := s.Names(); a == aead && strings.Contains(k, "ML-KEM") && strings.Contains(sig, "ML-DSA") {
				return fmt.Sprint(s.ID)
			}
		}
		t.Fatalf("no OQS ML-KEM/ML-DSA suite with %s", aead)
		return ""
	}
	gen := func(name, id string) {
		out := runFlow(t, func(r *bufio.Reader) { generateIdentity(r, crypto.EngineOQS) },
			lines(name, strings.ToLower(name)+"@example.invalid", "", "90d", testPass, testPass, id))
		mustContain(t, out, "[+] Identity created", "(oqs engine)")
	}
	gen("Olga", suite("Tink-AES-256-CTR-HMAC-SHA256"))
	gen("Oscar", suite("AES-256-GCM"))
	// A Core suite is refused in the OQS menu.
	core := crypto.Suites(crypto.EngineCore)[0]
	out := runFlow(t, func(r *bufio.Reader) { generateIdentity(r, crypto.EngineOQS) },
		lines("Cora", "cora@example.invalid", "", "", testPass, testPass, fmt.Sprint(core.ID), "q"))
	mustContain(t, out, "belongs to the core engine")

	writeFile(t, "a.pw", []byte(testPass))
	pw := []string{"--passphrase-file", "a.pw"}
	mustRun(t, "", append([]string{"import", "-k", "Oscar", "keys_Olga/public"}, pw...)...)
	mustRun(t, "", append([]string{"import", "-k", "Olga", "keys_Oscar/public"}, pw...)...)
	msg := mustRun(t, "to Olga", append([]string{"encrypt", "-k", "Oscar", "-r", "Olga"}, pw...)...)
	if got := messageAEADName(t, msg); got != "Tink-AES-256-CTR-HMAC-SHA256" {
		t.Errorf("message uses %s", got)
	}
	if got := mustRun(t, msg, append([]string{"decrypt", "-k", "Olga"}, pw...)...); got != "to Olga" {
		t.Errorf("decrypted %q", got)
	}
}

// TestOpenPGPCleartextMenu signs a line from the menu and verifies it,
// unchanged and changed.
func TestOpenPGPCleartextMenu(t *testing.T) {
	t.Chdir(t.TempDir())
	e := openpgp_pqc.NewEngine()
	run := func(h func(*bufio.Reader, *openpgp_pqc.OpenPGPEngine), input string) string {
		t.Helper()
		return runFlow(t, func(r *bufio.Reader) { h(r, e) }, input)
	}
	run(handlePGPGenerateKey, lines("Alice", "alice@example.invalid", "1", "1y", testPass, testPass))
	out := run(handlePGPCleartextSign, lines("1", testPass, "release 1.0 is ready"))
	start, end := strings.Index(out, "-----BEGIN PGP SIGNED MESSAGE-----"), strings.Index(out, "-----END PGP SIGNATURE-----")
	if start < 0 || end < 0 {
		t.Fatalf("no signed message:\n%s", out)
	}
	signed := out[start : end+len("-----END PGP SIGNATURE-----")]
	out = run(handlePGPCleartextVerify, "1\n"+signed+"\n")
	mustContain(t, out, "[+] Signature valid", "release 1.0 is ready")
	out = run(handlePGPCleartextVerify, "1\n"+strings.Replace(signed, "release 1.0", "release 6.6", 1)+"\n")
	mustContain(t, out, "[-] Failed")
	if strings.Contains(out, "release 6.6 is ready\n---") {
		t.Error("a changed message was shown as signed")
	}
}

// TestEncyclopedia opens every section and returns.
func TestEncyclopedia(t *testing.T) {
	out := runFlow(t, showEncyclopedia, lines("1", "", "2", "", "3", "", "4", "", "5", "", "99"))
	mustContain(t, out, "ML-KEM", "ML-DSA", "LMS", "Tink-AES-256-CTR-HMAC-SHA256", "SHA-2 (256/384/512)")
	if _, err := os.Stat("."); err != nil {
		t.Fatal(err)
	}
}

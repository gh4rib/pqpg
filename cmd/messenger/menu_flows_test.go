package main

import (
	"bufio"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gh4rib/pqpg/internal/crypto"
	openpgp_pqc "github.com/gh4rib/pqpg/internal/openpgp-pqc"
)

// TestMissingCanaryMenu: in the menu a stateful key without its anti-rollback
// record signs only after ACCEPT.
func TestMissingCanaryMenu(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	lms := suiteID(t, "Hybrid-ML-KEM-768+X25519", "LMS_H10_W4", "ChaCha20-Poly1305", "SHA3-512")
	writeFile(t, "a.pw", []byte(testPass))
	mustRun(t, "", "gen-key", "--name", "Rel", "--email", "r@example.invalid", "--suite", lms, "--passphrase-file", "a.pw")
	writeFile(t, "msg.txt", []byte("release"))
	const key = "keys_Rel/private"
	sign := func(l ...string) string {
		return runFlow(t, handleStatefulDetachedSign, lines(append([]string{key, testPass, "msg.txt"}, l...)...))
	}
	mustContain(t, sign(), "Signature saved to: msg.txt.lms_sig")
	mustContain(t, runFlow(t, handleStatefulDetachedSign, lines(key, "wrong", "msg.txt")), "No signature was released")
	mustContain(t, runFlow(t, handleStatefulDetachedSign, lines(key, testPass, "missing")), "No signature was released")

	forget := func() {
		t.Helper()
		if err := os.Remove(filepath.Join(key, "pqpg_system_canary.asc")); err != nil {
			t.Fatal(err)
		}
		if err := os.RemoveAll(filepath.Join(os.Getenv("XDG_STATE_HOME"), "pqpg")); err != nil {
			t.Fatal(err)
		}
	}
	forget()
	mustContain(t, sign("no"), "no anti-rollback record exists", "Aborted. Nothing was signed")
	if _, err := os.Stat("msg.txt (1).lms_sig"); err == nil {
		t.Fatal("signed without ACCEPT")
	}
	expiry := func(l ...string) string {
		return runFlow(t, handleSetExpiry, lines(append([]string{key, "1y", testPass}, l...)...))
	}
	mustContain(t, expiry("no"), "Aborted. Nothing was signed")
	mustContain(t, expiry("ACCEPT"), "The identity now expires")
	forget()
	mustContain(t, sign("ACCEPT"), "Signature saved to: msg.txt (1).lms_sig")
	revoke := []string{key, "3", "", "REVOKE", testPass}
	forget()
	mustContain(t, runFlow(t, handleRevokeIdentity, lines(append(revoke, "no")...)), "Aborted")
	mustContain(t, runFlow(t, handleRevokeIdentity, lines(append(revoke, "ACCEPT")...)), "[+] Identity revoked")

	// Verifying: another file, and a signature that is none.
	writeFile(t, "other.txt", []byte("changed"))
	for _, l := range [][]string{{"keys_Rel/public", "other.txt", "msg.txt.lms_sig"}, {"keys_Rel/public", "msg.txt", "other.txt"}, {"keys_Rel/public", "missing", "msg.txt.lms_sig"}} {
		if out := runFlow(t, handleStatefulDetachedVerify, lines(l...)); strings.Contains(out, "SUCCESSFUL") || !strings.Contains(out, "[-]") {
			t.Errorf("%v:\n%s", l, out)
		}
	}
}

// TestMenuErrors: wrong paths and choices are reported, and make nothing.
func TestMenuErrors(t *testing.T) {
	t.Chdir(t.TempDir())
	writeFile(t, "a.pw", []byte(testPass))
	mustRun(t, "", "gen-key", "--name", "Alice", "--email", "a@example.invalid", "--passphrase-file", "a.pw")
	if err := os.Mkdir("dir", 0o700); err != nil {
		t.Fatal(err)
	}
	const priv = "keys_Alice/private"
	for _, c := range []struct {
		name    string
		handler func(*bufio.Reader)
		in      []string
		want    string
	}{
		{"vault: missing file", handleVaultLock, []string{priv, testPass, "missing"}, "failed to access path"},
		{"vault: wrong passphrase", handleVaultLock, []string{priv, "wrong"}, "Access Denied"},
		{"vault: folder declined", handleVaultLock, []string{priv, testPass, "dir", "n"}, "cancelled"},
		{"vault: not a vault", handleVaultUnlock, []string{priv, testPass, "a.pw"}, "Vault authentication failed"},
		{"send: no such contact", handleStatelessSend, []string{priv, testPass, "missing"}, "[-]"},
		{"receive: not a message", handleStatelessReceive, []string{priv, testPass, "a.pw"}, "Verification or decryption failed"},
		{"sign: missing file", handleDetachedSign, []string{priv, testPass, "missing"}, "[-]"},
		{"verify: no key there", handleDetachedVerify, []string{"dir"}, "[-]"},
		{"inspect: no key there", handleInspectKey, []string{"dir"}, "[-]"},
		{"import: no key there", handleImportContact, []string{priv, testPass, "dir"}, "[-]"},
		{"expiry: not a private folder", handleSetExpiry, []string{"dir"}, "Choose an identity's private folder"},
		{"revoke: not a private folder", handleRevokeIdentity, []string{"dir"}, "Choose an identity's private folder"},
		{"revoke: bad reason", handleRevokeIdentity, []string{priv, "9"}, "[-]"},
		{"passphrase: bad choice", handleChangePassphrase, []string{"9"}, "Invalid selection"},
		{"apply: missing certificate", handleApplyRevocation, []string{"keys_Alice", "missing"}, "[-]"},
		{"stego: missing payload", handleStegoInject, []string{"missing", "c.png", "2"}, "Steganography failed"},
		{"stego: not a carrier", handleStegoInject, []string{"a.pw", "a.pw", "1"}, "Steganography failed"},
		{"stego: nothing hidden", handleStegoExtract, []string{"a.pw"}, "Extraction failed"},
	} {
		before, _ := os.ReadDir(".")
		out := runFlow(t, c.handler, lines(c.in...))
		if !strings.Contains(out, c.want) {
			t.Errorf("%s: output lacks %q:\n%s", c.name, c.want, out)
		}
		if after, _ := os.ReadDir("."); len(after) != len(before) {
			t.Errorf("%s: left a file behind", c.name)
		}
	}
}

// TestStegoAudioMenu hides a file in audio, in both output formats.
func TestStegoAudioMenu(t *testing.T) {
	t.Chdir(t.TempDir())
	writeFile(t, "snd.wav", wavCarrier(40000))
	writeFile(t, "p", []byte("hidden"))
	for choice, name := range map[string]string{"1": "snd_stego.wav", "2": "snd_stego.aiff"} {
		mustContain(t, runFlow(t, handleStegoInject, lines("p", "snd.wav", choice)), "audio samples", "Saved to '"+name+"'")
		out := runFlow(t, handleStegoExtract, lines(name))
		mustContain(t, out, "Hidden payload extracted")
		if got := string(mustRead(t, "extracted_payload.asc")); got != "hidden" {
			t.Fatalf("%s: %q", name, got)
		}
		if err := os.Remove("extracted_payload.asc"); err != nil {
			t.Fatal(err)
		}
	}
}

// TestOpenPGPMenuErrors: the OpenPGP menu's wrong choices.
func TestOpenPGPMenuErrors(t *testing.T) {
	t.Chdir(t.TempDir())
	e := openpgp_pqc.NewEngine()
	run := func(h func(*bufio.Reader, *openpgp_pqc.OpenPGPEngine), l ...string) string {
		t.Helper()
		return runFlow(t, func(r *bufio.Reader) { h(r, e) }, lines(l...))
	}
	for _, n := range []string{"Ann", "Ben"} {
		run(handlePGPGenerateKey, n, n+"@example.invalid", "1", "1y", testPass, testPass)
	}
	writeFile(t, "f.txt", []byte("data"))
	mustContain(t, run(handlePGPGenerateKey, "Cid", "c@example.invalid", "3"), "Invalid selection")
	mustContain(t, run(handlePGPGenerateKey, "Cid", "c@example.invalid", "1", "1y", "a", "b"), "do not match")
	mustContain(t, run(handlePGPGenerateKey, "Cid", "c@example.invalid", "1", "1y", "", "", "no"), "WARNING: with no passphrase", "Cancelled")
	mustContain(t, run(handlePGPInspect, ""), "No key chosen")
	mustContain(t, run(handlePGPInspect, "9"), "No key 9")
	mustContain(t, run(handlePGPInspect, "1 2"), "[-]")
	mustContain(t, run(handlePGPInspect, "f.txt"), "[-]")
	mustContain(t, run(handlePGPCertify, "f.txt"), "[-]")
	mustContain(t, run(handlePGPCertify, ""), "No key chosen")
	mustContain(t, run(handlePGPCertify, "2", "yes", ""), "No key chosen")
	mustContain(t, run(handlePGPCertify, "2", "yes", "1", "wrong"), "Certification failed")
	mustContain(t, run(handlePGPCertify, "1", "yes", "1", testPass), "Certification failed")
	mustContain(t, run(handlePGPEncryptSign, "", "n"), "Choose at least one recipient or a password")
	mustContain(t, run(handlePGPEncryptSign, "2", "n", "1", "wrong", "n", "f.txt"), "[-] Failed")
	mustContain(t, run(handlePGPDecryptVerify, "3"), "Invalid selection")
	mustContain(t, run(handlePGPDecryptVerify, "1", ""), "No key chosen")
	mustContain(t, run(handlePGPDecryptVerify, "1", "1", testPass, "2", "f.txt"), "[-] Failed")
	for _, h := range []func(*bufio.Reader, *openpgp_pqc.OpenPGPEngine){handlePGPCleartextSign, handlePGPDetachedSign, handlePGPCleartextVerify, handlePGPDetachedVerify} {
		mustContain(t, run(h, ""), "No key chosen")
		mustContain(t, run(h, "missing"), "[-]")
	}
	for _, h := range []func(*bufio.Reader, *openpgp_pqc.OpenPGPEngine){handlePGPCleartextVerify, handlePGPDetachedVerify} {
		mustContain(t, run(h, "f.txt"), "[-]")
	}
	mustContain(t, run(handlePGPCleartextSign, "1", "wrong", "text"), "[-] Failed")
	mustContain(t, run(handlePGPDetachedSign, "1", "wrong", "f.txt"), "[-] Failed")
	mustContain(t, run(handlePGPDetachedVerify, "1", "f.txt", "missing"), "[-] Failed")
	if entries, _ := filepath.Glob("*"); len(entries) != 3 {
		t.Errorf("files left: %v", entries)
	}
}

func TestOQSDiagnostics(t *testing.T) {
	if !crypto.OQSAvailable {
		t.Skip("this build has no liboqs")
	}
	out := runFlow(t, func(*bufio.Reader) { handleOQSDiagnostics() }, "")
	mustContain(t, out, "liboqs Version: 0.17.0", "ML-KEM-768", "ML-DSA-65", "Classic-McEliece")
	mustContain(t, engineMenu(crypto.EngineOQS).title, "0.17.0")
}

// failingWriter takes n octets.
type failingWriter struct{ n int }

func (w *failingWriter) Write(p []byte) (int, error) {
	if len(p) > w.n {
		return 0, errors.New("disk full")
	}
	w.n -= len(p)
	return len(p), nil
}

// TestDecryptOutputFails: a message whose output could not be written is not
// counted as received, so it can be opened again.
func TestDecryptOutputFails(t *testing.T) {
	t.Chdir(t.TempDir())
	writeFile(t, "a.pw", []byte(testPass))
	pw := []string{"-k", "Alice", "--passphrase-file", "a.pw"}
	mustRun(t, "", "gen-key", "--name", "Alice", "--email", "a@example.invalid", "--passphrase-file", "a.pw")
	plain := strings.Repeat("data ", 50000)
	ct := mustRun(t, plain, append([]string{"encrypt", "-r", "Alice"}, pw...)...)

	var errOut strings.Builder
	out := &stickyWriter{w: &failingWriter{n: 100}}
	if status := runCLI(append([]string{"decrypt"}, pw...), strings.NewReader(ct), out, &errOut, nil); status != 1 || out.err == nil {
		t.Fatalf("status %d, %v\n%s", status, out.err, errOut.String())
	}
	if _, err := out.Write(nil); err == nil {
		t.Error("stickyWriter forgot its error")
	}
	if got := mustRun(t, ct, append([]string{"decrypt"}, pw...)...); got != plain {
		t.Error("decrypted something else")
	}
	mustFail(t, 1, "replay refused", ct, append([]string{"decrypt"}, pw...)...)
}

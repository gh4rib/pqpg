package main

// End-to-end tests of the Core engine menu flows. Each one drives a real
// handler with scripted input, as a user at the menu would, and checks the
// files it leaves behind and the key lines it prints. They pin the CLI's
// behaviour so the orchestration can move into internal/app unchanged.

import (
	"bufio"
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gh4rib/pqpg/internal/crypto"
)

const testPass = "correct horse"

// runFlow runs handler with input as stdin and returns what it printed.
func runFlow(t *testing.T, handler func(*bufio.Reader), input string) string {
	t.Helper()
	out, err := os.CreateTemp(t.TempDir(), "stdout")
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stdout
	os.Stdout = out
	defer func() {
		os.Stdout = saved
		if r := recover(); r != nil {
			if _, ok := r.(errInputClosed); !ok {
				panic(r)
			}
			t.Errorf("the flow asked for more input than the script gave")
		}
	}()
	handler(bufio.NewReader(strings.NewReader(input)))
	os.Stdout = saved
	if _, err := out.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(out)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func lines(l ...string) string { return strings.Join(l, "\n") + "\n" }

func mustContain(t *testing.T, out string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Fatalf("output lacks %q:\n%s", w, out)
		}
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

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func suiteID(t *testing.T, kem, sig, aead, hash string) string {
	t.Helper()
	s, ok := crypto.SuiteFor(kem, sig, aead, hash)
	if !ok {
		t.Fatalf("no suite %s %s %s %s", kem, sig, aead, hash)
	}
	return fmt.Sprint(s.ID)
}

// generate creates keys_<name> in the current directory.
func generate(t *testing.T, name, suite string) string {
	t.Helper()
	return runFlow(t, handleGenerateIdentity, lines(name, strings.ToLower(name)+"@example.invalid", "", "", testPass, testPass, suite))
}

func TestCoreFlows(t *testing.T) {
	t.Chdir(t.TempDir())
	stateless := suiteID(t, "Hybrid-ML-KEM-768+X25519", "Hybrid-ML-DSA-87+Ed448", "AES-256-GCM", "SHA3-512")

	t.Run("generate", func(t *testing.T) {
		for _, n := range []string{"Alice", "Bob"} {
			out := generate(t, n, stateless)
			mustContain(t, out, "[+] Identity created", "Fingerprint:", "Public key to share: keys_"+n+"/public/public_key.asc")
			for _, f := range []string{"private/private_key.asc", "private/public_key.asc", "public/public_key.asc"} {
				if _, err := os.Stat(filepath.Join("keys_"+n, f)); err != nil {
					t.Fatalf("%s: %v", n, err)
				}
			}
		}
		out := runFlow(t, handleGenerateIdentity, lines("Eve (x", "eve@example.invalid", ""))
		mustContain(t, out, "must not contain <, >, ( or )")
		out = runFlow(t, func(*bufio.Reader) { handleViewKeyrings() }, "")
		mustContain(t, out, "Alice <alice@example.invalid>", "Bob <bob@example.invalid>", "Suite:       "+stateless+" (core engine)")
	})

	t.Run("existing identity is never overwritten", func(t *testing.T) {
		key := filepath.Join("keys_Alice", "private", "private_key.asc")
		before, err := os.ReadFile(key)
		if err != nil {
			t.Fatal(err)
		}
		out := runFlow(t, handleGenerateIdentity, lines("Alice"))
		mustContain(t, out, "PQPG never overwrites keys")
		if strings.Contains(out, "[+] Identity created") {
			t.Fatal("a second Alice was generated")
		}
		after, err := os.ReadFile(key)
		if err != nil || string(after) != string(before) {
			t.Fatal("Alice's key changed")
		}
		out = runFlow(t, handleGenerateIdentity, lines("../evil"))
		mustContain(t, out, "no slashes")
	})

	t.Run("wrong suite engine is refused", func(t *testing.T) {
		oqs := crypto.Suites(crypto.EngineOQS)[0]
		out := runFlow(t, handleGenerateIdentity, lines("Carol", "carol@example.invalid", "", "", testPass, testPass, fmt.Sprint(oqs.ID), "q"))
		mustContain(t, out, "belongs to the oqs engine")
		if _, err := os.Stat("keys_Carol"); err == nil {
			t.Fatal("keys_Carol was created")
		}
	})

	t.Run("import contacts", func(t *testing.T) {
		out := runFlow(t, handleImportContact, lines("keys_Alice/private", testPass, "keys_Bob/public"))
		mustContain(t, out, "[+] SUCCESS! Bob has been securely added")
		out = runFlow(t, handleImportContact, lines("keys_Bob/private", testPass, "keys_Alice/public"))
		mustContain(t, out, "[+] SUCCESS! Alice has been securely added")
		out = runFlow(t, handleImportContact, lines("keys_Bob/private", "wrong passphrase"))
		mustContain(t, out, "[-] Access Denied")
	})

	msg := bytes.Repeat([]byte("post-quantum message\n"), 5000)
	writeFile(t, "msg.txt", msg)

	t.Run("send and receive", func(t *testing.T) {
		out := runFlow(t, handleStatelessSend, lines("keys_Alice/private", testPass, "1", "msg.txt", "2"))
		mustContain(t, out, "saved to 'stateless_msg.txt.asc'")

		out = runFlow(t, handleStatelessReceive, lines("keys_Bob/private", testPass, "stateless_msg.txt.asc"))
		mustContain(t, out, "[+] VERIFICATION SUCCESSFUL", "signed by Alice <alice@example.invalid>", "written to: inbox_stateless_msg.txt")
		if !bytes.Equal(mustRead(t, "inbox_stateless_msg.txt"), msg) {
			t.Fatal("received file differs")
		}

		// The same envelope again is a replay: refused, and no output is left.
		out = runFlow(t, handleStatelessReceive, lines("keys_Bob/private", testPass, "stateless_msg.txt.asc"))
		mustContain(t, out, "[-] CRITICAL: Verification or Decryption failed")
		if _, err := os.Stat("inbox_stateless_msg (1).txt"); err == nil {
			t.Fatal("a refused envelope left an output file")
		}

		// The sender cannot open an envelope addressed to Bob.
		out = runFlow(t, handleStatelessReceive, lines("keys_Alice/private", testPass, "stateless_msg.txt.asc"))
		mustContain(t, out, "[-] CRITICAL: Verification or Decryption failed")
	})

	t.Run("send a directory", func(t *testing.T) {
		if err := os.MkdirAll("dir/sub", 0o700); err != nil {
			t.Fatal(err)
		}
		writeFile(t, "dir/sub/a.txt", []byte("a"))
		out := runFlow(t, handleStatelessSend, lines("keys_Alice/private", testPass, "1", "dir", "y", "1"))
		if _, err := os.Stat("dir.tar.gz"); err == nil {
			t.Error("the unencrypted archive is on disk")
		}
		mustContain(t, out, "saved to 'stateless_dir.tar.gz.asc'")
	})

	t.Run("personal vault", func(t *testing.T) {
		secret := []byte("vault contents")
		writeFile(t, "secret.txt", secret)
		out := runFlow(t, handleVaultLock, lines("keys_Alice/private", testPass, "secret.txt", "3"))
		mustContain(t, out, "saved to 'secret.txt.pq_vault'")
		out = runFlow(t, handleVaultUnlock, lines("keys_Alice/private", testPass, "secret.txt.pq_vault"))
		// secret.txt still exists, so the output gets a new name.
		mustContain(t, out, "[+] VAULT OPENED", "written to: secret (1).txt")
		if !bytes.Equal(mustRead(t, "secret (1).txt"), secret) {
			t.Fatal("vault output differs")
		}
		out = runFlow(t, handleVaultUnlock, lines("keys_Bob/private", testPass, "secret.txt.pq_vault"))
		mustContain(t, out, "[-] CRITICAL: Vault Authentication failed")
	})

	t.Run("detached signature", func(t *testing.T) {
		out := runFlow(t, handleDetachedSign, lines("keys_Alice/private", testPass, "msg.txt"))
		mustContain(t, out, "saved to 'msg.txt.pqc_sig'")
		out = runFlow(t, handleDetachedVerify, lines("keys_Alice/public", "msg.txt", "msg.txt.pqc_sig"))
		mustContain(t, out, "[+] VERIFICATION SUCCESSFUL: signed by Alice <alice@example.invalid>", "on "+time.Now().Format(time.DateOnly))
		if !strings.HasPrefix(string(mustRead(t, "msg.txt.pqc_sig")), "-----BEGIN PQPG SIGNATURE-----") {
			t.Fatal("not a signature v3")
		}
		out = runFlow(t, handleDetachedVerify, lines("keys_Bob/public", "msg.txt", "msg.txt.pqc_sig"))
		if strings.Contains(out, "SUCCESSFUL") {
			t.Fatal("verified with the wrong key")
		}
		writeFile(t, "changed.txt", append(append([]byte{}, msg...), '!'))
		out = runFlow(t, handleDetachedVerify, lines("keys_Alice/public", "changed.txt", "msg.txt.pqc_sig"))
		if strings.Contains(out, "SUCCESSFUL") {
			t.Fatal("verified a changed file")
		}
	})

	t.Run("stateful signature", func(t *testing.T) {
		t.Setenv("XDG_STATE_HOME", t.TempDir())
		lms := suiteID(t, "Hybrid-ML-KEM-768+X25519", "LMS_H10_W4", "ChaCha20-Poly1305", "SHA3-512")
		out := runFlow(t, handleGenerateIdentity, lines("Rel", "rel@example.invalid", "", "", testPass, testPass, lms, "y"))
		mustContain(t, out, "STATEFUL SIGNATURE IDENTITY", "[+] Identity created")

		// A stateful identity cannot send envelopes.
		out = runFlow(t, handleStatelessSend, lines("keys_Rel/private", testPass))
		mustContain(t, out, "Stateful keys cannot sign messages")

		out = runFlow(t, handleStatefulDetachedSign, lines("keys_Rel/private", testPass, "msg.txt"))
		mustContain(t, out, "Signature saved to: msg.txt.lms_sig")
		out = runFlow(t, handleStatefulDetachedVerify, lines("keys_Rel/public", "msg.txt", "msg.txt.lms_sig"))
		mustContain(t, out, "[+] LMS VERIFICATION SUCCESSFUL: signed by Rel <rel@example.invalid>")

		// A stateless identity is sent to the other menu.
		out = runFlow(t, handleStatefulDetachedSign, lines("keys_Alice/private", testPass))
		mustContain(t, out, "does not use a Stateful Hash-Based Signature scheme")
	})

	t.Run("key picker", func(t *testing.T) {
		// keys_Alice, keys_Bob and keys_Rel, listed in that order.
		out := runFlow(t, handleStatelessSend, lines("3"))
		mustContain(t, out, " 1) Alice <alice@example.invalid>",
			"3) Rel <rel@example.invalid>", "[unavailable: LMS/XMSS keys cannot sign envelopes]",
			"cannot be used here: LMS/XMSS keys cannot sign envelopes")
		out = runFlow(t, handleStatefulDetachedSign, lines("1"))
		mustContain(t, out, "cannot be used here: not an LMS/XMSS key")
		out = runFlow(t, handleDetachedSign, lines("9"))
		mustContain(t, out, "Invalid selection")

		// Picking by number works like typing the folder.
		out = runFlow(t, handleDetachedSign, lines("1", testPass, "msg.txt"))
		mustContain(t, out, "Detached signature saved to 'msg.txt (1).pqc_sig'")
		out = runFlow(t, handleDetachedVerify, lines("1", "msg.txt", "msg.txt (1).pqc_sig"))
		mustContain(t, out, "VERIFICATION SUCCESSFUL")
		out = runFlow(t, handleStatefulDetachedVerify, lines("1"))
		mustContain(t, out, "cannot be used here: not an LMS/XMSS key")
	})

	t.Run("expiry and revocation", func(t *testing.T) {
		out := runFlow(t, handleGenerateIdentity, lines("Dan", "dan@example.invalid", "", "soon"))
		mustContain(t, out, "is not a lifetime")
		out = runFlow(t, handleGenerateIdentity, lines("Dan", "dan@example.invalid", "", "90d", testPass, testPass, stateless))
		mustContain(t, out, "Expires:     "+time.Now().Add(90*24*time.Hour).Format(time.DateOnly),
			"Revocation certificate: keys_Dan/private/revocation.asc")
		out = runFlow(t, handleInspectKey, lines("keys_Dan/public"))
		mustContain(t, out, "User ID:     Dan <dan@example.invalid>", "Status:      valid")
		out = runFlow(t, handleImportContact, lines("keys_Bob/private", testPass, "keys_Dan/public"))
		mustContain(t, out, "Dan has been securely added")

		// A new expiry, then never; both copies of the key change.
		out = runFlow(t, handleSetExpiry, lines("keys_Dan/private", "soon"))
		mustContain(t, out, "is not a lifetime")
		out = runFlow(t, handleSetExpiry, lines("keys_Dan/private", "2y", "wrong"))
		mustContain(t, out, "[-] Changing the expiry failed")
		out = runFlow(t, handleSetExpiry, lines("keys_Dan/private", "2y", testPass))
		mustContain(t, out, "Updated keys_Dan/private/public_key.asc", "Updated keys_Dan/public/public_key.asc",
			"The identity now expires "+time.Now().Add(2*365*24*time.Hour).Format(time.DateOnly))
		out = runFlow(t, handleInspectKey, lines("keys_Dan/public"))
		mustContain(t, out, "Expires:     "+time.Now().Add(2*365*24*time.Hour).Format(time.DateOnly))
		out = runFlow(t, handleSetExpiry, lines("keys_Dan/private", "0", testPass))
		mustContain(t, out, "The identity now never expires")

		// Revoking needs the typed confirmation.
		out = runFlow(t, handleRevokeIdentity, lines("keys_Dan/private", "2", "", "no"))
		mustContain(t, out, "[-] Cancelled.")
		out = runFlow(t, handleRevokeIdentity, lines("keys_Dan/private", "2", "moved to a new key", "REVOKE", "wrong"))
		mustContain(t, out, "[-] Revocation failed")
		out = runFlow(t, handleRevokeIdentity, lines("keys_Dan/private", "2", "moved to a new key", "REVOKE", testPass))
		mustContain(t, out, "Updated keys_Dan/private/public_key.asc", "Updated keys_Dan/public/public_key.asc", "[+] Identity revoked")
		out = runFlow(t, handleInspectKey, lines("keys_Dan/public"))
		mustContain(t, out, "Status:      revoked: superseded by another key", "soft: signatures made before it stay valid", `"moved to a new key"`)

		// keys_Alice, keys_Bob, keys_Dan, keys_Rel: Dan no longer signs, but
		// may still be picked to verify.
		out = runFlow(t, handleDetachedSign, lines("3"))
		mustContain(t, out, "[unavailable: revoked: superseded by another key]", "cannot be used here")
		out = runFlow(t, handleDetachedVerify, lines("9"))
		mustContain(t, out, "3) Dan <dan@example.invalid>", "[revoked: superseded by another key]")
		out = runFlow(t, func(*bufio.Reader) { handleViewKeyrings() }, "")
		mustContain(t, out, "Status:      revoked")

		// Bob's address book takes the revocation from the updated key.
		out = runFlow(t, handleImportContact, lines("keys_Bob/private", testPass, "keys_Dan/public"))
		mustContain(t, out, "1 revocation(s) of this key recorded", "cannot be used for new messages: the key is revoked")

		// Sending lists Dan as unavailable and refuses him before asking
		// for a file.
		out = runFlow(t, handleStatelessSend, lines("keys_Bob/private", testPass, "0", "keys_Dan/public"))
		mustContain(t, out, ") Dan <dan@example.invalid>  [unavailable: revoked: superseded by another key]",
			"Dan <dan@example.invalid> cannot be used here: the key is revoked")
		if strings.Contains(out, "Enter path to the file") {
			t.Error("asked for a file after a revoked recipient")
		}

		// A revocation certificate revokes a copy of the key, and only its own key.
		writeFile(t, "alice.asc", mustRead(t, "keys_Alice/public/public_key.asc"))
		out = runFlow(t, handleApplyRevocation, lines("alice.asc", "keys_Dan/private/revocation.asc"))
		mustContain(t, out, "[-] ")
		out = runFlow(t, handleApplyRevocation, lines("alice.asc", "keys_Alice/private/revocation.asc"))
		mustContain(t, out, "Updated alice.asc", "Alice <alice@example.invalid> is now revoked")
		out = runFlow(t, handleApplyRevocation, lines("3", "keys_Dan/private/revocation.asc"))
		mustContain(t, out, "Updated keys_Dan/private/public_key.asc", "Updated keys_Dan/public/public_key.asc")
		out = runFlow(t, handleInspectKey, lines("keys_Dan/public"))
		mustContain(t, out, "no reason given (hard: all its signatures are void)")
	})

	t.Run("steganography", func(t *testing.T) {
		img := image.NewNRGBA(image.Rect(0, 0, 256, 256))
		for i := range img.Pix {
			img.Pix[i] = uint8(i * 7)
		}
		img.Set(0, 0, color.NRGBA{1, 2, 3, 255})
		f, err := os.Create("carrier.png")
		if err != nil {
			t.Fatal(err)
		}
		if err := png.Encode(f, img); err != nil {
			t.Fatal(err)
		}
		f.Close()
		payload := []byte("hidden envelope bytes")
		writeFile(t, "payload.asc", payload)

		out := runFlow(t, handleStegoInject, lines("payload.asc", "carrier.png", "1"))
		mustContain(t, out, "Safely transmit 'carrier_stego.png'")
		out = runFlow(t, handleStegoExtract, lines("carrier_stego.png"))
		mustContain(t, out, "Payload saved to: extracted_payload.asc")
		if !bytes.Equal(mustRead(t, "extracted_payload.asc"), payload) {
			t.Fatal("extracted payload differs")
		}
	})
}

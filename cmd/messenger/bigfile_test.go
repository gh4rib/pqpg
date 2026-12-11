package main

import (
	"bytes"
	"errors"
	"image"
	"image/png"
	"io"
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/gh4rib/pqpg/internal/bigtest"
)

// TestCLIBigFiles runs the commands a user runs on a 1 GiB file (`make
// test-big`): messages through files and pipes, vaults, signatures
// (stateless and LMS), the OpenPGP commands, and steganography, which must
// refuse it. Results are compared by SHA-256, the heap must stay below
// bigtest.MaxHeap, and a failed command must leave no output file.
func TestCLIBigFiles(t *testing.T) {
	dir := t.TempDir()
	n := bigtest.Size(t, dir, 6)
	t.Chdir(dir)
	const big = "big.bin"
	bigtest.WriteFile(t, big, n, 7)
	want := bigtest.Sum(t, n, 7)
	writeFile(t, "a.pw", []byte(testPass+"\n"))

	// run runs one command and checks the heap.
	run := func(t *testing.T, stdin io.Reader, stdout io.Writer, args ...string) (int, string) {
		t.Helper()
		var errOut bytes.Buffer
		heap := bigtest.WatchHeap()
		done := bigtest.Timer(t, args[0], n)
		status := runCLI(append(args, "--passphrase-file", "a.pw"), stdin, stdout, &errOut, nil)
		done()
		heap.Check(t, args[0])
		return status, errOut.String()
	}
	ok := func(t *testing.T, args ...string) {
		t.Helper()
		if status, errOut := run(t, strings.NewReader(""), io.Discard, args...); status != 0 {
			t.Fatalf("pqpg %s: status %d\n%s", strings.Join(args, " "), status, errOut)
		}
	}
	// refused: the command fails with want in its message and prints nothing.
	refused := func(t *testing.T, want string, args ...string) {
		t.Helper()
		out := bigtest.NewHasher()
		status, errOut := run(t, strings.NewReader(""), out, args...)
		if status != 1 || out.N != 0 || !strings.Contains(errOut, want) {
			t.Fatalf("pqpg %s: status %d, %d octets printed, want status 1 and %q\n%s",
				strings.Join(args, " "), status, out.N, want, errOut)
		}
	}
	noFile := func(t *testing.T, path string) {
		t.Helper()
		if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("the failed command left %s (%v)", path, err)
		}
	}
	// same checks a decrypted file and deletes it, to save disk space.
	same := func(t *testing.T, path string) {
		t.Helper()
		if sum, size := bigtest.FileSum(t, path); size != n || sum != want {
			t.Fatalf("%s: %d octets, SHA-256 %s; want %d, %s", path, size, bigtest.String(sum), n, bigtest.String(want))
		}
		remove(t, path)
	}
	// damaged checks that decrypting changed and cut copies of path fails
	// and leaves no output.
	damaged := func(t *testing.T, path string, decrypt ...string) {
		t.Helper()
		size := bigtest.FileSize(t, path)
		for _, c := range []struct {
			what string
			keep int64
		}{{"changed", size}, {"cut", size / 2}} {
			bigtest.CopyPrefix(t, path, "bad", c.keep)
			if c.what == "changed" {
				bigtest.FlipByte(t, "bad", -300)
			}
			refused(t, "", append(decrypt, "-o", "bad.out", "bad")...)
			noFile(t, "bad.out")
			remove(t, "bad")
		}
	}

	for _, name := range []string{"Alice", "Bob"} {
		mustRun(t, "", "gen-key", "--name", name, "--email", strings.ToLower(name)+"@example.invalid", "--passphrase-file", "a.pw")
	}
	mustRun(t, "", "import", "-k", "Alice", "keys_Bob", "--passphrase-file", "a.pw")
	mustRun(t, "", "import", "-k", "Bob", "keys_Alice", "--passphrase-file", "a.pw")

	t.Run("message", func(t *testing.T) {
		ok(t, "encrypt", "-k", "Alice", "-r", "Bob", "-o", "m.asc", big)
		damaged(t, "m.asc", "decrypt", "-k", "Bob")
		ok(t, "decrypt", "-k", "Bob", "-o", "m.out", "m.asc")
		same(t, "m.out")
		refused(t, "replay refused", "decrypt", "-k", "Bob", "-o", "m.out", "m.asc")
		noFile(t, "m.out")
		remove(t, "m.asc")
	})

	t.Run("pipe", func(t *testing.T) {
		// encrypt and decrypt joined by a pipe, as in a shell.
		for _, c := range []struct {
			what string
			in   func() io.Reader
		}{
			{"random data", func() io.Reader { return bigtest.Reader(n, 7) }},
			{"zeros", func() io.Reader { return bigtest.Zeros(n) }}, // compress to almost nothing
		} {
			wantSum := bigtest.NewHasher()
			if _, err := io.Copy(wantSum, c.in()); err != nil {
				t.Fatal(err)
			}
			f, err := os.Create("pipe.asc")
			if err != nil {
				t.Fatal(err)
			}
			status, errOut := run(t, c.in(), f, "encrypt", "-k", "Alice", "-r", "Bob")
			if err := f.Close(); status != 0 || err != nil {
				t.Fatalf("%s: encrypt: status %d, %v\n%s", c.what, status, err, errOut)
			}
			t.Logf("%s: message of %d KiB", c.what, bigtest.FileSize(t, "pipe.asc")>>10)
			if f, err = os.Open("pipe.asc"); err != nil {
				t.Fatal(err)
			}
			out := bigtest.NewHasher()
			status, errOut = run(t, f, out, "decrypt", "-k", "Bob")
			f.Close()
			if status != 0 || out.N != n || out.Sum() != wantSum.Sum() {
				t.Fatalf("%s: decrypt: status %d, %d octets\n%s", c.what, status, out.N, errOut)
			}
			remove(t, "pipe.asc")
		}
	})

	t.Run("vault", func(t *testing.T) {
		ok(t, "vault-lock", "-k", "Alice", "-z", "gzip", "-o", "v", big)
		damaged(t, "v", "vault-unlock", "-k", "Alice")
		ok(t, "vault-unlock", "-k", "Alice", "-o", "v.out", "v")
		same(t, "v.out")
		remove(t, "v")
	})

	t.Run("OpenPGP message", func(t *testing.T) {
		for _, name := range []string{"Ann", "Ben"} {
			mustRun(t, "", "pgp-gen-key", "--name", name, "--email", strings.ToLower(name)+"@example.invalid", "--passphrase-file", "a.pw")
		}
		ok(t, "pgp-encrypt", "-k", "Ann", "-r", "Ben", "-o", "p.pgp", big)
		damaged(t, "p.pgp", "pgp-decrypt", "-k", "Ben", "--signer", "Ann")
		ok(t, "pgp-decrypt", "-k", "Ben", "--signer", "Ann", "-o", "p.out", "p.pgp")
		same(t, "p.out")
		remove(t, "p.pgp")
	})

	t.Run("steganography", func(t *testing.T) {
		var pic bytes.Buffer
		if err := png.Encode(&pic, image.NewNRGBA(image.Rect(0, 0, 64, 64))); err != nil {
			t.Fatal(err)
		}
		writeFile(t, "pic.png", pic.Bytes())
		// No heap check: it reads up to 256 MiB of payload by design.
		mustFail(t, 1, "", "", "stego-hide", "-o", "s.png", big, "pic.png")
		noFile(t, "s.png")
	})

	// Last, because it changes the big file.
	t.Run("signatures", func(t *testing.T) {
		lms := suiteID(t, "Hybrid-ML-KEM-768+X25519", "LMS_H10_W4", "ChaCha20-Poly1305", "SHA3-512")
		mustRun(t, "", "gen-key", "--name", "Rel", "--email", "rel@example.invalid", "--suite", lms, "--passphrase-file", "a.pw")
		ok(t, "sign", "-k", "Alice", big)
		ok(t, "sign", "-k", "Rel", big)
		if _, err := os.Stat("Ann_openpgp_keys"); err != nil {
			mustRun(t, "", "pgp-gen-key", "--name", "Ann", "--email", "ann@example.invalid", "--passphrase-file", "a.pw")
		}
		ok(t, "pgp-sign", "-k", "Ann", big)
		verify := [][]string{
			{"verify", "--signer", "Alice", big + ".pqc_sig", big},
			{"verify", "--signer", "Rel", big + ".lms_sig", big},
			{"pgp-verify", "--signer", "Ann", big + ".sig", big},
		}
		for _, v := range verify {
			ok(t, v...)
		}
		bigtest.FlipByte(t, big, n/2)
		for _, v := range verify {
			refused(t, "", v...)
		}
	})
}

func remove(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
}

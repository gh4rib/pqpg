package openpgp_pqc

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/gh4rib/pqpg/internal/bigtest"
)

// TestBigFiles encrypts, decrypts, signs and verifies 1 GiB with the
// OpenPGP engine (PQPG_BIG_FILES=1; PQPG_BIG_SIZE=<MiB> changes the size),
// checking the SHA-256 of the output and that the heap stays below
// bigtest.MaxHeap. A tampered or truncated message must release nothing.
// Needs about 4 times the size free in TMPDIR.
func TestBigFiles(t *testing.T) {
	dir := t.TempDir()
	n := bigtest.Size(t, dir, 4)
	want := bigtest.Sum(t, n, 3)
	e := NewEngine()
	alice, bob := testKeys(t, true)

	msg := filepath.Join(dir, "msg.pgp")
	f, err := os.Create(msg)
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriterSize(f, 1<<20)
	heap := bigtest.WatchHeap()
	done := bigtest.Timer(t, "encrypt", n)
	if err := e.EncryptAndSign(bigtest.Reader(n, 3), w, bob.pub, alice.priv, passphrase); err != nil {
		t.Fatalf("EncryptAndSign: %v", err)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	f.Close()
	done()
	heap.Check(t, "encrypt")

	decrypt := func(path string) (*bigtest.Hasher, error) {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		out := bigtest.NewHasher()
		heap := bigtest.WatchHeap()
		defer heap.Check(t, "decrypt "+filepath.Base(path))
		defer bigtest.Timer(t, "decrypt "+filepath.Base(path), n)()
		return out, e.DecryptAndVerify(bufio.NewReaderSize(f, 1<<20), out, bob.priv, passphrase, alice.pub)
	}
	out, err := decrypt(msg)
	if err != nil || out.N != n || out.Sum() != want {
		t.Fatalf("DecryptAndVerify: err=%v, %d octets, hash ok=%v", err, out.N, out.Sum() == want)
	}

	bad := filepath.Join(dir, "tampered.pgp")
	bigtest.CopyPrefix(t, msg, bad, bigtest.FileSize(t, msg))
	bigtest.FlipByte(t, bad, -300)
	if out, err := decrypt(bad); err == nil || out.N != 0 {
		t.Fatalf("tampered message: err=%v, %d octets released", err, out.N)
	}
	os.Remove(bad)
	bigtest.CopyPrefix(t, msg, bad, bigtest.FileSize(t, msg)/2)
	if out, err := decrypt(bad); err == nil || out.N != 0 {
		t.Fatalf("truncated message: err=%v, %d octets released", err, out.N)
	}
	os.Remove(bad)
	os.Remove(msg)

	var sig bytes.Buffer
	heap = bigtest.WatchHeap()
	done = bigtest.Timer(t, "sign", n)
	if err := e.SignDetached(bigtest.Reader(n, 3), &sig, alice.priv, passphrase); err != nil {
		t.Fatalf("SignDetached: %v", err)
	}
	done()
	done = bigtest.Timer(t, "verify", n)
	if err := e.VerifyDetached(bigtest.Reader(n, 3), bytes.NewReader(sig.Bytes()), alice.pub); err != nil {
		t.Fatalf("VerifyDetached: %v", err)
	}
	done()
	heap.Check(t, "detached")
	if err := e.VerifyDetached(io.LimitReader(bigtest.Reader(n, 3), n-1), bytes.NewReader(sig.Bytes()), alice.pub); err == nil {
		t.Fatal("signature verified a file one octet shorter")
	}
}

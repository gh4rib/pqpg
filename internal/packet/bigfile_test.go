package packet

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/gh4rib/pqpg/internal/bigtest"
	"github.com/gh4rib/pqpg/internal/identity"
)

// TestBigFiles runs messages, vaults and detached signatures over 1 GiB
// (PQPG_BIG_FILES=1; PQPG_BIG_SIZE=<MiB> changes the size). Each step checks
// the SHA-256 of what comes out and that the heap stays below
// bigtest.MaxHeap, so nothing holds the whole file in memory. Tampered and
// truncated files must fail without releasing a single octet. Needs about
// 3.5 times the size free in TMPDIR (ciphertext, a tampered copy, the
// encrypted spool).
func TestBigFiles(t *testing.T) {
	dir := t.TempDir()
	n := bigtest.Size(t, dir, 4)
	want := bigtest.Sum(t, n, 1)
	alice, alicePub := loadTestIdentity(t, "alice")
	bob, bobPub := loadTestIdentity(t, "bob")

	seal := func(t *testing.T, path, comp string) {
		t.Helper()
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		w := bufio.NewWriterSize(f, 1<<20)
		heap := bigtest.WatchHeap()
		done := bigtest.Timer(t, "seal "+comp, n)
		if err := Seal(bigtest.Reader(n, 1), w, alice, []*identity.Profile{bobPub}, comp); err != nil {
			t.Fatalf("Seal: %v", err)
		}
		if err := w.Flush(); err != nil {
			t.Fatal(err)
		}
		done()
		heap.Check(t, "seal")
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	open := func(t *testing.T, path string) (*bigtest.Hasher, error) {
		t.Helper()
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		out := bigtest.NewHasher()
		heap := bigtest.WatchHeap()
		done := bigtest.Timer(t, "open", n)
		_, err = Open(bufio.NewReaderSize(f, 1<<20), out, newTestStore(t), bob, []*identity.Profile{alicePub})
		done()
		heap.Check(t, "open")
		return out, err
	}

	for _, comp := range []string{"None", "Zstd"} {
		t.Run("message/"+comp, func(t *testing.T) {
			msg := filepath.Join(dir, "msg-"+comp+".asc")
			defer os.Remove(msg)
			seal(t, msg, comp)
			t.Logf("ciphertext %d MiB", bigtest.FileSize(t, msg)>>20)
			out, err := open(t, msg)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			if out.N != n || out.Sum() != want {
				t.Fatalf("got %d octets %s, want %d %s", out.N, bigtest.String(out.Sum()), n, bigtest.String(want))
			}
			if comp != "None" {
				return // the tamper checks do not depend on compression
			}

			// One octet changed near the end: every chunk before it
			// decrypts, but nothing may be released.
			bad := filepath.Join(dir, "tampered.asc")
			defer os.Remove(bad)
			bigtest.CopyPrefix(t, msg, bad, bigtest.FileSize(t, msg))
			bigtest.FlipByte(t, bad, -200)
			if out, err := open(t, bad); err == nil || out.N != 0 {
				t.Fatalf("tampered message: err=%v, %d octets released", err, out.N)
			}
			os.Remove(bad)

			// Cut in the middle.
			bigtest.CopyPrefix(t, msg, bad, bigtest.FileSize(t, msg)/2)
			if out, err := open(t, bad); err == nil || out.N != 0 {
				t.Fatalf("truncated message: err=%v, %d octets released", err, out.N)
			}
		})
	}

	t.Run("vault", func(t *testing.T) {
		v := filepath.Join(dir, "vault")
		defer os.Remove(v)
		f, err := os.Create(v)
		if err != nil {
			t.Fatal(err)
		}
		w := bufio.NewWriterSize(f, 1<<20)
		heap := bigtest.WatchHeap()
		done := bigtest.Timer(t, "vault seal", n)
		if err := VaultSeal(bigtest.Reader(n, 1), w, alice, "Zstd"); err != nil {
			t.Fatalf("VaultSeal: %v", err)
		}
		if err := w.Flush(); err != nil {
			t.Fatal(err)
		}
		f.Close()
		done()
		heap.Check(t, "vault seal")

		open := func() (*bigtest.Hasher, error) {
			f, err := os.Open(v)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			out := bigtest.NewHasher()
			heap := bigtest.WatchHeap()
			defer heap.Check(t, "vault open")
			return out, VaultOpen(bufio.NewReaderSize(f, 1<<20), out, alice)
		}
		out, err := open()
		if err != nil || out.N != n || out.Sum() != want {
			t.Fatalf("VaultOpen: err=%v, %d octets, hash ok=%v", err, out.N, out.Sum() == want)
		}
		bigtest.FlipByte(t, v, -200)
		if out, err := open(); err == nil || out.N != 0 {
			t.Fatalf("tampered vault: err=%v, %d octets released", err, out.N)
		}
	})

	t.Run("detached", func(t *testing.T) {
		heap := bigtest.WatchHeap()
		done := bigtest.Timer(t, "sign", n)
		sig, err := SignDetached(bigtest.Reader(n, 1), alice)
		if err != nil {
			t.Fatalf("SignDetached: %v", err)
		}
		done()
		done = bigtest.Timer(t, "verify", n)
		if _, err := VerifyDetached(bigtest.Reader(n, 1), []byte(sig), alicePub); err != nil {
			t.Fatalf("VerifyDetached: %v", err)
		}
		done()
		heap.Check(t, "detached")
		if _, err := VerifyDetached(lastByteChanged(n, 1), []byte(sig), alicePub); err == nil {
			t.Fatal("signature verified a file whose last octet changed")
		}
		if _, err := VerifyDetached(io.LimitReader(bigtest.Reader(n, 1), n-1), []byte(sig), alicePub); err == nil {
			t.Fatal("signature verified a file one octet shorter")
		}
	})

	t.Run("stateful", func(t *testing.T) {
		id := newStatefulID(t, statefulSuites[0])
		sig, err := SignStatefulDetached(bigtest.Reader(n, 2), id.privDir, testPassphrase, id.opts())
		if err != nil {
			t.Fatalf("SignStatefulDetached: %v", err)
		}
		pub, err := identity.LoadProfile(id.pubDir)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyDetached(bigtest.Reader(n, 2), []byte(sig), pub); err != nil {
			t.Fatalf("VerifyDetached: %v", err)
		}
		if _, err := VerifyDetached(lastByteChanged(n, 2), []byte(sig), pub); err == nil {
			t.Fatal("LMS signature verified a changed file")
		}
	})
}

// lastByteChanged is bigtest.Reader(n, seed) with its last octet inverted.
func lastByteChanged(n int64, seed byte) io.Reader {
	return &flipLast{r: bigtest.Reader(n, seed), left: n}
}

type flipLast struct {
	r    io.Reader
	left int64 // octets until the end
}

func (f *flipLast) Read(p []byte) (int, error) {
	k, err := f.r.Read(p)
	if int64(k) >= f.left && f.left > 0 {
		p[f.left-1] ^= 0xff
	}
	f.left -= int64(k)
	return k, err
}

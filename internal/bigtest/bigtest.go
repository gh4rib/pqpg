// Package bigtest helps the large-file tests (PQPG_BIG_FILES=1, see the
// Makefile's test-big target): a fast reproducible data stream, SHA-256
// checks, a free-space check and a heap monitor that shows files are
// streamed rather than held in memory. Only tests import it.
package bigtest

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"
)

// DefaultSize is the size of the test data: 1 GiB.
const DefaultSize int64 = 1 << 30

// MaxHeap is the heap the tests allow while handling a large file. Argon2
// takes 256 MiB, and several such buffers can wait for the collector at
// once. It is below DefaultSize, so holding the whole file fails the test;
// with a smaller PQPG_BIG_SIZE the check proves nothing.
const MaxHeap = 896 << 20

// Size returns the data size for a large-file test, or skips the test unless
// PQPG_BIG_FILES=1. PQPG_BIG_SIZE sets the size in MiB (default 1024). The
// test is skipped if dir has less than perSize times the size free.
func Size(t *testing.T, dir string, perSize int64) int64 {
	t.Helper()
	if os.Getenv("PQPG_BIG_FILES") != "1" {
		t.Skip("set PQPG_BIG_FILES=1 to run the large-file tests (make test-big)")
	}
	if testing.Short() {
		t.Skip("large-file tests do not run with -short")
	}
	n := DefaultSize
	if v := os.Getenv("PQPG_BIG_SIZE"); v != "" {
		mib, err := strconv.ParseInt(v, 10, 64)
		if err != nil || mib <= 0 {
			t.Fatalf("PQPG_BIG_SIZE=%q: want a size in MiB", v)
		}
		n = mib << 20
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err == nil {
		if free := int64(st.Bavail) * int64(st.Bsize); free < perSize*n { // #nosec G115 -- sizes of a real file system
			t.Skipf("%s has %d MiB free; this test needs %d MiB", dir, free>>20, perSize*n>>20)
		}
	}
	return n
}

// Reader returns n reproducible pseudo-random bytes (AES-256-CTR keystream
// under a key derived from seed), produced at several GB/s.
func Reader(n int64, seed byte) io.Reader {
	key := bytes.Repeat([]byte{seed}, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err) // a 32-octet key cannot fail
	}
	stream := cipher.NewCTR(block, make([]byte, aes.BlockSize)) // #nosec G407 -- test data, not encryption: the key is fixed too
	return io.LimitReader(cipher.StreamReader{S: stream, R: zeros{}}, n)
}

// Zeros returns n zero octets, which compress to almost nothing.
func Zeros(n int64) io.Reader { return io.LimitReader(zeros{}, n) }

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// Sum returns the SHA-256 of n bytes of Reader(n, seed).
func Sum(t *testing.T, n int64, seed byte) [32]byte {
	t.Helper()
	h := sha256.New()
	if _, err := io.Copy(h, Reader(n, seed)); err != nil {
		t.Fatal(err)
	}
	return [32]byte(h.Sum(nil))
}

// WriteFile writes Reader(n, seed) to path.
func WriteFile(t *testing.T, path string, n int64, seed byte) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- a test's own path
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriterSize(f, 1<<20)
	if _, err := io.Copy(w, Reader(n, seed)); err != nil {
		t.Fatal(err)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// FileSum returns the SHA-256 and size of the file at path.
func FileSum(t *testing.T, path string) ([32]byte, int64) {
	t.Helper()
	f, err := os.Open(path) // #nosec G304 -- a test's own path
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		t.Fatal(err)
	}
	return [32]byte(h.Sum(nil)), n
}

// Hasher is an io.Writer that hashes and counts what it receives.
type Hasher struct {
	h interface {
		io.Writer
		Sum([]byte) []byte
	}
	N int64
}

// NewHasher returns an empty Hasher.
func NewHasher() *Hasher { return &Hasher{h: sha256.New()} }

func (w *Hasher) Write(p []byte) (int, error) {
	w.N += int64(len(p))
	return w.h.Write(p)
}

// Sum returns the SHA-256 of everything written.
func (w *Hasher) Sum() [32]byte { return [32]byte(w.h.Sum(nil)) }

// FlipByte changes one octet of the file at path at offset off (negative:
// from the end).
func FlipByte(t *testing.T, path string, off int64) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDWR, 0) // #nosec G304 -- a test's own path
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if off < 0 {
		st, err := f.Stat()
		if err != nil {
			t.Fatal(err)
		}
		off += st.Size()
	}
	b := make([]byte, 1)
	if _, err := f.ReadAt(b, off); err != nil {
		t.Fatal(err)
	}
	// Stay inside the armor's base64 alphabet, so the change reaches the
	// decryption instead of stopping at the armor decoder.
	if b[0] == 'A' {
		b[0] = 'B'
	} else {
		b[0] = 'A'
	}
	if _, err := f.WriteAt(b, off); err != nil {
		t.Fatal(err)
	}
}

// CopyPrefix copies the first n octets of src to dst.
func CopyPrefix(t *testing.T, src, dst string, n int64) {
	t.Helper()
	in, err := os.Open(src) // #nosec G304 -- a test's own path
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- a test's own path
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.CopyN(out, in, n); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
}

// FileSize returns the size of the file at path.
func FileSize(t *testing.T, path string) int64 {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return st.Size()
}

// HeapPeak records the largest heap seen until Check is called.
type HeapPeak struct {
	stop chan struct{}
	done sync.WaitGroup
	max  uint64
}

// WatchHeap starts sampling the heap every 100 ms.
func WatchHeap() *HeapPeak {
	p := &HeapPeak{stop: make(chan struct{})}
	p.done.Add(1)
	go func() {
		defer p.done.Done()
		tick := time.NewTicker(100 * time.Millisecond)
		defer tick.Stop()
		var m runtime.MemStats
		for {
			runtime.ReadMemStats(&m)
			p.max = max(p.max, m.HeapInuse)
			select {
			case <-p.stop:
				return
			case <-tick.C:
			}
		}
	}()
	return p
}

// Check stops sampling, logs the peak and fails the test if it went above
// MaxHeap.
func (p *HeapPeak) Check(t *testing.T, what string) {
	t.Helper()
	close(p.stop)
	p.done.Wait()
	t.Logf("%s: heap peak %d MiB", what, p.max>>20)
	if p.max > MaxHeap {
		t.Errorf("%s: heap peaked at %d MiB (limit %d MiB): the file is not streamed", what, p.max>>20, MaxHeap>>20)
	}
}

// Timer logs how long a step took.
func Timer(t *testing.T, what string, n int64) func() {
	t.Helper()
	start := time.Now()
	return func() {
		d := time.Since(start)
		t.Logf("%s: %v (%.0f MiB/s)", what, d.Round(time.Millisecond), float64(n)/(1<<20)/d.Seconds())
	}
}

// String formats a hash for messages.
func String(h [32]byte) string { return fmt.Sprintf("%x", h[:8]) }

package spool

import (
	"bytes"
	"crypto/rand"
	"io"
	"os"
	"runtime"
	"testing"
)

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRoundTripAndTamper(t *testing.T) {
	for _, n := range []int{0, 1, recordSize - 1, recordSize, 3*recordSize + 5} {
		data := randomBytes(t, n)
		s, err := New()
		if err != nil {
			t.Fatal(err)
		}
		// Write in odd-sized pieces.
		for rest := data; len(rest) > 0; {
			k := min(len(rest), 7777)
			if _, err := s.Write(rest[:k]); err != nil {
				t.Fatal(err)
			}
			rest = rest[k:]
		}
		r, err := s.Reader()
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(r)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("n=%d: err=%v, equal=%v", n, err, bytes.Equal(got, data))
		}

		if n >= 64 {
			raw := make([]byte, n+64)
			k, _ := s.f.ReadAt(raw, 0)
			if bytes.Contains(raw[:k], data[:64]) {
				t.Errorf("n=%d: plaintext found in the spool file", n)
			}
			// Flip one ciphertext byte and read again.
			b := []byte{0}
			if _, err := s.f.ReadAt(b, 10); err != nil {
				t.Fatal(err)
			}
			b[0] ^= 1
			if _, err := s.f.WriteAt(b, 10); err != nil {
				t.Fatal(err)
			}
			if _, err := s.f.Seek(0, io.SeekStart); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadAll(&reader{s: s}); err == nil {
				t.Errorf("n=%d: tampered spool read without error", n)
			}
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// TestLeavesNoFile: the spool file is unlinked on creation, or removed on
// Close where the OS does not allow that.
func TestLeavesNoFile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Write(make([]byte, 2*recordSize)); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "linux" {
		if entries, _ := os.ReadDir(dir); len(entries) != 0 {
			t.Errorf("the spool file has a name while in use: %v", entries)
		}
	}
	s.Close()
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("%d files left in TMPDIR", len(entries))
	}
}

// TestDirectory: the spool may be large, so it goes to /var/tmp rather than
// /tmp, unless the user set TMPDIR.
func TestDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix directories")
	}
	t.Setenv("TMPDIR", "")
	if d := dirs(); d[0] != "/var/tmp" {
		t.Errorf("spool goes to %s", d[0])
	}
	t.Setenv("TMPDIR", "/somewhere")
	if d := dirs(); len(d) != 1 || d[0] != "/somewhere" {
		t.Errorf("TMPDIR ignored: %v", d)
	}
	t.Setenv("TMPDIR", "/nonexistent-pqpg")
	if s, err := New(); err == nil {
		s.Close()
		t.Error("a spool was created outside TMPDIR")
	}
}

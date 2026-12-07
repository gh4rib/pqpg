package packet

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// failingWriter accepts limit bytes, then fails every write.
type failingWriter struct{ limit int }

var errDiskFull = errors.New("disk full")

func (w *failingWriter) Write(p []byte) (int, error) {
	if len(p) > w.limit {
		n := w.limit
		w.limit = 0
		return n, errDiskFull
	}
	w.limit -= len(p)
	return len(p), nil
}

func TestSealersRefuseUnknownCompression(t *testing.T) {
	alice, _ := loadTestIdentity(t, "alice")
	_, bobPub := loadTestIdentity(t, "bob")
	var out bytes.Buffer
	if err := StatelessSeal(strings.NewReader("x"), &out, alice, bobPub, "lz77"); err == nil {
		t.Error("StatelessSeal accepted compression lz77")
	}
	if err := VaultSeal(strings.NewReader("x"), &out, alice, "lz77"); err == nil {
		t.Error("VaultSeal accepted compression lz77")
	}
	if _, err := SharedVaultLock(strings.NewReader("x"), &out, "AES-256-GCM", "SHAKE256", "lz77", 3, 2); err == nil {
		t.Error("SharedVaultLock accepted compression lz77")
	}
}

// TestSealersReportWriteErrors: a full disk used to produce a truncated file
// and no error.
func TestSealersReportWriteErrors(t *testing.T) {
	alice, _ := loadTestIdentity(t, "alice")
	_, bobPub := loadTestIdentity(t, "bob")
	data := randomBytes(t, 3*ChunkSize)
	for _, limit := range []int{0, 100, 5000, 2 * ChunkSize} {
		if err := StatelessSeal(bytes.NewReader(data), &failingWriter{limit}, alice, bobPub, "None"); !errors.Is(err, errDiskFull) {
			t.Errorf("StatelessSeal, writer fails after %d bytes: %v", limit, err)
		}
		if err := VaultSeal(bytes.NewReader(data), &failingWriter{limit}, alice, "None"); !errors.Is(err, errDiskFull) {
			t.Errorf("VaultSeal, writer fails after %d bytes: %v", limit, err)
		}
		if _, err := SharedVaultLock(bytes.NewReader(data), &failingWriter{limit}, "AES-256-GCM", "SHAKE256", "None", 3, 2); !errors.Is(err, errDiskFull) {
			t.Errorf("SharedVaultLock, writer fails after %d bytes: %v", limit, err)
		}
	}
}

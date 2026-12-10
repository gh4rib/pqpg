package crypto

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/gh4rib/pqpg/internal/ramdir"
)

// TestXMSSKeyStaysInRAM: the unencrypted key must not be written to the
// temporary folder, which can be on disk, and nothing may be left in RAM.
func TestXMSSKeyStaysInRAM(t *testing.T) {
	if err := ramdir.Check(); err != nil {
		t.Skip(err)
	}
	// Any use of the temporary folder fails.
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))
	a, err := NewRegistry().GetStatefulDSA("XMSSMT-SHA2_20/4_256")
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := a.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	for want := range uint64(3) {
		if c, err := a.ExtractCounter(priv); err != nil || c != want {
			t.Fatalf("counter %d (%v), want %d", c, err, want)
		}
		sig, next, err := a.Sign(priv, []byte("message"), "")
		if err != nil {
			t.Fatal(err)
		}
		if !a.Verify(pub, []byte("message"), sig) {
			t.Fatal("the signature does not verify")
		}
		priv = next
	}
	// A key length that overflows is an error, not a crash.
	bad := append([]byte{255, 255, 255, 255, 255, 255, 255, 255}, priv[8:]...)
	if _, err := a.ExtractCounter(bad); err == nil {
		t.Fatal("a corrupt key was accepted")
	}
	if _, err := os.Stat(os.Getenv("TMPDIR")); err == nil {
		t.Fatal("the temporary folder was used")
	}
}

package packet

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/gh4rib/pqpg/internal/identity"
	"github.com/klauspost/compress/zstd"
)

// TestStatelessForgedCopyDoesNotBurnMessageID: the replay cache used to
// record a message ID before anything was verified, so a forged or damaged
// copy sent first made the real envelope fail as a replay.
func TestStatelessForgedCopyDoesNotBurnMessageID(t *testing.T) {
	alice, alicePub := loadTestIdentity(t, "alice")
	bob, bobPub := loadTestIdentity(t, "bob")
	data := randomBytes(t, 3000)
	env := sealStateless(t, alice, bobPub, data, "None")
	store := newTestStore(t)

	lines := strings.Split(string(env), "\n")
	for name, boundary := range map[string]string{"payload": PayloadBoundary, "signature": SignatureBoundary} {
		forged := append([]string(nil), lines...)
		i := envelopeLine(t, forged, boundary, 0)
		forged[i] = flipBase64Line(t, forged[i], 5)
		if got, err := openStateless(store, bob, alicePub, []byte(strings.Join(forged, "\n"))); err == nil || len(got) != 0 {
			t.Fatalf("forged %s opened: err=%v", name, err)
		}
	}

	got, err := openStateless(store, bob, alicePub, env)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("real envelope after forged copies: err=%v", err)
	}
	if _, err := openStateless(store, bob, alicePub, env); !errors.Is(err, identity.ErrReplay) {
		t.Fatalf("second open: %v, want ErrReplay", err)
	}
}

// zstdBomb returns copies of one zstd frame of 128 MiB of zeros: a few
// hundred KiB that decompress to copies * 128 MiB.
func zstdBomb(t *testing.T, copies int) []byte {
	t.Helper()
	var frame bytes.Buffer
	zw, err := zstd.NewWriter(&frame, zstd.WithEncoderLevel(zstd.SpeedBestCompression))
	if err != nil {
		t.Fatal(err)
	}
	zeros := make([]byte, 1<<20)
	for i := 0; i < 128; i++ {
		if _, err := zw.Write(zeros); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return bytes.Repeat(frame.Bytes(), copies)
}

// TestStatelessVerifiesBeforeDecompressing: anyone can encrypt to a public
// key, so an envelope with a bad signature must be refused before its
// payload is decompressed. This one would inflate to 1 TiB.
func TestStatelessVerifiesBeforeDecompressing(t *testing.T) {
	alice, alicePub := loadTestIdentity(t, "alice")
	bob, bobPub := loadTestIdentity(t, "bob")
	var env bytes.Buffer
	if err := statelessSeal(bytes.NewReader(zstdBomb(t, 8192)), &env, alice, bobPub, "Zstd", true); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(env.String(), "\n")
	i := envelopeLine(t, lines, SignatureBoundary, 0)
	lines[i] = flipBase64Line(t, lines[i], 10)

	start := time.Now()
	got, err := openStateless(newTestStore(t), bob, alicePub, []byte(strings.Join(lines, "\n")))
	if err == nil || !strings.Contains(err.Error(), "FIAT-SHAMIR") || len(got) != 0 {
		t.Fatalf("forged bomb: err=%v, %d bytes", err, len(got))
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("rejecting the forged bomb took %v", d)
	}
}

func TestParsersRejectHugeLines(t *testing.T) {
	alice, alicePub := loadTestIdentity(t, "alice")
	bob, _ := loadTestIdentity(t, "bob")
	huge := strings.Repeat("A", maxHeaderLine+10)
	if _, err := openStateless(newTestStore(t), bob, alicePub, []byte(OuterHeaderBoundary+"\n"+huge+"\n")); err == nil {
		t.Error("envelope with a huge header line opened")
	}
	vault := sealVault(t, alice, []byte("x"), "None")
	i := bytes.Index(vault, []byte(VaultPayloadBoundary+"\n")) + len(VaultPayloadBoundary) + 1
	bad := append(append(append([]byte(nil), vault[:i]...), strings.Repeat("A", maxChunkLine+4)+"\n"...), vault[i:]...)
	if _, err := openVault(alice, bad); !errors.Is(err, errLineTooLong) {
		t.Errorf("vault with a huge chunk line: %v, want errLineTooLong", err)
	}
}

func TestVaultRejectsOtherSuites(t *testing.T) {
	alice, _ := loadTestIdentity(t, "alice")
	vault := sealVault(t, alice, []byte("data"), "None")
	if _, err := openVault(withSuites(alice, "ChaCha20-Poly1305", alice.Profile.XOFSuite), vault); err == nil {
		t.Error("vault opened by a profile with another AEAD")
	}
	if _, err := openVault(withSuites(alice, alice.Profile.AEADSuite, "SHA3-512"), vault); err == nil {
		t.Error("vault opened by a profile with another XOF")
	}
}

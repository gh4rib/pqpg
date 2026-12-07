package packet

import (
	"bytes"
	"errors"
	"io"
	"os"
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

func TestSpoolRoundTripAndTamper(t *testing.T) {
	for _, n := range []int{0, 1, spoolRecord - 1, spoolRecord, 3*spoolRecord + 5} {
		data := randomBytes(t, n)
		s, err := newSpool()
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
			if _, err := io.ReadAll(&spoolReader{s: s}); err == nil {
				t.Errorf("n=%d: tampered spool read without error", n)
			}
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// TestSpoolLeavesNoFile: the spool file is unlinked on creation, or removed
// on Close where the OS does not allow that.
func TestSpoolLeavesNoFile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)
	s, err := newSpool()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Write([]byte("secret")); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("%d files left in TMPDIR", len(entries))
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
	if _, _, err := openVault(alice, bad); !errors.Is(err, errLineTooLong) {
		t.Errorf("vault with a huge chunk line: %v, want errLineTooLong", err)
	}
}

func TestVaultRejectsOtherSuites(t *testing.T) {
	alice, _ := loadTestIdentity(t, "alice")
	vault := sealVault(t, alice, []byte("data"), "None")
	if _, _, err := openVault(withSuites(alice, "ChaCha20-Poly1305", alice.Profile.XOFSuite), vault); err == nil {
		t.Error("vault opened by a profile with another AEAD")
	}
	if _, _, err := openVault(withSuites(alice, alice.Profile.AEADSuite, "SHA3-512"), vault); err == nil {
		t.Error("vault opened by a profile with another XOF")
	}
}

// TestOpensVersion2Fixtures opens files written by the previous formats
// (envelope v2, vault v2, shared vault v1, detached signature v1; see
// testdata/README.md). Bob's identity uses a hybrid signature, so his files
// also check the legacy hybrid signature path.
func TestOpensVersion2Fixtures(t *testing.T) {
	alice, alicePub := loadTestIdentity(t, "alice")
	bob, bobPub := loadTestIdentity(t, "bob")

	for _, c := range []struct {
		file    string
		me      *identity.Keyring
		from    *identity.Profile
		size    int
		version int
	}{
		{"stateless-alice-to-bob-none-70000.pqc", bob, alicePub, 70000, 2},
		{"stateless-bob-to-alice-zstd-1000.pqc", alice, bobPub, 1000, 2},
	} {
		got, info, err := openStatelessInfo(newTestStore(t), c.me, c.from, readFixture(t, "legacy-v2/"+c.file))
		if err != nil || info.Version != c.version || !bytes.Equal(got, fixturePlaintext(c.size)) {
			t.Errorf("%s: err=%v, version=%d, plaintext ok=%v", c.file, err, info.Version, bytes.Equal(got, fixturePlaintext(c.size)))
		}
	}

	for _, c := range []struct {
		file string
		me   *identity.Keyring
		size int
	}{
		{"vault-alice-none-0.vault", alice, 0},
		{"vault-alice-none-65536.vault", alice, 65536},
		{"vault-bob-gzip-5000.vault", bob, 5000},
	} {
		got, info, err := openVault(c.me, readFixture(t, "legacy-v2/"+c.file))
		if err != nil || info.Version != 2 || info.RecoveredEnd || info.AmbiguousEnd || !bytes.Equal(got, fixturePlaintext(c.size)) {
			t.Errorf("%s: err=%v, info=%+v, plaintext ok=%v", c.file, err, info, bytes.Equal(got, fixturePlaintext(c.size)))
		}
	}

	shares := strings.Fields(string(readFixture(t, "legacy-v2/shared-aes256gcm-shake256-none-70000.shares")))
	var out bytes.Buffer
	err := SharedVaultUnlock(bytes.NewReader(readFixture(t, "legacy-v2/shared-aes256gcm-shake256-none-70000.vault")), &out, shares[1:])
	if err != nil || !bytes.Equal(out.Bytes(), fixturePlaintext(70000)) {
		t.Errorf("shared vault v1: err=%v, plaintext ok=%v", err, bytes.Equal(out.Bytes(), fixturePlaintext(70000)))
	}

	for name, pub := range map[string]*identity.Profile{"alice": alicePub, "bob": bobPub} {
		sig := string(readFixture(t, "legacy-v2/detached-"+name+"-shake256-1000.sig"))
		if err := VerifyCleartextStream(bytes.NewReader(fixturePlaintext(1000)), sig, pub); err != nil {
			t.Errorf("detached signature v1 by %s: %v", name, err)
		}
		if err := VerifyCleartextStream(bytes.NewReader(fixturePlaintext(999)), sig, pub); err == nil {
			t.Errorf("detached signature v1 by %s verified other data", name)
		}
	}
}

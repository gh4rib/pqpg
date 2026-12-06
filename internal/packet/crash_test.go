package packet

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gh4rib/pqpg/internal/identity"
)

// Regression tests for inputs that used to crash PQPG. Each one must now
// fail with an error, never a panic.

func TestVaultHeaderCannotCrashDecompression(t *testing.T) {
	alice, _ := loadTestIdentity(t, "alice")
	cases := map[string]string{
		// A 1-byte nonce made decryption fail; the ignored gzip.NewReader
		// error then left a nil reader that io.Copy dereferenced.
		"gzip, bad nonce":   `{"v":2,"aead_suite":"AES-256-GCM","nonce":"AA==","compression":"Gzip"}`,
		"zstd, bad nonce":   `{"v":2,"aead_suite":"AES-256-GCM","nonce":"AA==","compression":"Zstd"}`,
		"unknown codec":     `{"v":2,"aead_suite":"AES-256-GCM","nonce":"AAAAAAAAAAAAAAAA","compression":"lz77"}`,
		"chacha, bad nonce": `{"v":2,"aead_suite":"ChaCha20-Poly1305","nonce":"AA==","compression":"None"}`,
	}
	for name, meta := range cases {
		t.Run(name, func(t *testing.T) {
			vault := VaultHeaderBoundary + "\n" + b64(meta) + "\n" + VaultPayloadBoundary + "\n" + b64("chunk") + "\n" + VaultEndBoundary + "\n"
			if _, _, err := openVault(alice, []byte(vault)); err == nil {
				t.Fatal("malformed vault opened")
			}
		})
	}

	// A genuine vault whose unauthenticated compression field was flipped.
	sealed := sealVault(t, alice, []byte("data"), "None")
	lines := strings.Split(string(sealed), "\n")
	i := envelopeLine(t, lines, VaultHeaderBoundary, 0)
	lines[i] = retagCompression(t, lines[i], "Gzip")
	if got, _, err := openVault(alice, []byte(strings.Join(lines, "\n"))); err == nil || len(got) != 0 {
		t.Fatalf("compression flipped to Gzip: err=%v, %d bytes", err, len(got))
	}
}

func retagCompression(t *testing.T, metaLine, comp string) string {
	t.Helper()
	return strings.TrimSpace(withOuterHeaderJSON(t, metaLine, func(m map[string]any) { m["compression"] = comp }))
}

// withOuterHeaderJSON edits one base64 JSON header line.
func withOuterHeaderJSON(t *testing.T, line string, edit func(map[string]any)) string {
	t.Helper()
	env := withOuterHeader(t, []byte(OuterHeaderBoundary+"\n"+line+"\n"), edit)
	return strings.Split(string(env), "\n")[1]
}

func TestDetachedArmorCannotCrash(t *testing.T) {
	_, alicePub := loadTestIdentity(t, "alice")
	for _, sig := range []string{
		"",
		DetachedHeader,
		DetachedFooter,
		DetachedFooter + "\n" + DetachedHeader, // footer first: used to slice [start:end] with end < start
		DetachedHeader + "\n!!!not base64!!!\n" + DetachedFooter,
		DetachedHeader + "\n" + b64(`{"dsa_suite":"No-Such-DSA","hash_suite":"SHAKE256"}`) + "\n" + DetachedFooter,
		DetachedHeader + "\n" + b64(`{"dsa_suite":"ML-DSA-65","hash_suite":"No-Such-XOF"}`) + "\n" + DetachedFooter,
	} {
		if err := VerifyCleartextStream(strings.NewReader("m"), sig, alicePub); err == nil {
			t.Errorf("VerifyCleartextStream accepted %q", sig)
		}
		if err := VerifyStatefulCleartextStream(strings.NewReader("m"), sig, alicePub); err == nil {
			t.Errorf("VerifyStatefulCleartextStream accepted %q", sig)
		}
	}
}

// TestDetachedSignatureSuiteMustMatchProfile: a signature naming another
// scheme than the sender's profile is refused, not verified with it.
func TestDetachedSignatureSuiteMustMatchProfile(t *testing.T) {
	alice, alicePub := loadTestIdentity(t, "alice")
	sig, err := SignCleartextStream(strings.NewReader("m"), alice, "SHAKE256")
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyCleartextStream(strings.NewReader("m"), sig, alicePub); err != nil {
		t.Fatalf("genuine signature: %v", err)
	}
	other := *alicePub
	other.DSASuite = "ML-DSA-87"
	if err := VerifyCleartextStream(strings.NewReader("m"), sig, &other); err == nil {
		t.Fatal("signature verified against a profile with a different suite")
	}
}

func TestStatelessSealRefusesStatefulIdentity(t *testing.T) {
	id := newStatefulID(t, statefulSuites[0])
	_, bobPub := loadTestIdentity(t, "bob")
	kr, err := loadKeyringDir(id.privDir)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	// Used to dereference the nil DSA that GetDSA returns for LMS/XMSS.
	if err := StatelessSeal(strings.NewReader("x"), &out, kr, bobPub, "None"); err == nil {
		t.Fatal("a stateful identity sealed an envelope")
	}
}

func TestSharedVaultRejectsMalformedShares(t *testing.T) {
	var v bytes.Buffer
	shares, err := SharedVaultLock(strings.NewReader("shared secret data"), &v, "AES-256-GCM", "SHAKE256", "None", 3, 2)
	if err != nil {
		t.Fatal(err)
	}
	vault := v.Bytes()
	unlock := func(shares ...string) error {
		var out bytes.Buffer
		err := SharedVaultUnlock(bytes.NewReader(vault), &out, shares)
		if err != nil && out.Len() != 0 {
			t.Fatalf("error with output: %v", err)
		}
		return err
	}
	if err := unlock(shares[0], shares[2]); err != nil {
		t.Fatalf("two genuine shares: %v", err)
	}
	idx0 := "0." + strings.SplitN(shares[0], ".", 2)[1]
	for name, s := range map[string][]string{
		"too few":         {shares[0]},
		"repeated index":  {shares[0], shares[0]},
		"index zero":      {shares[0], idx0},
		"bad index":       {shares[0], "x." + strings.SplitN(shares[1], ".", 2)[1]},
		"bad scalar":      {shares[0], "2.AAAA"},
		"no separator":    {shares[0], "garbage"},
		"forged share":    {shares[0], "2." + strings.SplitN(shares[2], ".", 2)[1]},
		"not base64 at y": {shares[0], "2.!!!"},
	} {
		if err := unlock(s...); err == nil {
			t.Errorf("%s: unlocked", name)
		}
	}

	lines := strings.Split(string(vault), "\n")
	i := envelopeLine(t, lines, SharedHeaderBoundary, 0)
	lines[i] = withOuterHeaderJSON(t, lines[i], func(m map[string]any) { m["xof_suite"] = "No-Such-XOF" })
	bad := strings.Join(lines, "\n")
	if err := SharedVaultUnlock(strings.NewReader(bad), &bytes.Buffer{}, shares[:2]); err == nil {
		t.Error("unknown XOF accepted")
	}
}

func TestExtractFromImageRefusesHugeDimensions(t *testing.T) {
	// A valid PNG signature and IHDR chunk claiming 100000 x 100000 pixels,
	// which image.Decode would try to allocate (40 GB).
	var png bytes.Buffer
	png.WriteString("\x89PNG\r\n\x1a\n")
	ihdr := make([]byte, 13)
	binary.BigEndian.PutUint32(ihdr[0:], 100000)
	binary.BigEndian.PutUint32(ihdr[4:], 100000)
	ihdr[8], ihdr[9] = 8, 6 // 8-bit RGBA
	chunk := append([]byte("IHDR"), ihdr...)
	binary.Write(&png, binary.BigEndian, uint32(len(ihdr)))
	png.Write(chunk)
	binary.Write(&png, binary.BigEndian, crc32.ChecksumIEEE(chunk))

	path := filepath.Join(t.TempDir(), "huge.png")
	if err := os.WriteFile(path, png.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	err := ExtractFromImage(path, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "pixels") {
		t.Fatalf("huge image: %v", err)
	}
}

func loadKeyringDir(privDir string) (*identity.Keyring, error) {
	return identity.LoadKeyring(privDir, testPassphrase)
}

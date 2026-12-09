package packet

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gh4rib/pqpg/internal/identity"
	"github.com/gh4rib/pqpg/internal/pqkey"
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
			if _, err := openVault(alice, []byte(vault)); err == nil {
				t.Fatal("malformed vault opened")
			}
		})
	}

	// A genuine vault whose unauthenticated compression field was flipped.
	sealed := sealVault(t, alice, []byte("data"), "None")
	lines := strings.Split(string(sealed), "\n")
	i := envelopeLine(t, lines, VaultHeaderBoundary, 0)
	lines[i] = retagCompression(t, lines[i], "Gzip")
	if got, err := openVault(alice, []byte(strings.Join(lines, "\n"))); err == nil || len(got) != 0 {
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
		"-----BEGIN PQPG SIGNATURE-----",
		"-----END PQPG SIGNATURE-----\n-----BEGIN PQPG SIGNATURE-----",
		"-----BEGIN PQPG SIGNATURE-----\n\n!!!not base64!!!\n-----END PQPG SIGNATURE-----",
		"-----BEGIN PQPG PUBLIC KEY BLOCK-----\n\n-----END PQPG PUBLIC KEY BLOCK-----",
		"\xc2\xff\xff\xff\xff\xff",
	} {
		if _, err := VerifyDetached(strings.NewReader("m"), []byte(sig), alicePub); err == nil {
			t.Errorf("VerifyDetached accepted %q", sig)
		}
	}
}

// TestDetachedSignatureMustMatchKey: a signature is verified only against
// the key that made it.
func TestDetachedSignatureMustMatchKey(t *testing.T) {
	alice, alicePub := loadTestIdentity(t, "alice")
	_, bobPub := loadTestIdentity(t, "bob")
	sig, err := SignDetached(strings.NewReader("m"), alice)
	if err != nil {
		t.Fatal(err)
	}
	info, err := VerifyDetached(strings.NewReader("m"), []byte(sig), alicePub)
	if err != nil {
		t.Fatalf("genuine signature: %v", err)
	}
	if info.Fingerprint != alicePub.Fingerprint || time.Since(info.Created) > time.Minute {
		t.Errorf("info %+v", info)
	}
	if _, err := VerifyDetached(strings.NewReader("m"), []byte(sig), bobPub); err == nil {
		t.Fatal("signature verified against another key")
	}
	if _, err := VerifyDetached(strings.NewReader("n"), []byte(sig), alicePub); !errors.Is(err, pqkey.ErrBadDocumentSignature) {
		t.Fatalf("changed file: %v", err)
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

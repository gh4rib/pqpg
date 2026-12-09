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

func TestSealRefusesStatefulIdentity(t *testing.T) {
	id := newStatefulID(t, statefulSuites[0])
	_, bobPub := loadTestIdentity(t, "bob")
	kr, err := loadKeyringDir(id.privDir)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	// Used to dereference the nil DSA that GetDSA returns for LMS/XMSS.
	if err := Seal(strings.NewReader("x"), &out, kr, []*identity.Profile{bobPub}, "None"); !errors.Is(err, ErrStatefulSigner) || out.Len() != 0 {
		t.Fatalf("a stateful identity signed a message: %v, %d octets", err, out.Len())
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

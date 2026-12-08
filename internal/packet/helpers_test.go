package packet

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/gh4rib/pqpg/internal/identity"
	"golang.org/x/crypto/sha3"
)

// The test identities live in testdata/ids so that the legacy fixtures in
// testdata/ stay openable. They protect nothing: their passphrase is below.
// Regenerate them (which invalidates every fixture) with
//
//	PQPG_REGEN_TEST_IDS=1 go test -run TestRegenerateTestIdentities ./internal/packet/
const testPassphrase = "pqpg-test-passphrase"

// testIdentitySuites gives each test identity a different KEM, DSA, AEAD and
// XOF so that a round trip exercises two distinct suites.
var testIdentitySuites = map[string][4]string{
	"alice": {"Hybrid-ML-KEM-768+X25519", "ML-DSA-65", "AES-256-GCM", "SHAKE256"},
	"bob":   {"Hybrid-ML-KEM-1024+X448", "Hybrid-ML-DSA-87+Ed448", "ChaCha20-Poly1305", "SHA3-512"},
}

type testIdentity struct {
	kr  *identity.Keyring
	pub *identity.Profile
}

var testIdentityCache sync.Map // name -> *testIdentity

func testIdentityDir(name string) string {
	return filepath.Join("testdata", "ids", "keys_"+name)
}

// loadTestIdentity returns the keyring and public profile of a test identity.
// Each call returns fresh copies, so a test may modify them.
func loadTestIdentity(t testing.TB, name string) (*identity.Keyring, *identity.Profile) {
	t.Helper()
	v, ok := testIdentityCache.Load(name)
	if !ok {
		kr, err := identity.LoadKeyring(filepath.Join(testIdentityDir(name), "private"), testPassphrase)
		if err != nil {
			t.Fatalf("load test identity %s: %v", name, err)
		}
		pub, err := identity.LoadProfile(filepath.Join(testIdentityDir(name), "public"))
		if err != nil {
			t.Fatalf("load test profile %s: %v", name, err)
		}
		v, _ = testIdentityCache.LoadOrStore(name, &testIdentity{kr: kr, pub: pub})
	}
	id := v.(*testIdentity)
	kr := *id.kr
	kr.KEMPrivKey = bytes.Clone(id.kr.KEMPrivKey)
	kr.DSAPrivKey = bytes.Clone(id.kr.DSAPrivKey)
	pub := *id.pub
	return &kr, &pub
}

// newTestStore opens an empty session store with a random master key.
func newTestStore(t testing.TB) *identity.SessionStore {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	s, err := identity.OpenSessionStore(t.TempDir(), key)
	if err != nil {
		t.Fatalf("OpenSessionStore: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// fixturePlaintext returns n deterministic bytes, so the legacy fixtures in
// testdata/ need not store their plaintext.
func fixturePlaintext(n int) []byte {
	out := make([]byte, n)
	h := sha3.NewShake256()
	h.Write([]byte("pqpg-legacy-fixture-plaintext"))
	h.Read(out)
	return out
}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	return b
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// payloadSizes covers the empty input and both sides of the chunk boundary.
var payloadSizes = []int{0, 1, 100, ChunkSize - 1, ChunkSize, ChunkSize + 1, 2 * ChunkSize, 2*ChunkSize + 7}

var compressions = []string{"None", "Gzip", "Zstd"}

func TestRegenerateTestIdentities(t *testing.T) {
	if os.Getenv("PQPG_REGEN_TEST_IDS") != "1" {
		t.Skip("set PQPG_REGEN_TEST_IDS=1 to regenerate testdata/ids")
	}
	for name, s := range testIdentitySuites {
		if err := os.RemoveAll(testIdentityDir(name)); err != nil {
			t.Fatal(err)
		}
		_, err := identity.GenerateIdentity(identity.NewIdentity{
			Name: name, Email: name + "@example.invalid", Comment: "pqpg test identity",
			KEMSuite: s[0], DSASuite: s[1], AEADSuite: s[2], XOFSuite: s[3],
		}, filepath.Join("testdata", "ids"), testPassphrase)
		if err != nil {
			t.Fatalf("GenerateIdentity %s: %v", name, err)
		}
	}
}

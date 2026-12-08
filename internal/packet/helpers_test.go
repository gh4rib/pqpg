package packet

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/gh4rib/pqpg/internal/identity"
)

// testPassphrase protects the test identities, which are generated once per
// test binary in a temporary folder.
const testPassphrase = "pqpg-test-passphrase"

// testIdentitySuites gives each test identity a different KEM, DSA, AEAD and
// XOF so that a round trip exercises two distinct suites. Bob signs with a
// hybrid scheme.
var testIdentitySuites = map[string][4]string{
	"alice": {"Hybrid-ML-KEM-768+X25519", "ML-DSA-65", "AES-256-GCM", "SHAKE256"},
	"bob":   {"Hybrid-ML-KEM-1024+X448", "Hybrid-ML-DSA-87+Ed448", "ChaCha20-Poly1305", "SHA3-512"},
}

type testIdentity struct {
	kr  *identity.Keyring
	pub *identity.Profile
}

var (
	testIDsOnce sync.Once
	testIDsDir  string
	testIDsErr  error
	testIDs     = map[string]*testIdentity{}
)

func TestMain(m *testing.M) {
	code := m.Run()
	if testIDsDir != "" {
		os.RemoveAll(testIDsDir)
	}
	os.Exit(code)
}

// testIdentityDir returns the keys_<name> folder of a test identity.
func testIdentityDir(t testing.TB, name string) string {
	t.Helper()
	loadTestIdentity(t, name)
	return filepath.Join(testIDsDir, "keys_"+name)
}

// loadTestIdentity returns the keyring and public profile of a test identity.
// Each call returns fresh copies of the keyring, so a test may modify it.
func loadTestIdentity(t testing.TB, name string) (*identity.Keyring, *identity.Profile) {
	t.Helper()
	testIDsOnce.Do(func() {
		if testIDsDir, testIDsErr = os.MkdirTemp("", "pqpg-packet-test-*"); testIDsErr != nil {
			return
		}
		for n, s := range testIdentitySuites {
			pub, err := identity.GenerateIdentity(identity.NewIdentity{
				Name: n, Email: n + "@example.invalid", Comment: "pqpg test identity",
				KEMSuite: s[0], DSASuite: s[1], AEADSuite: s[2], XOFSuite: s[3],
				// Created a day ago, so tests can date revocations in the past.
				Now: time.Now().Add(-24 * time.Hour),
			}, testIDsDir, testPassphrase)
			if err != nil {
				testIDsErr = err
				return
			}
			kr, err := identity.LoadKeyring(filepath.Join(testIDsDir, "keys_"+n, "private"), testPassphrase)
			if err != nil {
				testIDsErr = err
				return
			}
			testIDs[n] = &testIdentity{kr: kr, pub: pub}
		}
	})
	if testIDsErr != nil {
		t.Fatalf("generate test identities: %v", testIDsErr)
	}
	id, ok := testIDs[name]
	if !ok {
		t.Fatalf("no test identity %q", name)
	}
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

// payloadSizes covers the empty input and both sides of the chunk boundary.
var payloadSizes = []int{0, 1, 100, ChunkSize - 1, ChunkSize, ChunkSize + 1, 2 * ChunkSize, 2*ChunkSize + 7}

var compressions = []string{"None", "Gzip", "Zstd"}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

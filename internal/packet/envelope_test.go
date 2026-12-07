package packet

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/gh4rib/pqpg/internal/crypto"
)

var envelopeXOFs = []string{"SHAKE128", "SHAKE256", "SHA3-256", "SHA3-384", "SHA3-512", "SHA-512",
	"KangarooTwelve", "Skein-256", "Skein-512", "Skein-1024", "BLAKE3-512"}

// xofOfEmpty is the output an XOF gives with no input: the version 1 payload key.
func xofOfEmpty(t *testing.T, suite string, n int) []byte {
	t.Helper()
	x, err := crypto.NewRegistry().GetXOF(suite)
	if err != nil {
		t.Fatal(err)
	}
	return x.Derive(nil, n)
}

// TestEnvelopeKeysV2 pins the properties the version 1 derivation lacked:
// both keys depend on the message key, and neither is a public constant.
func TestEnvelopeKeysV2(t *testing.T) {
	mk1 := bytes.Repeat([]byte{1}, XOFDeriveSize)
	mk2 := bytes.Repeat([]byte{2}, XOFDeriveSize)
	for _, suite := range envelopeXOFs {
		for _, keySize := range []int{16, 32, 64, 128} { // Threefish-1024 takes 128
			h1, p1, err := deriveEnvelopeKeys(EnvelopeVersion, suite, mk1, keySize)
			if err != nil {
				t.Fatalf("%s: %v", suite, err)
			}
			h1b, p1b, _ := deriveEnvelopeKeys(EnvelopeVersion, suite, mk1, keySize)
			h2, p2, _ := deriveEnvelopeKeys(EnvelopeVersion, suite, mk2, keySize)
			empty := xofOfEmpty(t, suite, keySize)

			switch {
			case len(h1) != keySize || len(p1) != keySize:
				t.Errorf("%s/%d: key lengths %d, %d", suite, keySize, len(h1), len(p1))
			case !bytes.Equal(h1, h1b) || !bytes.Equal(p1, p1b):
				t.Errorf("%s/%d: derivation is not deterministic", suite, keySize)
			case bytes.Equal(h1, p1):
				t.Errorf("%s/%d: header key equals payload key", suite, keySize)
			case bytes.Equal(p1, p2) || bytes.Equal(h1, h2):
				t.Errorf("%s/%d: a key does not depend on the message key", suite, keySize)
			case bytes.Equal(p1, empty) || bytes.Equal(h1, empty):
				t.Errorf("%s/%d: a key equals the XOF of the empty string", suite, keySize)
			}
		}
	}
}

// TestEnvelopeKeysV1PayloadKeyIsConstant documents the version 1 flaw that
// the legacy decode path has to reproduce.
func TestEnvelopeKeysV1PayloadKeyIsConstant(t *testing.T) {
	for _, suite := range envelopeXOFs {
		_, p1, err := deriveEnvelopeKeys(1, suite, bytes.Repeat([]byte{1}, XOFDeriveSize), 32)
		if err != nil {
			t.Fatal(err)
		}
		_, p2, _ := deriveEnvelopeKeys(1, suite, bytes.Repeat([]byte{2}, XOFDeriveSize), 32)
		if !bytes.Equal(p1, p2) || !bytes.Equal(p1, xofOfEmpty(t, suite, 32)) {
			t.Errorf("%s: version 1 payload key is not the expected constant", suite)
		}
	}
	if _, _, err := deriveEnvelopeKeys(EnvelopeVersion+1, "SHAKE256", make([]byte, 64), 32); err == nil {
		t.Error("unknown version accepted")
	}
}

// TestMessageKeyV3BindsCiphertextAndRecipient: from version 3 the message
// key depends on the KEM ciphertext and the receiver's public key, not only
// on the shared secret; the field boundaries are unambiguous.
func TestMessageKeyV3BindsCiphertextAndRecipient(t *testing.T) {
	ss, ct, pk := []byte("shared-secret"), []byte("kem-ciphertext"), []byte("receiver-public-key")
	key := func(version int, ss, ct, pk []byte) []byte {
		t.Helper()
		k, err := deriveMessageKey(version, "SHAKE256", ss, ct, pk)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	base := key(EnvelopeVersion, ss, ct, pk)
	for name, other := range map[string][]byte{
		"other ciphertext": key(EnvelopeVersion, ss, []byte("kem-ciphertexT"), pk),
		"other recipient":  key(EnvelopeVersion, ss, ct, []byte("receiver-public-keY")),
		"other secret":     key(EnvelopeVersion, []byte("shared-secreT"), ct, pk),
		"moved boundary":   key(EnvelopeVersion, append(ss, ct[0]), ct[1:], pk),
		"version 2":        key(2, ss, ct, pk),
	} {
		if bytes.Equal(base, other) {
			t.Errorf("%s: same message key", name)
		}
	}
	// Versions 1 and 2 ignore the ciphertext and the key.
	if !bytes.Equal(key(2, ss, ct, pk), key(2, ss, nil, nil)) || !bytes.Equal(key(1, ss, ct, pk), key(2, ss, nil, nil)) {
		t.Error("version 1/2 message key changed")
	}
}

// outerHeader decodes the outer header line of an envelope as a JSON map.
func outerHeader(t *testing.T, lines []string) (int, map[string]any) {
	t.Helper()
	i := envelopeLine(t, lines, OuterHeaderBoundary, 0)
	raw, err := base64.StdEncoding.DecodeString(lines[i])
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return i, m
}

func withOuterHeader(t *testing.T, env []byte, edit func(map[string]any)) []byte {
	t.Helper()
	lines := strings.Split(string(env), "\n")
	i, m := outerHeader(t, lines)
	edit(m)
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	lines[i] = base64.StdEncoding.EncodeToString(raw)
	return []byte(strings.Join(lines, "\n"))
}

func TestStatelessWritesCurrentVersion(t *testing.T) {
	alice, alicePub := loadTestIdentity(t, "alice")
	bob, bobPub := loadTestIdentity(t, "bob")
	env := sealStateless(t, alice, bobPub, []byte("hello"), "None")
	_, m := outerHeader(t, strings.Split(string(env), "\n"))
	if v, _ := m["v"].(float64); int(v) != EnvelopeVersion {
		t.Fatalf("outer header v = %v, want %d", m["v"], EnvelopeVersion)
	}
	for _, gone := range []string{"ephemeral_pub", "msg_num", "target_pub_key"} {
		if _, ok := m[gone]; ok {
			t.Errorf("outer header still carries the ratchet field %q", gone)
		}
	}
	_, info, err := openStatelessInfo(newTestStore(t), bob, alicePub, env)
	if err != nil || info.Version != EnvelopeVersion {
		t.Fatalf("open: version %d, err %v", info.Version, err)
	}
}

// TestStatelessOpensVersion1Fixtures opens envelopes written by PQPG before
// the version 2 format (testdata/legacy-v1, see testdata/README.md).
func TestStatelessOpensVersion1Fixtures(t *testing.T) {
	_, alicePub := loadTestIdentity(t, "alice")
	bob, _ := loadTestIdentity(t, "bob")
	// The first fixture was sealed to Bob's key with other suites than his
	// profile's, so it opens only with a profile naming those suites.
	for name, c := range map[string]struct {
		size      int
		aead, xof string
	}{
		"legacy-v1/stateless-alice-to-bob-aes256gcm-shake256-70000.pqc":   {70000, "AES-256-GCM", "SHAKE256"},
		"legacy-v1/stateless-alice-to-bob-chacha20-sha3512-zstd-1000.pqc": {1000, "ChaCha20-Poly1305", "SHA3-512"},
	} {
		t.Run(name, func(t *testing.T) {
			got, info, err := openStatelessInfo(newTestStore(t), withSuites(bob, c.aead, c.xof), alicePub, readFixture(t, name))
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			if info.Version != 1 {
				t.Errorf("reported version %d, want 1", info.Version)
			}
			if !bytes.Equal(got, fixturePlaintext(c.size)) {
				t.Fatal("plaintext mismatch")
			}
		})
	}
}

// TestStatelessRejectsVersionChange checks that the version field cannot be
// moved: it is part of the authenticated outer header.
func TestStatelessRejectsVersionChange(t *testing.T) {
	alice, alicePub := loadTestIdentity(t, "alice")
	bob, bobPub := loadTestIdentity(t, "bob")
	env := sealStateless(t, alice, bobPub, randomBytes(t, 5000), "None")

	cases := map[string]func(map[string]any){
		"downgrade to v1": func(m map[string]any) { delete(m, "v") },
		"downgrade to v2": func(m map[string]any) { m["v"] = 2 },
		"future version":  func(m map[string]any) { m["v"] = EnvelopeVersion + 1 },
		"ratchet flag":    func(m map[string]any) { delete(m, "v"); m["is_stateless"] = false },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := openStateless(newTestStore(t), bob, alicePub, withOuterHeader(t, env, edit))
			if err == nil || len(got) != 0 {
				t.Fatalf("err=%v, %d bytes of output", err, len(got))
			}
		})
	}

	// A v1 fixture cannot be relabelled as v2 either.
	v1 := readFixture(t, "legacy-v1/stateless-alice-to-bob-aes256gcm-shake256-70000.pqc")
	relabelled := withOuterHeader(t, v1, func(m map[string]any) { m["v"] = EnvelopeVersion })
	if got, err := openStateless(newTestStore(t), withSuites(bob, "AES-256-GCM", "SHAKE256"), alicePub, relabelled); err == nil || len(got) != 0 {
		t.Fatalf("v1 relabelled as v2: err=%v, %d bytes of output", err, len(got))
	}
}

func TestStatelessRejectsUnknownSuites(t *testing.T) {
	alice, alicePub := loadTestIdentity(t, "alice")
	bob, bobPub := loadTestIdentity(t, "bob")
	env := sealStateless(t, alice, bobPub, []byte("x"), "None")
	for _, field := range []string{"outer_xof", "outer_aead"} {
		t.Run(field, func(t *testing.T) {
			bad := withOuterHeader(t, env, func(m map[string]any) { m[field] = "No-Such-Suite" })
			if _, err := openStateless(newTestStore(t), bob, alicePub, bad); err == nil {
				t.Fatal("unknown suite accepted")
			}
		})
	}
}

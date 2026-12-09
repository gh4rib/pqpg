package pqkey

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gh4rib/pqpg/internal/crypto"
)

// fastS2K makes Argon2 cheap for the tests of this file.
func fastS2K(t *testing.T) {
	saved := newKeyS2K
	newKeyS2K = argonS2K{time: 1, threads: 1, memoryEx: 6}
	t.Cleanup(func() { newKeyS2K = saved })
}

func protect(t *testing.T, p party, signSecret []byte, pass string) []byte {
	t.Helper()
	b, err := ProtectSecretKeys(p.key, SecretKeys{Sign: signSecret, KEM: p.secret}, []byte(pass), aeadID(t, "AES-256-GCM"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSecretKeysRoundTrip(t *testing.T) {
	fastS2K(t)
	for _, algs := range [][2]string{{"ML-DSA-65", "ML-KEM-768"}, {"Hybrid-ML-DSA-87+Ed448", "Hybrid-ML-KEM-1024+X448"}, {"LMS_H10_W2", "ML-KEM-768"}} {
		t.Run(algs[0], func(t *testing.T) {
			p := newParty(t, algs[0], algs[1])
			sign := []byte("primary secret " + algs[0])
			for _, aead := range []string{"AES-256-GCM", "Deoxys-II-256-128", "Threefish-1024-EtM", "Ascon-80pq"} {
				data, err := ProtectSecretKeys(p.key, SecretKeys{Sign: sign, KEM: p.secret}, []byte("pass"), aeadID(t, aead))
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.HasPrefix(data, []byte("-----BEGIN "+SecretArmorType+"-----")) {
					t.Fatalf("armor %.40q", data)
				}
				sk, err := UnprotectSecretKeys(data, p.key, []byte("pass"))
				if err != nil {
					t.Fatalf("%s: %v", aead, err)
				}
				if !bytes.Equal(sk.Sign, sign) || !bytes.Equal(sk.KEM, p.secret) {
					t.Fatalf("%s: keys differ", aead)
				}
			}
		})
	}
}

func TestSecretKeysRefuse(t *testing.T) {
	fastS2K(t)
	alice := newParty(t, "ML-DSA-65", "ML-KEM-768")
	bob := newParty(t, "ML-DSA-65", "ML-KEM-768")
	data := protect(t, alice, []byte("sign secret"), "right")
	if _, err := UnprotectSecretKeys(data, alice.key, []byte("wrong")); !errors.Is(err, ErrWrongPassphrase) {
		t.Errorf("wrong passphrase: %v", err)
	}
	if _, err := UnprotectSecretKeys(data, bob.key, []byte("right")); err == nil {
		t.Error("private keys accepted for another public key")
	}
	raw, err := dearmorAs(SecretArmorType, data)
	if err != nil {
		t.Fatal(err)
	}
	for i := range raw {
		bad := bytes.Clone(raw)
		bad[i] ^= 0x01
		if _, err := UnprotectSecretKeys(bad, alice.key, []byte("right")); err == nil {
			t.Fatalf("octet %d of %d changed, still decrypted", i, len(raw))
		}
	}
	// The two packets swapped, one dropped, or a third added.
	pkts, _ := parsePackets(raw)
	enc := func(ps ...packet) []byte {
		var b []byte
		for _, p := range ps {
			b = appendPacket(b, p.tag, p.body)
		}
		return b
	}
	for name, b := range map[string][]byte{
		"swapped": enc(pkts[1], pkts[0]),
		"one":     enc(pkts[0]),
		"three":   enc(pkts[0], pkts[1], pkts[1]),
		"retag":   enc(packet{tag: tagSecretKey, body: pkts[1].body}, pkts[0]),
	} {
		if _, err := UnprotectSecretKeys(b, alice.key, []byte("right")); err == nil {
			t.Errorf("%s packets accepted", name)
		}
	}
	old := "-----BEGIN PQPG PROTECTED PRIVATE KEY-----\neyJhZWFkX3N1aXRlIjoiIn0=\n-----END PQPG PROTECTED PRIVATE KEY-----"
	if _, err := UnprotectSecretKeys([]byte(old), alice.key, []byte("right")); !errors.Is(err, ErrOldPrivateKey) {
		t.Errorf("old format: %v", err)
	}
}

// TestSecretKeysS2KBounds: a key file cannot ask for unbounded Argon2 work.
func TestSecretKeysS2KBounds(t *testing.T) {
	salt := make([]byte, argonSaltSize)
	for name, s := range map[string]argonS2K{
		"zero passes": {salt: salt, time: 0, threads: 1, memoryEx: 10},
		"many passes": {salt: salt, time: maxArgonTime + 1, threads: 1, memoryEx: 10},
		"huge memory": {salt: salt, time: 1, threads: 1, memoryEx: maxArgonMemoryEx + 1},
		"no lanes":    {salt: salt, time: 1, threads: 0, memoryEx: 10},
		"tiny memory": {salt: salt, time: 1, threads: 4, memoryEx: 4},
	} {
		if _, err := parseArgonS2K(s.encode()); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := parseArgonS2K(newKeyS2K.encodeWith(salt)); err != nil {
		t.Errorf("default parameters refused: %v", err)
	}
}

// TestSecretKeysDefaultCost pins the Argon2 cost of new keys.
func TestSecretKeysDefaultCost(t *testing.T) {
	if newKeyS2K.time != 3 || newKeyS2K.threads != 4 || newKeyS2K.memoryEx != 18 {
		t.Fatalf("Argon2 parameters %+v", newKeyS2K)
	}
	alice := newParty(t, "ML-DSA-65", "ML-KEM-768")
	data := protect(t, alice, []byte("s"), "p")
	if !strings.Contains(string(data), "PRIVATE KEY BLOCK") {
		t.Fatal("armor")
	}
	raw, _ := dearmorAs(SecretArmorType, data)
	pkts, _ := parsePackets(raw)
	p, _, err := parseSecretPacket(pkts[0].body, crypto.KindSignature)
	if err != nil || p.s2k.time != 3 || p.s2k.memoryEx != 18 || p.s2k.threads != 4 {
		t.Fatalf("written S2K %+v, %v", p.s2k, err)
	}
}

// TestSecretKeysGolden pins the private key packets for fixed keys, salt
// and nonces (Argon2 at the test cost). The value was recomputed
// independently with Python's cryptography package (Argon2id, HKDF-SHA3-512
// and AES-GCM over the same inputs).
func TestSecretKeysGolden(t *testing.T) {
	fastS2K(t)
	saved := randReader
	randReader = fixedReader(0x5A)
	defer func() { randReader = saved }()
	k := &Key{
		Primary: PublicKey{Created: t0, Algorithm: algo(t, "ML-DSA-65"), Material: bytes.Repeat([]byte{1}, 32)},
		Subkey:  PublicKey{Created: t0, Algorithm: algo(t, "ML-KEM-768"), Material: bytes.Repeat([]byte{2}, 32)},
	}
	data, err := ProtectSecretKeys(k, SecretKeys{Sign: []byte("sign secret"), KEM: []byte("kem secret")}, []byte("passphrase"), aeadID(t, "AES-256-GCM"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := dearmorAs(SecretArmorType, data)
	if err != nil {
		t.Fatal(err)
	}
	got := fmt.Sprintf("%x", raw)
	golden := filepath.Join("testdata", "secret-v2.golden")
	if *update {
		if err := os.WriteFile(golden, []byte(got+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if got != strings.TrimSpace(string(want)) {
		t.Fatalf("private key packets = %s\nwant %s", got, want)
	}
}

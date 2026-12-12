package packet

import (
	"bytes"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/gh4rib/pqpg/internal/identity"
)

// TestAllSuites runs what users do with an identity (messages to itself and
// to another identity and back, a vault, detached signatures, stateful ones
// for LMS/XMSS, each with a tamper check) over a random set of suites that
// together use every KEM, signature scheme, AEAD and hash at least once. It
// costs a few minutes (two Argon2 runs per suite plus key generation), so it
// runs only with PQPG_ALL_SUITES=1:
//
//	PQPG_ALL_SUITES=1 go test -run TestAllSuites -v ./internal/packet/
//
// The set is drawn from a seed the test logs; PQPG_SUITES_SEED=N repeats a
// run. Tall LMS/XMSS trees take minutes to hours to generate, so LMS/XMSS
// run as one small LMS suite and one small XMSS^MT suite (see fastStateful),
// and the other stateful schemes are left out of the coverage.
func TestAllSuites(t *testing.T) {
	if os.Getenv("PQPG_ALL_SUITES") != "1" {
		t.Skip("set PQPG_ALL_SUITES=1 to run every algorithm once (a few minutes)")
	}
	seed := time.Now().UnixNano()
	if v := os.Getenv("PQPG_SUITES_SEED"); v != "" {
		var err error
		if seed, err = strconv.ParseInt(v, 10, 64); err != nil {
			t.Fatalf("PQPG_SUITES_SEED: %v", err)
		}
	}
	t.Logf("PQPG_SUITES_SEED=%d", seed)
	picked := pickSuites(t, rand.New(rand.NewPCG(uint64(seed), 0)))
	t.Logf("%d of %d suites cover every algorithm", len(picked), len(crypto.AllSuites()))

	alice, alicePub := loadTestIdentity(t, "alice")
	sem := make(chan struct{}, 4) // Argon2 uses 256 MiB per key
	t.Run("suites", func(t *testing.T) {
		for _, s := range picked {
			kem, sig, aead, hash := s.Names()
			info, _ := crypto.PubKeyByName(sig)
			t.Run(strconv.Itoa(int(s.ID)), func(t *testing.T) {
				t.Parallel()
				sem <- struct{}{}
				defer func() { <-sem }()
				t.Logf("%s | %s | %s | %s", kem, sig, aead, hash)
				checkSuite(t, [4]string{kem, sig, aead, hash}, info.Stateful, alice, alicePub)
			})
		}
	})
}

// pickSuites walks the suites in random order and keeps each one that uses a
// KEM, stateless signature scheme, AEAD or hash no kept suite uses yet, plus
// the first small LMS suite and the first small XMSS^MT suite. It fails if
// some algorithm of a runnable suite stays uncovered.
func pickSuites(t *testing.T, rng *rand.Rand) []crypto.Suite {
	all := crypto.AllSuites()
	rng.Shuffle(len(all), func(i, j int) { all[i], all[j] = all[j], all[i] })
	covered, want := map[string]bool{}, map[string]bool{}
	var lms, xmss bool
	var picked []crypto.Suite
	for _, s := range all {
		if s.Engine == crypto.EngineOQS && !crypto.OQSAvailable {
			continue
		}
		kem, sig, aead, hash := s.Names()
		comps := []string{"KEM " + kem, "AEAD " + aead, "hash " + hash}
		info, _ := crypto.PubKeyByName(sig)
		keep := false
		switch {
		case !info.Stateful:
			comps = append(comps, "signature "+sig)
		case strings.HasPrefix(sig, "LMS") && !lms && fastStateful(sig):
			lms, keep = true, true
		case strings.HasPrefix(sig, "XMSS") && !xmss && fastStateful(sig):
			xmss, keep = true, true
		}
		for _, c := range comps {
			want[c] = true
			keep = keep || (!info.Stateful && !covered[c])
		}
		if !keep {
			continue
		}
		for _, c := range comps {
			covered[c] = true
		}
		picked = append(picked, s)
	}
	for c := range want {
		if !covered[c] {
			t.Errorf("%s is in no suite this test can run", c)
		}
	}
	if !lms || !xmss {
		t.Errorf("no small LMS (%v) or XMSS^MT (%v) suite", lms, xmss)
	}
	return picked
}

// fastStateful reports whether an LMS/XMSS parameter set generates quickly:
// LMS with a tree of at most 2^10 leaves, XMSS^MT with 2^5 per layer.
// Single-tree XMSS (height 20 in every suite) takes far too long.
func fastStateful(name string) bool {
	if m := regexp.MustCompile(`^LMS_H(\d+)_`).FindStringSubmatch(name); m != nil {
		h, _ := strconv.Atoi(m[1])
		return h <= 10
	}
	if m := regexp.MustCompile(`^XMSSMT-\w+_(\d+)/(\d+)_`).FindStringSubmatch(name); m != nil {
		h, _ := strconv.Atoi(m[1])
		d, _ := strconv.Atoi(m[2])
		return h/d <= 5
	}
	return false
}

func checkSuite(t *testing.T, s [4]string, stateful bool, alice *identity.Keyring, alicePub *identity.Profile) {
	dir, stateDir := t.TempDir(), t.TempDir()
	pub, err := identity.GenerateIdentity(identity.NewIdentity{
		Name: "x", Email: "x@example.invalid",
		KEMSuite: s[0], DSASuite: s[1], AEADSuite: s[2], XOFSuite: s[3], StateDir: stateDir,
	}, dir, testPassphrase)
	if err != nil {
		t.Fatalf("GenerateIdentity: %v", err)
	}
	privDir := filepath.Join(dir, "keys_x", "private")
	me, err := identity.LoadKeyring(privDir, testPassphrase)
	if err != nil {
		t.Fatalf("LoadKeyring: %v", err)
	}
	data := []byte("every suite, " + s[0] + " " + s[1])

	// Alice -> this identity: its KEM and its AEAD (its only preference).
	msg := seal(t, alice, data, "Zstd", pub)
	if got, o, err := open(newTestStore(t), me, msg, alicePub); err != nil || !bytes.Equal(got, data) || o.Signer.Fingerprint != alicePub.Fingerprint {
		t.Fatalf("Alice -> suite: %v", err)
	}
	if s[2] != "AES-256-GCM" {
		gcmOnly := *me
		gcmOnly.Profile.Info.AEAD = nil // accepts only the implicit AES-256-GCM
		if _, _, err := open(newTestStore(t), &gcmOnly, msg, alicePub); err == nil {
			t.Fatalf("message did not use %s", s[2])
		}
	}
	tampered := bytes.Clone(msg)
	tampered[len(tampered)/2] ^= 1
	if got, _, err := open(newTestStore(t), me, tampered, alicePub); err == nil || len(got) != 0 {
		t.Fatal("tampered message opened")
	}

	// Vault.
	var v, out bytes.Buffer
	if err := VaultSeal(bytes.NewReader(data), &v, me, "Gzip"); err != nil {
		t.Fatalf("VaultSeal: %v", err)
	}
	if err := VaultOpen(bytes.NewReader(v.Bytes()), &out, me); err != nil || !bytes.Equal(out.Bytes(), data) {
		t.Fatalf("VaultOpen: %v", err)
	}

	if stateful {
		var buf bytes.Buffer
		if err := Seal(bytes.NewReader(data), &buf, me, []*identity.Profile{alicePub}, "None"); err == nil {
			t.Fatal("stateful identity signed a message")
		}
		opts := StatefulSignOptions{StateDir: stateDir}
		sig1, err := SignStatefulDetached(bytes.NewReader(data), privDir, testPassphrase, opts)
		if err != nil {
			t.Fatalf("SignStatefulDetached: %v", err)
		}
		sig2, err := SignStatefulDetached(bytes.NewReader(data), privDir, testPassphrase, opts)
		if err != nil {
			t.Fatalf("second SignStatefulDetached: %v", err)
		}
		if sig1 == sig2 {
			t.Fatal("two stateful signatures are equal")
		}
		checkDetached(t, data, sig1, pub)
		checkDetached(t, data, sig2, pub)
		return
	}

	// This identity -> itself and Alice: its signature scheme, both KEMs.
	msg = seal(t, me, data, "None", pub, alicePub)
	if got, _, err := open(newTestStore(t), me, msg); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("suite -> itself: %v", err)
	}
	if got, o, err := open(newTestStore(t), alice, msg, pub); err != nil || !bytes.Equal(got, data) || o.Signer.Fingerprint != pub.Fingerprint {
		t.Fatalf("suite -> Alice: %v", err)
	}
	if _, _, err := open(newTestStore(t), alice, msg, alicePub); err == nil {
		t.Fatal("message opened without its signer's key")
	}
	sig, err := SignDetached(bytes.NewReader(data), me)
	if err != nil {
		t.Fatalf("SignDetached: %v", err)
	}
	checkDetached(t, data, sig, pub)
}

func checkDetached(t *testing.T, data []byte, sig string, pub *identity.Profile) {
	t.Helper()
	if info, err := VerifyDetached(bytes.NewReader(data), []byte(sig), pub); err != nil || info.Fingerprint != pub.Fingerprint {
		t.Fatalf("VerifyDetached: %v", err)
	}
	changed := append(bytes.Clone(data), '!')
	if _, err := VerifyDetached(bytes.NewReader(changed), []byte(sig), pub); err == nil {
		t.Fatal("signature verified over a changed file")
	}
}

// TestRecommendedSuites runs messages, a vault and detached signatures
// through every suite the menus recommend.
func TestRecommendedSuites(t *testing.T) {
	if testing.Short() {
		t.Skip("slow: 20 identities")
	}
	alice, alicePub := loadTestIdentity(t, "alice")
	sem := make(chan struct{}, 4) // Argon2 uses 256 MiB per key
	t.Run("suites", func(t *testing.T) {
		for _, r := range crypto.Recommended(0) {
			s, _ := crypto.SuiteByID(r.ID)
			if s.Engine == crypto.EngineOQS && !crypto.OQSAvailable {
				continue
			}
			kem, sig, aead, hash := s.Names()
			info, _ := crypto.PubKeyByName(sig)
			t.Run(strconv.Itoa(int(s.ID)), func(t *testing.T) {
				t.Parallel()
				sem <- struct{}{}
				defer func() { <-sem }()
				checkSuite(t, [4]string{kem, sig, aead, hash}, info.Stateful, alice, alicePub)
			})
		}
	})
}

// TestPCurveSuites: custom suites with the NIST P-curve hybrids (added
// 2026-12-12 for the suite builder) work end to end: messages both ways, a
// vault and detached signatures, with tamper checks.
func TestPCurveSuites(t *testing.T) {
	alice, alicePub := loadTestIdentity(t, "alice")
	for _, s := range [][4]string{
		{"Hybrid-ML-KEM-768+ECDH-P-256", "Hybrid-ML-DSA-65+ECDSA-P-256", "AES-256-GCM", "SHA3-512"},
		{"Hybrid-ML-KEM-1024+ECDH-P-384", "Hybrid-ML-DSA-87+ECDSA-P-521", "ChaCha20-Poly1305", "SHA-512"},
	} {
		t.Run(s[0]+"_"+s[1], func(t *testing.T) {
			if _, err := crypto.CustomSuite(s[0], s[1], s[2], s[3]); err != nil {
				t.Fatal(err)
			}
			checkSuite(t, s, false, alice, alicePub)
		})
	}
}

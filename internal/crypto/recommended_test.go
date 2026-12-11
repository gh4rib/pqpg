package crypto

import (
	"errors"
	"strings"
	"testing"
)

// TestRecommended: 20 suites without warnings that together use every
// algorithm family.
func TestRecommended(t *testing.T) {
	all := Recommended(0)
	if len(all) != 20 || len(Recommended(EngineCore))+len(Recommended(EngineOQS)) != 20 {
		t.Fatalf("%d recommended suites, want 20", len(all))
	}
	seen := map[SuiteID]bool{}
	var text strings.Builder
	for _, r := range all {
		s, _ := SuiteByID(r.ID)
		if seen[r.ID] || r.Note == "" {
			t.Errorf("suite %d listed twice or without a note", r.ID)
		}
		seen[r.ID] = true
		if w := s.Warnings(); len(w) != 0 {
			t.Errorf("suite %d: %v", r.ID, w)
		}
		k, _ := PubKeyByID(s.KEM)
		g, _ := PubKeyByID(s.Signature)
		c := min(k.Category, g.Category)
		if g.Stateful != (r.Level == LevelRelease) ||
			r.Level == LevelBasic && c > 2 || r.Level == LevelStrong && c != 3 || r.Level == LevelMaximum && c != 5 {
			t.Errorf("suite %d (category %d) is listed under %q", r.ID, c, r.Level)
		}
		a, b, d, e := s.Names()
		text.WriteString(strings.Join([]string{a, b, d, e, ""}, " "))
	}
	for _, f := range []string{
		"ML-KEM", "X-Wing", "FrodoKEM", "HQC", "mceliece", "sntrup4591761", "sntrup761", "NTRU",
		"ML-DSA", "SLH-DSA", "Falcon", "LMS_", "XMSSMT", "MAYO", "SNOVA", "OV-", "cross", "mqom",
		"AES-256-GCM ", "XAES", "ChaCha20", "XChaCha20", "Deoxys", "Ascon", "Camellia", "Serpent", "Threefish",
		"Tink-AES-256-GCM-SIV", "Tink-AES-256-CTR-HMAC", "Tink-AES-256-SIV",
		" SHA-512", "SHA3-", "SHAKE256", "KangarooTwelve", "BLAKE3", "Skein",
	} {
		if !strings.Contains(text.String(), f) {
			t.Errorf("no recommended suite uses %s", f)
		}
	}
	if s, ok := SuiteByID(DefaultSuite); !ok || len(s.Warnings()) != 0 {
		t.Error("the default suite is missing or has warnings")
	}
}

// TestRecommendedSelfTest runs the self-test of every recommended suite.
func TestRecommendedSelfTest(t *testing.T) {
	for _, r := range Recommended(0) {
		s, _ := SuiteByID(r.ID)
		if s.Engine == EngineOQS && !OQSAvailable {
			continue
		}
		t.Run(s.Name(), func(t *testing.T) {
			if err := s.SelfTest(false); err != nil {
				t.Error(err)
			}
		})
	}
}

func TestCustomSuite(t *testing.T) {
	s, err := CustomSuite("X-Wing", "SLH-DSA-SHAKE-256f", "Serpent-256-EtM", "Skein-1024")
	if err != nil || !s.IsCustom() || s.Engine != EngineCore {
		t.Fatalf("%+v, %v", s, err)
	}
	if err := s.SelfTest(false); err != nil {
		t.Error(err)
	}
	// A suite of the table keeps its ID.
	if s, err := CustomSuite("X-Wing", "Hybrid-ML-DSA-65+Ed25519", "ChaCha20-Poly1305", "SHA-512"); err != nil || s.ID != 331 {
		t.Errorf("suite 331 came back as %d, %v", s.ID, err)
	}
	for _, bad := range [][4]string{
		{"nope", "ML-DSA-65", "AES-256-GCM", "SHA3-512"},
		{"ML-DSA-65", "ML-DSA-65", "AES-256-GCM", "SHA3-512"},
		{"ML-KEM-768", "ML-KEM-768", "AES-256-GCM", "SHA3-512"},
		{"ML-KEM-768", "ML-DSA-65", "SHA3-512", "AES-256-GCM"},
	} {
		if _, err := CustomSuite(bad[0], bad[1], bad[2], bad[3]); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	if _, err := CustomSuite("Kyber768", "ML-DSA-65", "AES-256-GCM", "SHA3-512"); !errors.Is(err, ErrRetired) {
		t.Errorf("retired KEM: %v", err)
	}
	if err := (Suite{}).SelfTest(false); err == nil {
		t.Error("an empty suite passed")
	}
}

// TestSelfTestEveryAlgorithm: what the suite builder offers works, stateful
// signatures of every height aside.
func TestSelfTestEveryAlgorithm(t *testing.T) {
	if testing.Short() {
		t.Skip("slow: every algorithm")
	}
	for _, k := range PubKeys(KindKEM) {
		if k.Library != LibOQS || OQSAvailable {
			if err := testKEM(k.ID); err != nil {
				t.Errorf("%s: %v", k.Name, err)
			}
		}
	}
	for _, g := range PubKeys(KindSignature) {
		if !g.Stateful && (g.Library != LibOQS || OQSAvailable) {
			if err := testSignature(g.Name); err != nil {
				t.Errorf("%s: %v", g.Name, err)
			}
		}
	}
	for _, a := range AEADs() {
		if err := testAEAD(a.Name); err != nil {
			t.Errorf("%s: %v", a.Name, err)
		}
	}
	for _, h := range Hashes() {
		if err := testHash(h.Name); err != nil {
			t.Errorf("%s: %v", h.Name, err)
		}
	}
}

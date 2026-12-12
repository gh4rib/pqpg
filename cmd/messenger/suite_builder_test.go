package main

import (
	"bufio"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/gh4rib/pqpg/internal/app"
	"github.com/gh4rib/pqpg/internal/crypto"
)

// TestBuilderFamilies: the builder offers every usable algorithm, each in
// one family, and suggests one that exists.
func TestBuilderFamilies(t *testing.T) {
	for kind, families := range map[crypto.Kind][]algoFamily{crypto.KindKEM: kemFamilies, crypto.KindSignature: signatureFamilies} {
		used := map[string]bool{}
		n := 0
		for _, e := range []crypto.Engine{crypto.EngineCore, crypto.EngineOQS} {
			for _, p := range engineAlgorithms(kind, e) {
				n++
				f, ok := familyOf(p.Name, families)
				if !ok {
					t.Errorf("%s is in no family", p.Name)
				}
				used[f.match] = true
			}
		}
		if n != len(crypto.PubKeys(kind)) {
			t.Errorf("the engines offer %d algorithms of %d", n, len(crypto.PubKeys(kind)))
		}
		for _, f := range families {
			if !used[f.match] {
				t.Errorf("family %s is empty", f.label)
			}
		}
	}
	for _, d := range builderDefaults {
		_, key := crypto.PubKeyByName(d)
		_, aead := crypto.AEADByName(d)
		_, hash := crypto.HashByName(d)
		if !key && !aead && !hash {
			t.Errorf("default %s does not exist", d)
		}
	}
}

// number returns what to type to pick label in the builder.
func number(t *testing.T, list []string, label string) string {
	t.Helper()
	for i, l := range list {
		if l == label {
			return fmt.Sprint(i + 1)
		}
	}
	t.Fatalf("%s is not in %v", label, list)
	return ""
}

func aeadNames() (out []string) {
	for _, a := range crypto.AEADs() {
		out = append(out, a.Name)
	}
	return out
}

func hashNames() (out []string) {
	for _, h := range crypto.Hashes() {
		out = append(out, h.Name)
	}
	return out
}

func build(t *testing.T, engine crypto.Engine, in ...string) (s crypto.Suite, ok bool, out string) {
	t.Helper()
	out = runFlow(t, func(r *bufio.Reader) { s, ok = buildSuite(r, engine) }, lines(in...))
	return s, ok, out
}

func TestSuiteBuilder(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	// Enter six times takes every suggestion: the default suite.
	s, ok, out := build(t, crypto.EngineCore, "", "", "", "", "", "")
	if !ok || s.ID != crypto.DefaultSuite {
		t.Fatalf("suggestions gave suite %d:\n%s", s.ID, out)
	}
	mustContain(t, out, "Step 1 of 4", "Step 4 of 4", "The suite works.", "it is suite 2")

	// X-Wing, ML-DSA, Serpent, SHA-512, with wrong input and steps back on
	// the way; saved.
	s, ok, out = build(t, crypto.EngineCore,
		"2", "", // X-Wing
		"b",     // back to the KEM
		"2", "", // X-Wing again
		"99", "x", "1", "b", "1", "", // ML-DSA, after going back to the family
		number(t, aeadNames(), "Serpent-256-EtM"),
		number(t, hashNames(), "SHA-512"),
		"Bad Name", "mine")
	if !ok || !s.IsCustom() {
		t.Fatalf("%+v\n%s", s, out)
	}
	if k, g, a, h := s.Names(); k != "X-Wing" || g != "Hybrid-ML-DSA-87+Ed25519" || a != "Serpent-256-EtM" || h != "SHA-512" {
		t.Errorf("built %s %s %s %s", k, g, a, h)
	}
	mustContain(t, out, "Type a number from 1 to", "Not saved", "Use it as my:mine")
	if got, err := app.FindSavedSuite("mine"); err != nil || got != s {
		t.Errorf("saved %+v, %v", got, err)
	}

	// A weak cipher is marked, and needs a yes; no goes back to the cipher.
	weak, strong := number(t, aeadNames(), "Ascon-128"), number(t, aeadNames(), "XAES-256-GCM")
	s, ok, out = build(t, crypto.EngineCore, "", "", "", "", weak, "", "n", strong, "", "")
	if _, _, a, _ := s.Names(); !ok || a != "XAES-256-GCM" {
		t.Errorf("after refusing the warning: %s\n%s", a, out)
	}
	mustContain(t, out, "weaker than Hybrid-ML-KEM-1024+X25519 needs", "in spite of the warnings")
	s, ok, _ = build(t, crypto.EngineCore, "", "", "", "", weak, "", "y", "")
	if _, _, a, _ := s.Names(); !ok || a != "Ascon-128" {
		t.Errorf("after accepting the warning: %s", a)
	}

	for _, in := range [][]string{{"q"}, {"b"}, {"", "q"}, {"", "", "q"}, {"", "", "", "", "q"}} {
		if _, ok, _ := build(t, crypto.EngineCore, in...); ok {
			t.Errorf("%q did not cancel", in)
		}
	}
	if crypto.OQSAvailable {
		s, ok, _ = build(t, 0, "2", "", "", "", "", "", "", "")
		if !ok || s.Engine != crypto.EngineOQS {
			t.Errorf("the OQS engine built %+v", s)
		}
	}
}

// TestVerifySuiteSlow: a tall tree is not built, and that is said.
func TestVerifySuiteSlow(t *testing.T) {
	s, err := crypto.CustomSuite("ML-KEM-768", "LMS_H25_W8", "AES-256-GCM", "SHA3-512")
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	if err := verifySuite(&b, s); err != nil {
		t.Fatal(err)
	}
	mustContain(t, b.String(), "LMS_H25_W8 was not tested")
	if err := verifySuite(io.Discard, crypto.Suite{}); err == nil {
		t.Error("an empty suite passed")
	}
}

// TestSavedSuiteUse: a saved suite is listed, makes identities in the menu
// and on the command line, and can be deleted.
func TestSavedSuiteUse(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	s, err := crypto.CustomSuite("X-Wing", "ML-DSA-65", "Serpent-256-EtM", "SHA-512")
	if err != nil {
		t.Fatal(err)
	}
	if err := app.SaveSuite("mine", s); err != nil {
		t.Fatal(err)
	}
	mustContain(t, generate(t, "Alice", "my:mine"), "The suite works.", "Identity created", "custom (x-wing_")
	writeFile(t, "a.pw", []byte(testPass))
	mustRun(t, "", "gen-key", "--name", "Bob", "--email", "b@example.invalid", "--suite", "my:mine", "--passphrase-file", "a.pw")
	if st, _, _ := pqpg(t, "", "gen-key", "--name", "Cy", "--email", "c@example.invalid", "--suite", "my:none", "--passphrase-file", "a.pw"); st == 0 {
		t.Error("an unknown saved suite was accepted")
	}
	mustRun(t, "", "import", "-k", "Alice", "--passphrase-file", "a.pw", "keys_Bob/public")
	mustRun(t, "", "import", "-k", "Bob", "--passphrase-file", "a.pw", "keys_Alice/public")
	msg := mustRun(t, "hello", "encrypt", "-k", "Alice", "-r", "Bob", "--passphrase-file", "a.pw")
	if got := mustRun(t, msg, "decrypt", "-k", "Bob", "--passphrase-file", "a.pw"); got != "hello" {
		t.Errorf("decrypted %q", got)
	}

	mustContain(t, runFlow(t, func(*bufio.Reader) { handleViewKeyrings() }, ""), "custom (core engine)")
	out := runFlow(t, func(r *bufio.Reader) { browseSuites(r, crypto.EngineCore) },
		lines("my:mine", "forget my:mine", "forget my:mine", "my:mine", "?", "q"))
	mustContain(t, out, "Your suites", "Custom suite (core engine)", "Deleted the saved suite mine", `no saved suite "mine"`, "Filter with /")
	if err := app.SaveSuite("mine", s); err != nil {
		t.Fatal(err)
	}
	if _, err := parseSuiteChoice("my:mine", crypto.EngineOQS); err == nil {
		t.Error("the OQS menu took a Core suite")
	}
	out = runFlow(t, func(r *bufio.Reader) { browseSuites(r, crypto.EngineOQS) }, lines("q"))
	if strings.Contains(out, "my:mine") {
		t.Error("the OQS menu lists a Core suite")
	}
}

// TestRecommendedScreen: the first screen lists the engine's recommended
// suites, and any of them can be chosen.
func TestRecommendedScreen(t *testing.T) {
	out := runFlow(t, func(r *bufio.Reader) { browseSuites(r, 0) }, lines("", "q"))
	for _, r := range crypto.Recommended(0) {
		if n := strings.Count(out, fmt.Sprintf("\n %3d)", r.ID)); n != 2 { // shown twice
			t.Errorf("suite %d shown %d times, want 2", r.ID, n)
		}
	}
	mustContain(t, out, "[OQS engine]", fmt.Sprintf("all = all %d suites", len(crypto.AllSuites())))
	var got crypto.Suite
	out = runFlow(t, func(r *bufio.Reader) { got, _ = chooseSuite(r, crypto.EngineCore) }, lines("330"))
	if got.ID != 330 || strings.Contains(out, "[OQS engine]") {
		t.Errorf("chose %d", got.ID)
	}
	runFlow(t, func(r *bufio.Reader) { got, _ = chooseSuite(r, crypto.EngineCore) }, lines("b", "", "", "", "", "", ""))
	if got.ID != crypto.DefaultSuite {
		t.Errorf("built suite %d", got.ID)
	}
}

// TestBuilderPCurves: the NIST P-curve hybrids are offered in the Core
// engine, under ML-KEM and ML-DSA, with their curve named.
func TestBuilderPCurves(t *testing.T) {
	want := map[string]string{
		"Hybrid-ML-KEM-768+ECDH-P-256": "P-256", "Hybrid-ML-KEM-1024+ECDH-P-384": "P-384",
		"Hybrid-ML-DSA-44+ECDSA-P-256": "P-256", "Hybrid-ML-DSA-65+ECDSA-P-256": "P-256", "Hybrid-ML-DSA-65+ECDSA-P-384": "P-384",
		"Hybrid-ML-DSA-87+ECDSA-P-384": "P-384", "Hybrid-ML-DSA-87+ECDSA-P-521": "P-521",
	}
	found := 0
	for kind, families := range map[crypto.Kind][]algoFamily{crypto.KindKEM: kemFamilies, crypto.KindSignature: signatureFamilies} {
		for _, p := range engineAlgorithms(kind, crypto.EngineCore) {
			curve, ok := want[p.Name]
			if !ok {
				if nistCurve(p.Name) != "" {
					t.Errorf("%s: unexpected curve", p.Name)
				}
				continue
			}
			found++
			if f, _ := familyOf(p.Name, families); f.match != "ml-kem" && f.match != "ml-dsa" {
				t.Errorf("%s in family %q", p.Name, f.label)
			}
			note := pubKeyNote(p)
			if !strings.Contains(note, "classical half NIST "+curve) || strings.Contains(note, "no classical") {
				t.Errorf("%s: note %q", p.Name, note)
			}
		}
	}
	if found != len(want) {
		t.Errorf("found %d of %d", found, len(want))
	}
}

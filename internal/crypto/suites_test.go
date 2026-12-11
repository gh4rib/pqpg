package crypto

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// suiteLines renders every suite as "suite <id> <engine> <kem> <sig> <aead> <hash>".
func suiteLines() []string {
	var l []string
	for _, s := range suites {
		k, g, a, h := s.Names()
		l = append(l, fmt.Sprintf("suite %d %s %s %s %s %s", s.ID, s.Engine, k, g, a, h))
	}
	return l
}

func TestSuitesFrozen(t *testing.T) {
	checkFrozen(t, filepath.Join("testdata", "suites.golden"), suiteLines())
}

// TestRemovedSuites: the ID, profile name and components of a removed suite
// are never used again.
func TestRemovedSuites(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "suites-removed.golden"))
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, l := range strings.Split(string(data), "\n") {
		v := strings.Fields(l)
		if len(v) != 7 || v[0] != "suite" {
			continue
		}
		n++
		id, err := strconv.ParseUint(v[1], 10, 16)
		if err != nil {
			t.Fatal(err)
		}
		if s, ok := SuiteByID(SuiteID(id)); ok {
			t.Errorf("removed suite ID %d is in use: %s", id, s.Name())
		}
		if s, ok := SuiteFor(v[3], v[4], v[5], v[6]); ok {
			t.Errorf("removed suite %d is offered again as %d", id, s.ID)
		}
	}
	if n != 114 {
		t.Errorf("%d removed suites listed, want 114: removing more needs the owner's decision", n)
	}
}

func TestSuitesWellFormed(t *testing.T) {
	combos := map[string]SuiteID{}
	for i, s := range suites {
		if i > 0 && s.ID <= suites[i-1].ID {
			t.Errorf("suite %d follows suite %d; suites are in ID order", s.ID, suites[i-1].ID)
		}
		if err := s.Check(); err != nil {
			t.Errorf("suite %d: %v", s.ID, err)
		}
		k, _ := PubKeyByID(s.KEM)
		g, _ := PubKeyByID(s.Signature)
		for _, p := range []PubKeyInfo{k, g} {
			if p.Status != Active {
				t.Errorf("suite %d: %s is %v", s.ID, p.Name, p.Status)
			}
			if (p.Library == LibOQS) != (s.Engine == EngineOQS) {
				t.Errorf("suite %d (%v engine) uses %s from %v", s.ID, s.Engine, p.Name, p.Library)
			}
		}
		if s.Group == "" {
			t.Errorf("suite %d has no menu group", s.ID)
		}
		kn, gn, an, hn := s.Names()
		c := strings.Join([]string{kn, gn, an, hn}, " ")
		if prev, dup := combos[c]; dup {
			t.Errorf("suites %d and %d are identical", prev, s.ID)
		}
		combos[c] = s.ID
		if got, ok := SuiteByName(s.Name()); !ok || got.ID != s.ID {
			t.Errorf("suite %d: name %q does not map back", s.ID, s.Name())
		}
		if got, ok := SuiteByID(s.ID); !ok || got != s {
			t.Errorf("suite %d: SuiteByID mismatch", s.ID)
		}
		if got, ok := SuiteFor(kn, gn, an, hn); !ok || got.ID != s.ID {
			t.Errorf("suite %d: SuiteFor mismatch", s.ID)
		}
	}
	if n := len(Suites(EngineCore)) + len(Suites(EngineOQS)); n != len(suites) {
		t.Errorf("engines hold %d suites, table has %d", n, len(suites))
	}
}

// TestLegacyMenusCovered: every combination the old menus offered is still
// one suite of the same engine, except those with a retired component, and
// every suite up to lastMenuSuite came from them.
func TestLegacyMenusCovered(t *testing.T) {
	f, err := os.Open(filepath.Join("testdata", "legacy-menus.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	offered := map[SuiteID]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := sc.Text()
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		v := strings.Fields(l)
		if len(v) != 6 {
			t.Fatalf("bad fixture line %q", l)
		}
		s, ok := SuiteFor(v[2], v[3], v[4], v[5])
		if retiredComponent(v[2:6]) {
			if ok {
				t.Errorf("suite %d uses a retired algorithm", s.ID)
			}
			continue
		}
		if !ok {
			t.Errorf("old %s menu %s (%s) is no longer offered", v[0], v[1], strings.Join(v[2:], " "))
			continue
		}
		if s.Engine.String() != v[0] {
			t.Errorf("old %s menu %s is now suite %d of the %v engine", v[0], v[1], s.ID, s.Engine)
		}
		offered[s.ID] = true
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	for _, s := range suites {
		if !offered[s.ID] && s.ID <= lastMenuSuite {
			t.Errorf("suite %d was not in the old menus", s.ID)
		}
	}
}

// lastMenuSuite is the last suite that came from the old menus; later
// suites were added with the owner's approval.
const lastMenuSuite = 239

// retiredComponent reports whether one of the names is a retired
// algorithm: the suites with one were removed.
func retiredComponent(names []string) bool {
	for _, n := range names {
		if p, ok := PubKeyByName(n); ok && p.Status == Retired {
			return true
		}
		if a, ok := AEADByName(n); ok && a.Status == Retired {
			return true
		}
	}
	return strings.Contains(strings.Join(names, " "), "Kyber") || strings.Contains(strings.Join(names, " "), "Dilithium")
}

// TestSuiteWarningsReport keeps testdata/suite-warnings.txt, the list of
// suites that fall short of the v6-style rules, in step with the table.
func TestSuiteWarningsReport(t *testing.T) {
	var b strings.Builder
	b.WriteString("# Suites that fall short of the OpenPGP v6 rules PQPG follows (Suite.Warnings).\n")
	b.WriteString("# They stay usable; the CLI shows these warnings. Regenerate with go test -update.\n")
	counts := map[string]int{}
	for _, s := range suites {
		for _, w := range s.Warnings() {
			fmt.Fprintf(&b, "suite %d: %s\n", s.ID, w)
			counts[warningKind(w)]++
		}
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		b.WriteString("# " + k + ": " + strconv.Itoa(counts[k]) + "\n")
	}
	path := filepath.Join("testdata", "suite-warnings.txt")
	if *update {
		if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != b.String() {
		t.Error("suite warnings changed; review them and run go test -run TestSuiteWarningsReport -update")
	}
}

func warningKind(w string) string {
	switch {
	case strings.HasPrefix(w, "hash "):
		return "hash weaker than the signature needs"
	case strings.HasPrefix(w, "AEAD "):
		return "AEAD weaker than the KEM needs"
	case strings.Contains(w, "pre-standard"):
		return "pre-standard component"
	case strings.Contains(w, "not standardized"):
		return "non-standard component"
	default:
		return "deprecated component"
	}
}

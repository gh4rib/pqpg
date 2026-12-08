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

func TestSuitesWellFormed(t *testing.T) {
	combos := map[string]SuiteID{}
	for i, s := range suites {
		if s.ID != SuiteID(i+1) {
			t.Errorf("suite at position %d has ID %d; suites are numbered in order from 1", i, s.ID)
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
// one suite of the same engine, and no suite was invented.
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
		if !offered[s.ID] {
			t.Errorf("suite %d was not in the old menus", s.ID)
		}
	}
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

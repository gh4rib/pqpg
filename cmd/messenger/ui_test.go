package main

import (
	"bufio"
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/gh4rib/pqpg/internal/crypto"
)

func TestMenusWellFormed(t *testing.T) {
	for _, m := range []menu{mainMenu(), engineMenu(crypto.EngineCore), engineMenu(crypto.EngineOQS), openPGPMenu()} {
		seen := map[string]bool{m.backKey: true}
		for _, sec := range m.sections {
			for _, it := range sec.items {
				if it.key == "" || it.label == "" || it.run == nil {
					t.Errorf("%s: incomplete item %q", m.title, it.key)
				}
				if seen[it.key] {
					t.Errorf("%s: key %q used twice", m.title, it.key)
				}
				seen[it.key] = true
			}
		}
	}
}

func TestEngineMenusShareNumbers(t *testing.T) {
	core, oqs := engineMenu(crypto.EngineCore), engineMenu(crypto.EngineOQS)
	for _, sec := range oqs.sections {
		for _, it := range sec.items {
			if c, ok := core.find(it.key); ok && c.label != it.label {
				t.Errorf("option %s is %q in the Core menu but %q in the OQS menu", it.key, c.label, it.label)
			}
		}
	}
	// The operations are numbered 1-19 without gaps in both menus.
	for _, m := range []menu{core, oqs} {
		for i := 1; i <= 20; i++ {
			if _, ok := m.find(strconv.Itoa(i)); ok != (i <= 19) {
				t.Errorf("%s: option %d present = %v", m.title, i, ok)
			}
		}
	}
}

func TestDispatch(t *testing.T) {
	ran := ""
	m := menu{title: "T", backKey: "99", back: "Back", sections: []menuSection{{items: []menuItem{
		{key: "1", label: "Works", run: func(*bufio.Reader) { ran += "1" }},
		{key: "2", label: "Blocked", run: func(*bufio.Reader) { ran += "2" },
			unavailable: func() string { return "no reason to run" }},
	}}}}

	var b bytes.Buffer
	m.render(&b)
	if !strings.Contains(b.String(), "2) Blocked  [unavailable: no reason to run]") ||
		strings.Contains(b.String(), "Works  [unavailable") {
		t.Fatalf("render:\n%s", b.String())
	}
	for _, key := range []string{"1", "2", "3"} {
		dispatch(&b, nil, m, key)
	}
	if ran != "1" {
		t.Fatalf("ran %q, want only item 1", ran)
	}
	mustContain(t, b.String(), "Blocked is unavailable: no reason to run.", `No option "3"`)
}

func TestMainMenuNavigation(t *testing.T) {
	t.Chdir(t.TempDir())
	out := runFlow(t, func(r *bufio.Reader) { runMenu(r, mainMenu()) }, lines("1", "99", "42", "3", "99", "99"))
	mustContain(t, out, "CIRCL/HPQC ENGINE", "OPENPGP POST-QUANTUM ENGINE", `No option "42"`,
		fmt.Sprintf("%d suites, 0 local keys", len(crypto.Suites(crypto.EngineCore))))
}

func TestSuiteFilter(t *testing.T) {
	for _, bad := range []string{"cat=0", "cat=6", "cat=x"} {
		if _, err := parseSuiteFilter(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	all := crypto.AllSuites()
	check := func(filter string, want func(crypto.Suite) bool) {
		t.Helper()
		f, err := parseSuiteFilter(filter)
		if err != nil {
			t.Fatal(err)
		}
		got := f.apply(all)
		if len(got) == 0 {
			t.Errorf("%q matches nothing", filter)
		}
		n := 0
		for _, s := range all {
			if want(s) {
				n++
			}
		}
		if len(got) != n {
			t.Errorf("%q matches %d suites, want %d", filter, len(got), n)
		}
	}
	sig := func(s crypto.Suite) crypto.PubKeyInfo { p, _ := crypto.PubKeyByID(s.Signature); return p }
	kem := func(s crypto.Suite) crypto.PubKeyInfo { p, _ := crypto.PubKeyByID(s.KEM); return p }
	check("STATEFUL", func(s crypto.Suite) bool { return sig(s).Stateful })
	check("stateless clean", func(s crypto.Suite) bool { return !sig(s).Stateful && len(s.Warnings()) == 0 })
	check("cat=5 standard", func(s crypto.Suite) bool {
		return min(kem(s).Category, sig(s).Category) == 5 &&
			kem(s).Standard == crypto.StdStandard && sig(s).Standard == crypto.StdStandard
	})
	check("ML-KEM-1024 sha3", func(s crypto.Suite) bool {
		k, g, a, h := s.Names()
		text := strings.ToLower(k + g + a + h + s.Group + s.Name())
		return strings.Contains(text, "ml-kem-1024") && strings.Contains(text, "sha3")
	})
}

func TestSuiteBrowser(t *testing.T) {
	core := crypto.Suites(crypto.EngineCore)[0]
	oqs := crypto.Suites(crypto.EngineOQS)[0]
	out := runFlow(t, func(r *bufio.Reader) { browseSuites(r, crypto.EngineCore) },
		lines("all", "/cat=5 clean", "/no-such-algorithm", "/cat=9", "?", fmt.Sprint(oqs.ID), fmt.Sprint(core.ID), "/", "q"))
	mustContain(t, out, fmt.Sprintf("%d SUITES (core engine), by group", len(crypto.Suites(crypto.EngineCore))), "Showing ", `No suite matches "no-such-algorithm"`, "the category is a number",
		"Filter with /", "belongs to the oqs engine", fmt.Sprintf("[*] Suite %d (core engine)", core.ID))

	// Across engines, either engine's suites can be shown.
	out = runFlow(t, func(r *bufio.Reader) { browseSuites(r, 0) }, lines("all", "", fmt.Sprint(oqs.ID), "q"))
	mustContain(t, out, fmt.Sprintf("%d SUITES (all engines), by group", len(crypto.AllSuites())), "   oqs: Cross-family", "--- oqs: ", fmt.Sprintf("[*] Suite %d (oqs engine)", oqs.ID))

	// Choosing returns the suite; a filter first does not abort.
	var got crypto.Suite
	runFlow(t, func(r *bufio.Reader) { got, _ = chooseSuite(r, crypto.EngineCore) }, lines("/stateful", fmt.Sprint(core.ID)))
	if got.ID != core.ID {
		t.Fatalf("chose %d, want %d", got.ID, core.ID)
	}
}

// TestMenuRebuild: a menu with rebuild is made again each time it is
// shown, so labels such as the number of local keys stay current.
func TestMenuRebuild(t *testing.T) {
	n := 0
	var build func() menu
	build = func() menu {
		n++
		return menu{title: fmt.Sprintf("SHOWN %d", n), backKey: "99", back: "Back", rebuild: build}
	}
	out := runFlow(t, func(r *bufio.Reader) { runMenu(r, build()) }, lines("42", "99"))
	mustContain(t, out, "SHOWN 2", "SHOWN 3")
}

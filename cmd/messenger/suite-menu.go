package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/gh4rib/pqpg/internal/crypto"
)

// chooseSuite lets the user browse and filter the engine's suites and
// returns the one picked by suite ID or profile name. ok is false if the
// user cancels.
func chooseSuite(reader *bufio.Reader, engine crypto.Engine) (crypto.Suite, bool) {
	return suiteBrowser(reader, engine, true)
}

// browseSuites shows the suites of engine (0 for every engine) with their
// details, without choosing one.
func browseSuites(reader *bufio.Reader, engine crypto.Engine) {
	suiteBrowser(reader, engine, false)
}

func suitesOf(engine crypto.Engine) []crypto.Suite {
	if engine == 0 {
		return crypto.AllSuites()
	}
	return crypto.Suites(engine)
}

func suiteBrowser(reader *bufio.Reader, engine crypto.Engine, choose bool) (crypto.Suite, bool) {
	all := suitesOf(engine)
	if len(all) == 0 {
		fmt.Printf("[-] The %s engine offers no suites.\n", engine)
		return crypto.Suite{}, false
	}
	shown, filterText := all, ""
	if len(all) > overviewAbove {
		printSuiteOverview(os.Stdout, engine, all)
	} else {
		printSuiteMenu(os.Stdout, engine, shown, len(all), filterText)
	}
	prompt := "Suite ID or profile name for details (/words to filter, ? for help, q to go back): "
	if choose {
		prompt = "Suite ID or profile name to use (/words to filter, ? for help, q to cancel): "
	}
	for {
		fmt.Print(prompt)
		in := readInput(reader)
		switch {
		case in == "q" || in == "Q":
			return crypto.Suite{}, false
		case in == "?":
			printFilterHelp(os.Stdout)
		case strings.HasPrefix(in, "/"):
			f, err := parseSuiteFilter(in[1:])
			if err != nil {
				fmt.Printf("[-] %v\n", err)
				continue
			}
			list := f.apply(all)
			if len(list) == 0 {
				fmt.Printf("[-] No suite matches %q; the list is unchanged.\n", strings.TrimSpace(in[1:]))
				continue
			}
			shown, filterText = list, strings.TrimSpace(in[1:])
			printSuiteMenu(os.Stdout, engine, shown, len(all), filterText)
		case in == "":
			printSuiteMenu(os.Stdout, engine, shown, len(all), filterText)
		default:
			suite, err := parseSuiteChoice(in, engine)
			if err != nil {
				fmt.Printf("[-] %v.\n", err)
				continue
			}
			printSuiteDetails(os.Stdout, suite)
			if choose {
				return suite, true
			}
		}
	}
}

// overviewAbove is the list length above which the browser opens with
// printSuiteOverview instead of every suite.
const overviewAbove = 40

// printSuiteOverview writes the groups of a long suite list with their
// sizes, so the user can filter before reading the whole list.
func printSuiteOverview(w io.Writer, engine crypto.Engine, list []crypto.Suite) {
	rule := strings.Repeat("=", 89)
	scope := engine.String() + " engine"
	if engine == 0 {
		scope = "all engines"
	}
	fmt.Fprintln(w, "\n"+rule)
	fmt.Fprintf(w, "   %d SUITES (%s), by group: suites (without warnings)\n", len(list), scope)
	fmt.Fprintln(w, rule)
	type count struct{ all, clean int }
	var groups []string
	counts := map[string]*count{}
	for _, s := range list {
		g := s.Group
		if engine == 0 {
			g = s.Engine.String() + ": " + g
		}
		c, ok := counts[g]
		if !ok {
			c = &count{}
			counts[g] = c
			groups = append(groups, g)
		}
		c.all++
		if len(s.Warnings()) == 0 {
			c.clean++
		}
	}
	for _, g := range groups {
		fmt.Fprintf(w, "   %-58s %3d (%d)\n", g, counts[g].all, counts[g].clean)
	}
	fmt.Fprintln(w, rule)
	fmt.Fprintln(w, " Press Enter to list them all, or filter first, e.g. /falcon  /cat=5 clean  /stateful lms")
}

// printSuiteMenu writes a suite list. A "!" marks a suite with warnings.
// total is the size of the unfiltered list.
func printSuiteMenu(w io.Writer, engine crypto.Engine, list []crypto.Suite, total int, filter string) {
	rule := strings.Repeat("=", 89)
	scope := engine.String() + " engine"
	if engine == 0 {
		scope = "all engines"
	}
	fmt.Fprintln(w, "\n"+rule)
	fmt.Fprintf(w, "   SUITES (%s)   KEM | signature | AEAD | hash\n", scope)
	fmt.Fprintln(w, rule)
	group, slow := "", false
	for _, s := range list {
		g := s.Group
		if engine == 0 {
			g = s.Engine.String() + ": " + g
		}
		if g != group {
			group = g
			fmt.Fprintf(w, "\n --- %s ---\n", group)
		}
		mark := " "
		if len(s.Warnings()) > 0 {
			mark = "!"
		}
		k, sig, a, h := s.Names()
		note := ""
		if n := slowSuiteNote(sig); n != "" {
			note, slow = "  [slow: "+n+"]", true
		}
		fmt.Fprintf(w, " %3d)%s %s | %s | %s | %s%s\n", s.ID, mark, k, sig, a, h, note)
	}
	fmt.Fprintln(w, rule)
	if filter != "" {
		fmt.Fprintf(w, " Showing %d of %d suites matching %q (type / alone to show all).\n", len(list), total, filter)
	}
	fmt.Fprintln(w, " ! = falls short of an OpenPGP v6 rule PQPG follows; details are shown once chosen.")
	if slow {
		fmt.Fprintln(w, " [slow: ...] = tall LMS/XMSS trees; times estimated on an 8-core desktop.")
	}
	if engine == crypto.EngineOQS {
		fmt.Fprintln(w, " Identity KEM keys are long-lived and receive many ciphertexts, so suites use salted")
		fmt.Fprintln(w, " FrodoKEM, not eFrodoKEM. BIKE (IND-CPA only in liboqs) was replaced by HQC (IND-CCA2).")
	}
}

func printFilterHelp(w io.Writer) {
	fmt.Fprintln(w, `
 Filter with / followed by words; a suite must match all of them:
   /ml-kem-1024 sha3   words match the KEM, signature, AEAD and hash names,
                       the group and the profile name (case does not matter)
   /cat=5              NIST category of the weaker half (KEM or signature)
   /clean              no warnings (meets every OpenPGP v6 rule PQPG follows)
   /standard           KEM and signature are final standards (FIPS, SP or RFC)
   /stateful           LMS or XMSS signatures; /stateless for the others
   /                   clear the filter`)
}

// suiteFilter selects suites. All of its conditions must hold.
type suiteFilter struct {
	words           []string
	category        int  // 0 = any
	clean, standard bool // no warnings; standardized KEM and signature
	stateful        int  // 0 = any, 1 = stateful only, -1 = stateless only
}

// parseSuiteFilter parses the words after "/" (see printFilterHelp).
func parseSuiteFilter(s string) (suiteFilter, error) {
	var f suiteFilter
	for _, w := range strings.Fields(strings.ToLower(s)) {
		switch {
		case strings.HasPrefix(w, "cat="):
			n, err := strconv.Atoi(w[len("cat="):])
			if err != nil || n < 1 || n > 5 {
				return f, fmt.Errorf("%q: the category is a number from 1 to 5", w)
			}
			f.category = n
		case w == "clean":
			f.clean = true
		case w == "standard":
			f.standard = true
		case w == "stateful":
			f.stateful = 1
		case w == "stateless":
			f.stateful = -1
		default:
			f.words = append(f.words, w)
		}
	}
	return f, nil
}

func (f suiteFilter) match(s crypto.Suite) bool {
	kem, _ := crypto.PubKeyByID(s.KEM)
	sig, _ := crypto.PubKeyByID(s.Signature)
	if f.category != 0 && min(kem.Category, sig.Category) != f.category {
		return false
	}
	if f.clean && len(s.Warnings()) > 0 {
		return false
	}
	if f.standard && (kem.Standard != crypto.StdStandard || sig.Standard != crypto.StdStandard) {
		return false
	}
	if (f.stateful == 1 && !sig.Stateful) || (f.stateful == -1 && sig.Stateful) {
		return false
	}
	k, g, a, h := s.Names()
	text := strings.ToLower(strings.Join([]string{k, g, a, h, s.Group, s.Name()}, " "))
	for _, w := range f.words {
		if !strings.Contains(text, w) {
			return false
		}
	}
	return true
}

func (f suiteFilter) apply(list []crypto.Suite) []crypto.Suite {
	var out []crypto.Suite
	for _, s := range list {
		if f.match(s) {
			out = append(out, s)
		}
	}
	return out
}

// parseSuiteChoice accepts a suite ID or a profile name of the given engine
// (any engine if engine is 0).
func parseSuiteChoice(choice string, engine crypto.Engine) (crypto.Suite, error) {
	choice = strings.TrimSpace(choice)
	var (
		suite crypto.Suite
		ok    bool
	)
	if n, err := strconv.ParseUint(choice, 10, 16); err == nil {
		suite, ok = crypto.SuiteByID(crypto.SuiteID(n))
	} else {
		suite, ok = crypto.SuiteByName(strings.ToLower(choice))
	}
	if !ok {
		return crypto.Suite{}, fmt.Errorf("no suite %q", choice)
	}
	if engine != 0 && suite.Engine != engine {
		return crypto.Suite{}, fmt.Errorf("suite %d belongs to the %s engine", suite.ID, suite.Engine)
	}
	return suite, nil
}

// printSuiteDetails shows the chosen suite's components and any warnings.
func printSuiteDetails(w io.Writer, s crypto.Suite) {
	k, _ := crypto.PubKeyByID(s.KEM)
	g, _ := crypto.PubKeyByID(s.Signature)
	a, _ := crypto.AEADByID(s.AEAD)
	h, _ := crypto.HashByID(s.Hash)
	fmt.Fprintf(w, "\n[*] Suite %d (%s engine): %s\n", s.ID, s.Engine, s.Name())
	fmt.Fprintf(w, "    KEM:       %s (category %d, %s, %s)\n", k.Name, k.Category, k.Standard, k.Reference)
	fmt.Fprintf(w, "    Signature: %s (category %d, %s, %s)\n", g.Name, g.Category, g.Standard, g.Reference)
	fmt.Fprintf(w, "    AEAD:      %s (%d-bit, %s)\n", a.Name, a.Strength, a.Reference)
	fmt.Fprintf(w, "    Hash:      %s (%d-bit, %s)\n", h.Name, h.Strength, h.Reference)
	if g.Stateful {
		fmt.Fprintln(w, "    Stateful:  every signature uses up one of a fixed number of one-time keys")
		if n := slowSuiteNote(g.Name); n != "" {
			fmt.Fprintf(w, "[!] Slow: %s (estimated on an 8-core desktop).\n", n)
		}
	}
	for _, warning := range s.Warnings() {
		fmt.Fprintf(w, "[!] %s\n", warning)
	}
}

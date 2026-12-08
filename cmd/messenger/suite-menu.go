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

// chooseSuite lists the engine's suites under their menu headings and
// returns the one the user picks by suite ID or profile name.
func chooseSuite(reader *bufio.Reader, engine crypto.Engine) (crypto.Suite, bool) {
	list := crypto.Suites(engine)
	if len(list) == 0 {
		fmt.Printf("[-] The %s engine offers no suites.\n", engine)
		return crypto.Suite{}, false
	}
	printSuiteMenu(os.Stdout, engine, list)
	fmt.Printf("Suite [%d-%d or profile name]: ", list[0].ID, list[len(list)-1].ID)

	suite, err := parseSuiteChoice(readInput(reader), engine)
	if err != nil {
		fmt.Printf("[-] %v. Aborting.\n", err)
		return crypto.Suite{}, false
	}
	printSuiteDetails(os.Stdout, suite)
	return suite, true
}

// printSuiteMenu writes the suite list. A "!" marks a suite with warnings.
func printSuiteMenu(w io.Writer, engine crypto.Engine, list []crypto.Suite) {
	rule := strings.Repeat("=", 89)
	fmt.Fprintln(w, "\n"+rule)
	fmt.Fprintf(w, "   SELECT A SUITE (%s engine)   KEM | signature | AEAD | hash\n", engine)
	fmt.Fprintln(w, rule)
	group := ""
	for _, s := range list {
		if s.Group != group {
			group = s.Group
			fmt.Fprintf(w, "\n --- %s ---\n", group)
		}
		mark := " "
		if len(s.Warnings()) > 0 {
			mark = "!"
		}
		k, g, a, h := s.Names()
		fmt.Fprintf(w, " %3d)%s %s | %s | %s | %s\n", s.ID, mark, k, g, a, h)
	}
	fmt.Fprintln(w, rule)
	fmt.Fprintln(w, " ! = falls short of an OpenPGP v6 rule PQPG follows; details are shown once chosen.")
	if engine == crypto.EngineOQS {
		fmt.Fprintln(w, " Identity KEM keys are long-lived and receive many ciphertexts, so suites use salted")
		fmt.Fprintln(w, " FrodoKEM, not eFrodoKEM. BIKE (IND-CPA only in liboqs) was replaced by HQC (IND-CCA2).")
	}
}

// parseSuiteChoice accepts a suite ID or a profile name of the given engine.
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
	if suite.Engine != engine {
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
	fmt.Fprintf(w, "\n[*] Suite %d: %s\n", s.ID, s.Name())
	fmt.Fprintf(w, "    KEM:       %s (category %d, %s, %s)\n", k.Name, k.Category, k.Standard, k.Reference)
	fmt.Fprintf(w, "    Signature: %s (category %d, %s, %s)\n", g.Name, g.Category, g.Standard, g.Reference)
	fmt.Fprintf(w, "    AEAD:      %s (%d-bit, %s)\n", a.Name, a.Strength, a.Reference)
	fmt.Fprintf(w, "    Hash:      %s (%d-bit, %s)\n", h.Name, h.Strength, h.Reference)
	for _, warning := range s.Warnings() {
		fmt.Fprintf(w, "[!] %s\n", warning)
	}
}

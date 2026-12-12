package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/gh4rib/pqpg/internal/app"
	"github.com/gh4rib/pqpg/internal/crypto"
)

// algoFamily groups algorithms in the suite builder. match is what their
// names contain, in lower case; the first family that matches counts.
type algoFamily struct{ match, label, note string }

var kemFamilies = []algoFamily{
	{"ml-kem", "ML-KEM", "NIST standard (FIPS 203), lattices; fast, small keys"},
	{"x-wing", "X-Wing", "ML-KEM-768 with X25519, as an IETF draft defines it"},
	{"frodo", "FrodoKEM", "plain lattices, fewer assumptions than ML-KEM; keys of 10-20 KB"},
	{"hqc", "HQC", "error-correcting codes; NIST's choice as the backup for ML-KEM"},
	{"mceliece", "Classic McEliece", "codes studied since 1978; public keys of 0.25-1.3 MB"},
	{"sntrup", "NTRU Prime", "lattices with a different structure from ML-KEM"},
	{"ntru", "NTRU", "one of the oldest lattice schemes"},
}

var signatureFamilies = []algoFamily{
	{"ml-dsa", "ML-DSA", "NIST standard (FIPS 204), lattices; fast"},
	{"slh", "SLH-DSA", "NIST standard (FIPS 205); rests on a hash alone, large and slow signatures"},
	{"falcon", "Falcon", "chosen by NIST, lattices; small signatures"},
	{"lms_", "LMS", "stateful, hash alone; a fixed number of signatures, cannot send files"},
	{"xmss", "XMSS", "stateful, hash alone; a fixed number of signatures, cannot send files"},
	{"mayo", "MAYO", "experimental, multivariate; small signatures"},
	{"snova", "SNOVA", "experimental, multivariate; small signatures"},
	{"-ov-", "UOV", "experimental, multivariate; large public keys"},
	{"cross", "CROSS", "experimental, codes"},
	{"mqom", "MQOM", "experimental, multivariate with MPC-in-the-head"},
}

func familyOf(name string, families []algoFamily) (algoFamily, bool) {
	lower := strings.ToLower(name)
	for _, f := range families {
		if strings.Contains(lower, f.match) {
			return f, true
		}
	}
	return algoFamily{}, false
}

// builderDefaults are the algorithms the builder suggests, best first.
var builderDefaults = []string{
	"Hybrid-ML-KEM-1024+X25519", "Hybrid-ML-DSA-87+Ed25519", "Hybrid-Oqs-ML-KEM-1024+X448", "Hybrid-Oqs-ML-DSA-87+Ed448",
	"Hybrid-SLH-DSA-SHA2-256s+Ed448", "LMS_H10_W4", "XMSSMT-SHA2_60/12_512", "AES-256-GCM", "SHA3-512",
}

// choice is one line of a builder step.
type choice struct{ label, note string }

// builderMove is what the user did in a builder step.
type builderMove int

const (
	movePick builderMove = iota
	moveBack
	moveCancel
)

// pickOne shows the choices and returns the index of the one picked. Enter
// picks def.
func pickOne(reader *bufio.Reader, w io.Writer, title string, list []choice, def int) (int, builderMove) {
	fmt.Fprintf(w, "\n --- %s ---\n", title)
	width := 0
	for _, c := range list {
		width = max(width, len(c.label))
	}
	for i, c := range list {
		mark := " "
		if i == def {
			mark = "*"
		}
		fmt.Fprintf(w, " %3d)%s %-*s  %s\n", i+1, mark, width, c.label, c.note)
	}
	for {
		fmt.Fprintf(w, "Number (Enter for %d, b = back, q = cancel): ", def+1)
		switch in := strings.ToLower(readInput(reader)); in {
		case "":
			return def, movePick
		case "b":
			return 0, moveBack
		case "q":
			return 0, moveCancel
		default:
			if n, err := strconv.Atoi(in); err == nil && n >= 1 && n <= len(list) {
				return n - 1, movePick
			}
			fmt.Fprintf(w, "[-] Type a number from 1 to %d.\n", len(list))
		}
	}
}

// pubKeyNote describes a KEM or signature algorithm in one line.
func pubKeyNote(p crypto.PubKeyInfo) string {
	note := fmt.Sprintf("category %d, %s", p.Category, p.Standard)
	if p.Stateful {
		if n := slowSuiteNote(p.Name); n != "" {
			note += ", slow: " + n
		}
	} else if f, _ := familyOf(p.Name, signatureFamilies); f.match != "slh" && !hasClassicalHalf(p.Name) {
		note += ", no classical algorithm as a second line of defence"
	}
	if c := nistCurve(p.Name); c != "" {
		note += ", classical half NIST " + c
	}
	return note
}

func hasClassicalHalf(name string) bool {
	return name == "X-Wing" || strings.Contains(name, "25519") || strings.Contains(name, "X448") || strings.Contains(name, "Ed448") || nistCurve(name) != ""
}

// nistCurve returns "P-256", "P-384" or "P-521" for a hybrid with a NIST
// P-curve half, else "".
func nistCurve(name string) string {
	for _, half := range []string{"+ECDH-", "+ECDSA-"} {
		if i := strings.LastIndex(name, half); i >= 0 {
			return name[i+len(half):]
		}
	}
	return ""
}

// bestOf returns the index of the suggested algorithm of a list: one of
// builderDefaults, or else the first hybrid of the highest category.
func bestOf(list []crypto.PubKeyInfo) int {
	best := 0
	for i, p := range list {
		for _, d := range builderDefaults {
			if p.Name == d {
				return i
			}
		}
		b := list[best]
		if h := hasClassicalHalf(p.Name); h == hasClassicalHalf(b.Name) && p.Category > b.Category || h && !hasClassicalHalf(b.Name) {
			best = i
		}
	}
	return best
}

// engineAlgorithms returns the usable algorithms of one kind that belong to
// the engine.
func engineAlgorithms(kind crypto.Kind, engine crypto.Engine) []crypto.PubKeyInfo {
	var out []crypto.PubKeyInfo
	for _, p := range crypto.PubKeys(kind) {
		if (p.Library == crypto.LibOQS) == (engine == crypto.EngineOQS) {
			out = append(out, p)
		}
	}
	return out
}

// pickPubKey asks for a family, then for one of its algorithms.
func pickPubKey(reader *bufio.Reader, step, what string, kind crypto.Kind, families []algoFamily, engine crypto.Engine) (crypto.PubKeyInfo, builderMove) {
	all := engineAlgorithms(kind, engine)
	byFamily := map[string][]crypto.PubKeyInfo{}
	for _, p := range all {
		if f, ok := familyOf(p.Name, families); ok {
			byFamily[f.match] = append(byFamily[f.match], p)
		}
	}
	var present []algoFamily
	var list []choice
	for _, f := range families {
		if n := len(byFamily[f.match]); n > 0 {
			present = append(present, f)
			list = append(list, choice{f.label, f.note})
		}
	}
	for {
		i, move := pickOne(reader, os.Stdout, step+": "+what+" family", list, 0)
		if move != movePick {
			return crypto.PubKeyInfo{}, move
		}
		algs := byFamily[present[i].match]
		var lines []choice
		for _, p := range algs {
			lines = append(lines, choice{p.Name, pubKeyNote(p)})
		}
		j, move := pickOne(reader, os.Stdout, step+": "+present[i].label+" algorithm", lines, bestOf(algs))
		switch move {
		case movePick:
			return algs[j], movePick
		case moveCancel:
			return crypto.PubKeyInfo{}, moveCancel
		}
	}
}

// buildSuite guides the user through a suite of their own: KEM, signature,
// AEAD and hash, then a self-test, and a name to keep it under. engine 0
// asks for the engine first. ok is false if the user cancels.
func buildSuite(reader *bufio.Reader, engine crypto.Engine) (suite crypto.Suite, ok bool) {
	fmt.Println("\n BUILD YOUR OWN SUITE")
	fmt.Println(" Four choices: how keys are exchanged, how files are signed, how they are encrypted,")
	fmt.Println(" and the hash. * marks the suggestion. PQPG then tests the suite.")
	if engine == 0 {
		engine = crypto.EngineCore
		if crypto.OQSAvailable {
			i, move := pickOne(reader, os.Stdout, "Engine", []choice{
				{"Core", "CIRCL, hpqc, LMS and XMSS; every PQPG build has it"},
				{"OQS", "liboqs; your contacts need a build with it"},
			}, 0)
			if move != movePick {
				return crypto.Suite{}, false
			}
			if i == 1 {
				engine = crypto.EngineOQS
			}
		}
	}
	var (
		kem, sig crypto.PubKeyInfo
		aead     crypto.AEADInfo
		hash     crypto.HashInfo
		move     builderMove
	)
	for step := 1; ; {
		move = movePick
		switch step {
		case 1:
			kem, move = pickPubKey(reader, "Step 1 of 4", "key exchange (KEM)", crypto.KindKEM, kemFamilies, engine)
		case 2:
			sig, move = pickPubKey(reader, "Step 2 of 4", "signature", crypto.KindSignature, signatureFamilies, engine)
		case 3:
			list := crypto.AEADs()
			var lines []choice
			def := 0
			for i, a := range list {
				note := a.Reference
				if a.Strength < kem.RequiredStrength() {
					note += fmt.Sprintf("  [%d-bit: weaker than %s needs]", a.Strength, kem.Name)
				}
				if a.ID == crypto.AES256GCM {
					def = i
				}
				lines = append(lines, choice{a.Name, note})
			}
			var i int
			if i, move = pickOne(reader, os.Stdout, "Step 3 of 4: cipher (AEAD)", lines, def); move == movePick {
				aead = list[i]
			}
		case 4:
			list := crypto.Hashes()
			var lines []choice
			def := 0
			for i, h := range list {
				note := h.Reference
				if h.Strength < sig.RequiredStrength() {
					note += fmt.Sprintf("  [%d-bit: weaker than %s needs]", h.Strength, sig.Name)
				}
				if h.ID == crypto.SHA3_512 {
					def = i
				}
				lines = append(lines, choice{h.Name, note})
			}
			var i int
			if i, move = pickOne(reader, os.Stdout, "Step 4 of 4: hash", lines, def); move == movePick {
				hash = list[i]
			}
		default:
			s, err := crypto.CustomSuite(kem.Name, sig.Name, aead.Name, hash.Name)
			if err == nil {
				printSuiteDetails(os.Stdout, s)
				err = verifySuite(os.Stdout, s)
			}
			if err != nil {
				fmt.Printf("[-] This suite cannot be used: %v.\n    Choose again.\n", err)
				step = 1
				continue
			}
			if len(s.Warnings()) > 0 {
				fmt.Print("Use it in spite of the warnings above? (y/n): ")
				if in := strings.ToLower(readInput(reader)); in != "y" && in != "yes" {
					fmt.Println("[*] Choose again; b goes back.")
					step = 3
					continue
				}
			}
			offerToSave(reader, s)
			return s, true
		}
		switch move {
		case movePick:
			step++
		case moveBack:
			if step--; step == 0 {
				return crypto.Suite{}, false
			}
		case moveCancel:
			return crypto.Suite{}, false
		}
	}
}

// offerToSave lets the user keep a suite of their own under a name.
func offerToSave(reader *bufio.Reader, s crypto.Suite) {
	if !s.IsCustom() {
		fmt.Printf("[*] PQPG has this suite already: it is suite %d.\n", s.ID)
		return
	}
	for {
		fmt.Print("Save it to use again? Type a name (Enter to skip): ")
		name := readInput(reader)
		if name == "" {
			return
		}
		err := app.SaveSuite(name, s)
		if err == nil {
			fmt.Printf("[+] Saved. Use it as %s%s, also with gen-key --suite.\n", savedPrefix, name)
			return
		}
		fmt.Printf("[-] Not saved: %v.\n", err)
		if !errors.Is(err, app.ErrSuiteName) && !errors.Is(err, app.ErrSuiteExists) {
			return
		}
	}
}

// verifySuite runs the suite's self-test and says so. A signature scheme
// that takes long is left out.
func verifySuite(w io.Writer, s crypto.Suite) error {
	_, sig, _, _ := s.Names()
	create, _ := statefulCost(sig)
	skip := create >= slowAt
	fmt.Fprintln(w, "[*] Testing the suite with throwaway keys...")
	if err := s.SelfTest(skip); err != nil {
		return err
	}
	if skip {
		fmt.Fprintf(w, "[+] The suite works, but %s was not tested: it takes too long.\n", sig)
	} else {
		fmt.Fprintln(w, "[+] The suite works.")
	}
	return nil
}

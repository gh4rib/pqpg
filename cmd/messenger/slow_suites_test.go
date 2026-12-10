package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/gh4rib/pqpg/internal/crypto"
)

func TestSlowSuiteNotes(t *testing.T) {
	for sig, want := range map[string]string{
		"ML-DSA-87":             "",
		"LMS_H5_W4":             "",
		"LMS_H10_W8":            "",
		"XMSSMT-SHA2_60/12_512": "",
		"XMSSMT-SHA2_60/6_256":  "",
		"LMS_H15_W4":            "about 52 seconds to create",
		"LMS_H20_W8":            "about 3 hours to create, 32 minutes per signature",
		"LMS_H25_W8":            "about 4 days to create, 17 hours per signature",
		"XMSS-SHA2_20_512":      "30 minutes or more to create",
	} {
		if got := slowSuiteNote(sig); got != want {
			t.Errorf("%s: %q, want %q", sig, got, want)
		}
	}

	// Every suite whose key takes long is flagged, and only those: the
	// 19 with LMS H15 and taller or single-tree XMSS.
	var slow []crypto.Suite
	for _, s := range crypto.AllSuites() {
		_, sig, _, _ := s.Names()
		if slowSuiteNote(sig) != "" {
			slow = append(slow, s)
		}
	}
	if len(slow) != 19 {
		t.Errorf("%d slow suites, want 19", len(slow))
	}

	var list bytes.Buffer
	printSuiteMenu(&list, crypto.EngineCore, crypto.Suites(crypto.EngineCore), 0, "")
	for _, line := range strings.Split(list.String(), "\n") {
		if !strings.Contains(line, " | ") {
			continue // not a suite row
		}
		isSlow := false
		for _, s := range slow {
			_, sig, _, _ := s.Names()
			isSlow = isSlow || strings.Contains(line, "| "+sig+" |")
		}
		if isSlow != strings.Contains(line, "[slow: ") {
			t.Errorf("suite line marked wrongly: %q", line)
		}
	}
	mustContain(t, list.String(), "[slow: ...] = tall LMS/XMSS trees")

	var details bytes.Buffer
	printSuiteDetails(&details, slow[0])
	mustContain(t, details.String(), "[!] Slow: ")

	var w bytes.Buffer
	warnSlowSigning(&w, "LMS_H10_W4")
	warnSlowSigning(&w, "XMSS-SHA2_20_512")
	if w.Len() != 0 {
		t.Errorf("fast signing warned: %q", w.String())
	}
	warnSlowSigning(&w, "LMS_H20_W4")
	mustContain(t, w.String(), "LMS_H20_W4 rebuilds its whole tree for every signature: this takes about 6 minutes")
}

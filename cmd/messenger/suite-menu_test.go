package main

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/gh4rib/pqpg/internal/crypto"
)

func TestParseSuiteChoice(t *testing.T) {
	core, oqs := crypto.Suites(crypto.EngineCore), crypto.Suites(crypto.EngineOQS)
	if s, err := parseSuiteChoice(fmt.Sprint(core[0].ID), crypto.EngineCore); err != nil || s.ID != core[0].ID {
		t.Errorf("core suite by ID: %v, %v", s.ID, err)
	}
	if s, err := parseSuiteChoice(" "+strings.ToUpper(oqs[0].Name())+" ", crypto.EngineOQS); err != nil || s.ID != oqs[0].ID {
		t.Errorf("oqs suite by name: %v, %v", s.ID, err)
	}
	for _, c := range []struct {
		in     string
		engine crypto.Engine
	}{
		{fmt.Sprint(oqs[0].ID), crypto.EngineCore}, // another engine's suite
		{fmt.Sprint(core[0].ID), crypto.EngineOQS},
		{"0", crypto.EngineCore},
		{"65536", crypto.EngineCore},
		{"", crypto.EngineCore},
		{"no-such-suite", crypto.EngineCore},
	} {
		if s, err := parseSuiteChoice(c.in, c.engine); err == nil {
			t.Errorf("%q on %v accepted as suite %d", c.in, c.engine, s.ID)
		}
	}
}

func TestSuiteMenuListsEverySuite(t *testing.T) {
	for _, e := range []crypto.Engine{crypto.EngineCore, crypto.EngineOQS} {
		list := crypto.Suites(e)
		var b bytes.Buffer
		printSuiteMenu(&b, e, list, len(list), "")
		out := b.String()
		for _, s := range list {
			k, g, a, h := s.Names()
			line := fmt.Sprintf(" %3d)", s.ID)
			if n := strings.Count(out, line); n != 1 {
				t.Errorf("%v menu shows suite %d %d times", e, s.ID, n)
			}
			if !strings.Contains(out, k+" | "+g+" | "+a+" | "+h) {
				t.Errorf("%v menu lacks the components of suite %d", e, s.ID)
			}
		}
	}
}

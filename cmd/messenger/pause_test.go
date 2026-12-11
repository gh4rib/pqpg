package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"testing"
)

// atTerminal makes the menus behave as if a person typed the script.
func atTerminal(t *testing.T) {
	t.Helper()
	saved := interactive
	interactive = func() bool { return true }
	t.Cleanup(func() { interactive = saved })
}

// TestMenuWaits: after an action the menu comes back only when the user
// says so, and the action can be run again.
func TestMenuWaits(t *testing.T) {
	atTerminal(t)
	n := 0
	m := menu{title: "TITLE", backKey: "99", back: "Back", sections: []menuSection{{items: []menuItem{
		{key: "1", label: "Act", run: func(*bufio.Reader) { n++; fmt.Printf("RESULT %d\n", n) }},
		{key: "2", label: "Blocked", run: func(*bufio.Reader) {}, unavailable: func() string { return "no" }},
		{key: "3", label: "Sub", ownLoop: true, run: func(*bufio.Reader) { fmt.Println("SUB") }},
	}}}}
	out := runFlow(t, func(r *bufio.Reader) { runMenu(r, m) }, lines(
		"1", "what", "r", "", // run, unknown answer, again, menu
		"", // no option: only the menu again
		"2", "r", "",
		"42", "",
		"3", // does not wait
		"99"))
	if n != 2 {
		t.Errorf("ran %d times, want 2", n)
	}
	if got := strings.Count(out, " TITLE"); got != 6 {
		t.Errorf("menu shown %d times, want 6:\n%s", got, out)
	}
	i, j := strings.Index(out, "RESULT 1"), strings.Index(out, "[Enter] back to the menu   [r]")
	if i < 0 || j < i || strings.Contains(out[i:j], " TITLE") {
		t.Errorf("the menu hid the result:\n%s", out)
	}
	// Every item of the real menus that is a loop of its own is marked.
	for _, key := range []string{"1", "2", "3", "4", "5"} {
		if it, _ := mainMenu().find(key); !it.ownLoop {
			t.Errorf("main menu item %s would ask twice", key)
		}
	}
}

func TestMenuQuit(t *testing.T) {
	atTerminal(t)
	m := menu{title: "T", backKey: "99", back: "Back", sections: []menuSection{{items: []menuItem{
		{key: "1", label: "Act", run: func(*bufio.Reader) {}},
	}}}}
	quit := false
	runFlow(t, func(r *bufio.Reader) {
		defer func() { _, quit = recover().(errQuit) }()
		runMenu(r, m)
	}, lines("1", "q"))
	if !quit {
		t.Error("q did not quit")
	}
}

// TestGenerateRetries: at a terminal a mistake is asked again, and Enter
// cancels.
func TestGenerateRetries(t *testing.T) {
	t.Chdir(t.TempDir())
	atTerminal(t)
	out := runFlow(t, handleGenerateIdentity, lines("../evil", "Alice", "nonsense", "a@example.invalid", "", "soon", "90d",
		"abc", testPass, "different", testPass, testPass, "330"))
	mustContain(t, out, "is not an e-mail address", "is not a lifetime", "too short", "do not match", "Try again", "Identity created")
	if _, err := os.Stat("keys_Alice"); err != nil {
		t.Error(err)
	}
	for _, in := range [][]string{{""}, {"Alice", ""}, {"Bob", ""}, {"Bob", "b@example.invalid", "", "", "abc", ""}} {
		out := runFlow(t, handleGenerateIdentity, lines(in...))
		if !strings.Contains(strings.ToLower(out), "cancelled") || strings.Contains(out, "created") {
			t.Errorf("%q:\n%s", in, out)
		}
	}
	if _, err := os.Stat("keys_Bob"); err == nil {
		t.Error("made a key")
	}
}

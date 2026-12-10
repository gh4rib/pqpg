package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/gh4rib/pqpg/internal/phantom"
)

// menuItem is one entry of a data-driven menu.
type menuItem struct {
	key   string // what the user types
	label string
	run   func(*bufio.Reader)
	// unavailable returns why the item cannot run here and now, or "".
	// The item is still listed, marked with the reason.
	unavailable func() string
}

// menuSection groups items under a heading. An empty title prints no
// heading.
type menuSection struct {
	title string
	items []menuItem
}

// menu is a screen of choices. The loop in runMenu renders it again after
// every action, so availability is always current.
type menu struct {
	title    string
	notes    []string // printed under the title
	sections []menuSection
	backKey  string // leaves the menu
	back     string // label of backKey
	// rebuild, if set, makes the menu again each time it is shown, for
	// labels that change (such as the number of local keys).
	rebuild func() menu
}

const menuWidth = 79

func (m menu) reason(it menuItem) string {
	if it.unavailable == nil {
		return ""
	}
	return it.unavailable()
}

// render writes the menu. Unavailable items show their reason.
func (m menu) render(w io.Writer) {
	rule := strings.Repeat("=", menuWidth)
	fmt.Fprintln(w, "\n"+rule)
	fmt.Fprintln(w, " "+m.title)
	for _, n := range m.notes {
		fmt.Fprintln(w, " "+n)
	}
	fmt.Fprintln(w, rule)
	for _, sec := range m.sections {
		if sec.title != "" {
			fmt.Fprintf(w, "\n --- %s ---\n", sec.title)
		}
		for _, it := range sec.items {
			line := fmt.Sprintf(" %3s) %s", it.key, it.label)
			if why := m.reason(it); why != "" {
				line += "  [unavailable: " + why + "]"
			}
			fmt.Fprintln(w, line)
		}
	}
	fmt.Fprintf(w, "\n %3s) %s\n", m.backKey, m.back)
	fmt.Fprintln(w, rule)
}

// find returns the item with the given key.
func (m menu) find(key string) (menuItem, bool) {
	for _, sec := range m.sections {
		for _, it := range sec.items {
			if it.key == key {
				return it, true
			}
		}
	}
	return menuItem{}, false
}

// runMenu shows the menu until the user picks backKey. Choosing an
// unavailable item prints its reason and runs nothing.
func runMenu(reader *bufio.Reader, m menu) {
	for {
		if m.rebuild != nil {
			m = m.rebuild()
		}
		m.render(os.Stdout)
		fmt.Print("Select an option: ")
		key := readInput(reader)
		if key == m.backKey {
			return
		}
		dispatch(os.Stdout, reader, m, key)
	}
}

// dispatch runs the item with key, or explains why it cannot.
func dispatch(w io.Writer, reader *bufio.Reader, m menu, key string) {
	it, ok := m.find(key)
	if !ok {
		fmt.Fprintf(w, "[-] No option %q in this menu.\n", key)
		return
	}
	if why := m.reason(it); why != "" {
		fmt.Fprintf(w, "[-] %s is unavailable: %s.\n", it.label, why)
		return
	}
	it.run(reader)
}

// needsRAMWorkspace is the availability check of every operation that
// unpacks a private key into the phantom workspace.
func needsRAMWorkspace() string {
	if err := phantom.Check(); err != nil {
		return "needs the RAM workspace (" + err.Error() + ")"
	}
	return ""
}

// oqsUnavailable says why the liboqs engine cannot run, or "": it is left
// out of builds with the nooqs tag and builds for platforms other than
// linux/amd64 and linux/arm64.
func oqsUnavailable() string {
	if !crypto.OQSAvailable {
		return fmt.Sprintf("this %s/%s build does not include liboqs", runtime.GOOS, runtime.GOARCH)
	}
	return ""
}

package main

import (
	"bufio"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/gh4rib/pqpg/internal/identity"
)

// ---------------------------------------------------------------------
// Core UI Helpers
// ---------------------------------------------------------------------

// errInputClosed is the panic value readInput uses when stdin is closed
// (Ctrl+D on an empty line, or the end of piped input). main recovers it and
// exits. Unwinding with a panic, unlike os.Exit, runs every deferred
// workspace.Destroy() on the way out, so phantom workspaces are still wiped.
type errInputClosed struct{}

// readLine reads one line and returns it trimmed. ok is false only when the
// input ended before any text was read; a final line without a trailing
// newline is still returned.
func readLine(reader *bufio.Reader) (line string, ok bool) {
	input, err := reader.ReadString('\n')
	if err != nil && input == "" {
		return "", false
	}
	return strings.TrimSpace(input), true
}

// readInput reads a line from the terminal and returns a cleaned string.
// If stdin is closed it aborts the current operation and exits PQPG (see
// errInputClosed) instead of returning "" forever, which made every menu
// loop spin.
func readInput(reader *bufio.Reader) string {
	line, ok := readLine(reader)
	if !ok {
		panic(errInputClosed{})
	}
	return line
}

// selectContact gracefully handles the Address Book UX, allowing fallback to manual path entry.
func selectContact(reader *bufio.Reader, sessionStore *identity.SessionStore, role string) (*identity.Profile, error) {
	contacts, err := sessionStore.ListContacts()
	var invalid *identity.InvalidContactsError
	if errors.As(err, &invalid) {
		fmt.Printf("[!] WARNING: %v. They are hidden; re-import those contacts from a trusted copy.\n", invalid)
		err = nil
	}
	if err != nil || len(contacts) == 0 {
		fmt.Println("[-] Address book is empty.")
		fmt.Printf("Enter path to %s'S public folder manually (e.g., ./keys_bob/public): ", role)
		pubPath := readInput(reader)
		return identity.LoadProfile(pubPath)
	}

	fmt.Println("\n--- ADDRESS BOOK ---")
	for i, c := range contacts {
		fmt.Printf(" %d) %s <%s>\n", i+1, c.Name, c.Email)
	}
	fmt.Println(" 0) Enter path manually")
	fmt.Printf("Select %s [0-%d]: ", role, len(contacts))

	choiceStr := readInput(reader)
	choice, err := strconv.Atoi(choiceStr)
	if err != nil || choice < 0 || choice > len(contacts) {
		return nil, errors.New("invalid selection")
	}

	if choice == 0 {
		fmt.Printf("Enter path to %s'S public folder manually: ", role)
		pubPath := readInput(reader)
		return identity.LoadProfile(pubPath)
	}

	return &contacts[choice-1], nil
}

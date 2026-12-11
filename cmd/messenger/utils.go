package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gh4rib/pqpg/internal/app"
	"github.com/gh4rib/pqpg/internal/crypto"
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

// unlockIdentity lets the user pick their key for use, asks for its
// passphrase and unlocks the identity in a RAM workspace. It prints why on
// failure. The caller must Close the session.
func unlockIdentity(reader *bufio.Reader, use keyUse) (*app.Session, bool) {
	privPath, ok := pickKeyFolder(reader, use, "private", "YOUR")
	if !ok {
		return nil, false
	}
	fmt.Print("Enter Passphrase to unlock your private key: ")
	pass := readSecret(reader)
	defer crypto.Wipe(pass)

	fmt.Println("\n[*] Unpacking your identity into a RAM workspace...")
	s, err := app.Unlock(privPath, pass)
	var denied *app.AccessDeniedError
	switch {
	case errors.As(err, &denied):
		fmt.Printf("[-] Access Denied: %v\n", denied.Err)
		return nil, false
	case err != nil:
		fmt.Printf("[-] %v\n", err)
		return nil, false
	}
	if s.UpgradedContacts > 0 {
		fmt.Printf("[!] WARNING: %s\n", upgradedNotice(s))
	}
	return s, true
}

// upgradedNotice asks the user to check the contacts of an address book that
// was not protected (see app.Session.UpgradedContacts).
func upgradedNotice(s *app.Session) string {
	return fmt.Sprintf("your address book was saved by PQPG 2.0.0 or 2.1.0 without protection, and is encrypted now. "+
		"Check the fingerprints of its %d entries: anyone who could change the file could have added one.", s.UpgradedContacts)
}

// selectContact lets the user pick a contact from the address book, or
// enter the path of a public folder. Contacts whose key is revoked or
// expired are listed as unavailable and refused, before anything else is
// asked.
func selectContact(reader *bufio.Reader, s *app.Session, role string) (*identity.Profile, error) {
	contacts, hidden, err := s.Contacts()
	if hidden != nil {
		fmt.Printf("[!] WARNING: %v. They are hidden; re-import those contacts from a trusted copy.\n", hidden)
	}
	usable := func(p *identity.Profile, err error) (*identity.Profile, error) {
		if err != nil {
			return nil, err
		}
		if why := p.Info.UsableNow(time.Now()); why != nil {
			return nil, fmt.Errorf("%s cannot be used here: %w", p.UserID(), why)
		}
		return p, nil
	}
	if err != nil || len(contacts) == 0 {
		fmt.Println("[-] Address book is empty.")
		fmt.Printf("Enter path to %s'S public folder manually (e.g., ./keys_bob/public): ", role)
		return usable(app.LoadProfile(readInput(reader)))
	}

	fmt.Println("\n--- ADDRESS BOOK ---")
	for i, c := range contacts {
		mark := ""
		if why := identityStatus(&c, time.Now()); why != "" {
			mark = "  [unavailable: " + why + "]"
		}
		fmt.Printf(" %d) %s <%s>%s\n", i+1, c.Name, c.Email, mark)
	}
	fmt.Println(" 0) Enter path manually")
	fmt.Printf("Select %s [0-%d]: ", role, len(contacts))

	choice, err := strconv.Atoi(readInput(reader))
	if err != nil || choice < 0 || choice > len(contacts) {
		return nil, errors.New("invalid selection")
	}
	if choice == 0 {
		fmt.Printf("Enter path to %s'S public folder manually: ", role)
		return usable(app.LoadProfile(readInput(reader)))
	}
	return usable(&contacts[choice-1], nil)
}

// resolveInputPath asks for a path. A directory is bundled into a .tar.gz
// first, if the user agrees. It returns the file to process.
func resolveInputPath(reader *bufio.Reader, promptMsg string) (string, error) {
	fmt.Print(promptMsg)
	inputPath := readInput(reader)

	info, err := os.Stat(inputPath)
	if err != nil {
		return "", fmt.Errorf("failed to access path: %w", err)
	}
	if !info.IsDir() {
		return inputPath, nil
	}

	fmt.Printf("\n[*] '%s' is a Directory.\n", inputPath)
	fmt.Print("[?] Do you want PQPG to automatically bundle it into a compressed archive (.tar.gz)? (y/N): ")
	if strings.ToLower(readInput(reader)) != "y" {
		return "", fmt.Errorf("operation aborted: directories cannot be encrypted natively without archiving")
	}
	fmt.Println("[*] Bundling the directory into a .tar.gz (maximum gzip compression). Please wait...")
	outPath, err := app.BundleDirectory(inputPath)
	if err != nil {
		return "", fmt.Errorf("archiving failed: %w", err)
	}
	fmt.Printf("[+] Archive created successfully: %s\n", outPath)
	return outPath, nil
}

// chooseCompression asks for the compression codec of an envelope or vault.
func chooseCompression(reader *bufio.Reader) string {
	fmt.Println("\nSelect Data Compression Profile:")
	fmt.Println(" 1) None (Best for already compressed files like .mp4, .zip, .kdbx)")
	fmt.Println(" 2) Zstandard (Extremely Fast, High Compression)")
	fmt.Println(" 3) GZIP (Legacy Standard)")
	fmt.Print("Choice [1-3]: ")
	switch readInput(reader) {
	case "2":
		return app.CompressZstd
	case "3":
		return app.CompressGzip
	default:
		return app.CompressNone
	}
}

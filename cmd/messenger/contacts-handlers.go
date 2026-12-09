package main

import (
	"bufio"
	"errors"
	"fmt"
	"time"

	"github.com/gh4rib/pqpg/internal/app"
)

func handleImportContact(reader *bufio.Reader) {
	s, ok := unlockIdentity(reader, useAny)
	if !ok {
		return
	}
	defer s.Close()

	fmt.Print("Enter path to the CONTACT'S public folder to import (e.g., ./keys_bob/public): ")
	prof, added, err := s.ImportContact(readInput(reader))
	var notSaved *app.StateNotSavedError
	switch {
	case errors.As(err, &notSaved):
		fmt.Printf("[-] Warning: the address book could not be saved to your private folder: %v\n", notSaved.Err)
		return
	case err != nil:
		fmt.Printf("[-] Failed to add the contact: %v\n", err)
		return
	}
	fmt.Printf("\n[+] SUCCESS! %s has been securely added to your Address Book.\n", prof.Name)
	if added > 0 {
		fmt.Printf("[+] %d revocation(s) of this key recorded.\n", added)
	}
	if err := prof.Info.UsableNow(time.Now()); err != nil {
		fmt.Printf("[!] Warning: this contact's key cannot be used for new messages: %v\n", err)
	}
}

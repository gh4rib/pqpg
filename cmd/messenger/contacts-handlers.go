package main

import (
	"bufio"
	"errors"
	"fmt"

	"github.com/gh4rib/pqpg/internal/app"
)

func handleImportContact(reader *bufio.Reader) {
	s, ok := unlockIdentity(reader, "./keys_alice/private")
	if !ok {
		return
	}
	defer s.Close()

	fmt.Print("Enter path to the CONTACT'S public folder to import (e.g., ./keys_bob/public): ")
	prof, err := s.ImportContact(readInput(reader))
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
}

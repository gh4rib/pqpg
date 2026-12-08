package main

import (
	"bufio"
	"errors"
	"fmt"

	"github.com/gh4rib/pqpg/internal/app"
)

func handleStatelessSend(reader *bufio.Reader) {
	s, ok := unlockIdentity(reader, "./keys_alice/private")
	if !ok {
		return
	}
	defer s.Close()

	if s.Stateful() {
		fmt.Println("\n[-] CRITICAL ARCHITECTURE HALT: Stateful Keys Cannot Sign Envelopes.")
		fmt.Printf("    Your identity uses %s, a stateful hash-based signature scheme.\n", s.Profile().DSASuite)
		fmt.Println("    To prevent one-time key reuse, these keys are restricted to stateful")
		fmt.Println("    detached signatures (Option 17 in the core menu, 11 in the OQS menu).")
		fmt.Println("    Generate a stateless identity (e.g., ML-DSA or Falcon) to send files.")
		return
	}

	fmt.Println("\n[*] Select the RECIPIENT:")
	recipient, err := selectContact(reader, s, "RECIPIENT")
	if err != nil {
		fmt.Printf("[-] %v\n", err)
		return
	}

	filePath, err := resolveInputPath(reader, "\nEnter path to the file or directory you want to send: ")
	if err != nil {
		fmt.Printf("[-] %v\n", err)
		return
	}
	compression := chooseCompression(reader)

	fmt.Println("[*] Sealing Post-Quantum Stateless Envelope...")
	out, err := s.Send(recipient, filePath, compression)
	if err != nil {
		fmt.Printf("[-] Encryption failed: %v\n", err)
		return
	}
	fmt.Printf("\n[+] SUCCESS! File encrypted statelessly and saved to '%s'\n", out)
	fmt.Println("[+] RAM workspace removed.")
}

func handleStatelessReceive(reader *bufio.Reader) {
	s, ok := unlockIdentity(reader, "./keys_bob/private")
	if !ok {
		return
	}
	defer s.Close()

	fmt.Println("\n[*] Select the SENDER:")
	sender, err := selectContact(reader, s, "SENDER")
	if err != nil {
		fmt.Printf("[-] %v\n", err)
		return
	}

	fmt.Print("\nEnter path to the stateless armored packet file (e.g., stateless_msg.asc): ")
	envelope := readInput(reader)

	fmt.Println("[*] Verifying and decrypting (with replay protection)...")
	r, err := s.Receive(sender, envelope)
	var notSaved *app.StateNotSavedError
	if err != nil && !errors.As(err, &notSaved) {
		fmt.Printf("[-] CRITICAL: Verification or Decryption failed. Nothing was written. Reason: %v\n", err)
		return
	}

	if r.Version == 1 {
		fmt.Println("\n[!] WARNING: this file uses envelope format v1.")
		fmt.Println("    PQPG versions before the v2 format encrypted the file contents with a")
		fmt.Println("    fixed, publicly computable key. The sender is authentic and the file")
		fmt.Println("    is intact, but treat its contents as readable by anyone who saw it.")
	}
	if notSaved != nil {
		fmt.Printf("[-] ERROR: the anti-replay cache could not be saved: %v\n", notSaved.Err)
		fmt.Printf("[!] The file is authentic and was written to %s, but PQPG will not\n", r.Output)
		fmt.Println("    recognise this envelope if it is presented again. Fix the problem above.")
		return
	}

	fmt.Printf("\n[+] STATELESS VERIFICATION SUCCESSFUL. Mathematical identity proven.\n")
	fmt.Printf("[+] Decrypted file natively restored to: %s\n", r.Output)
	fmt.Println("[+] RAM workspace removed.")
}

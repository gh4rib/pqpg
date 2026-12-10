package main

import (
	"bufio"
	"errors"
	"fmt"

	"github.com/gh4rib/pqpg/internal/app"
	"github.com/gh4rib/pqpg/internal/identity"
)

func handleStatelessSend(reader *bufio.Reader) {
	s, ok := unlockIdentity(reader, useSend)
	if !ok {
		return
	}
	defer s.Close()

	if s.Stateful() {
		fmt.Println("\n[-] Stateful keys cannot sign messages.")
		fmt.Printf("    Your identity uses %s, a stateful hash-based signature scheme.\n", s.Profile().DSASuite)
		fmt.Println("    To prevent one-time key reuse, these keys are restricted to stateful")
		fmt.Printf("    detached signatures (option %s of the engine menu).\n", optStatefulSign)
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

	fmt.Println("[*] Encrypting and signing (PQPG message v4)...")
	out, err := s.Send([]*identity.Profile{recipient}, filePath, compression)
	if err != nil {
		fmt.Printf("[-] Encryption failed: %v\n", err)
		return
	}
	fmt.Printf("\n[+] SUCCESS! File encrypted to %s and saved to '%s'\n", recipient.UserID(), out)
	fmt.Println("[+] RAM workspace removed.")
}

func handleStatelessReceive(reader *bufio.Reader) {
	s, ok := unlockIdentity(reader, useAny)
	if !ok {
		return
	}
	defer s.Close()

	fmt.Print("\nEnter path to the PQPG message (e.g., stateless_msg.asc): ")
	envelope := readInput(reader)

	fmt.Println("[*] Verifying and decrypting (with replay protection)...")
	r, err := s.Receive(envelope)
	var notSaved *app.StateNotSavedError
	if err != nil && !errors.As(err, &notSaved) {
		fmt.Printf("[-] CRITICAL: Verification or Decryption failed. Nothing was written. Reason: %v\n", err)
		return
	}

	if notSaved != nil {
		fmt.Printf("[-] ERROR: the anti-replay cache could not be saved: %v\n", notSaved.Err)
		fmt.Printf("[!] The file is authentic and was written to %s, but PQPG will not\n", r.Output)
		fmt.Println("    recognise this envelope if it is presented again. Fix the problem above.")
		return
	}

	fmt.Println("\n[+] VERIFICATION SUCCESSFUL")
	fmt.Printf("    signed by %s\n    on %s (key %s)\n", r.Signer.UserID(), r.At.Local().Format("2006-01-02 15:04:05 MST"), r.Signer.Fingerprint)
	fmt.Printf("[+] Decrypted file written to: %s\n", r.Output)
	fmt.Println("[+] RAM workspace removed.")
}

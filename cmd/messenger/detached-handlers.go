package main

import (
	"bufio"
	"fmt"
	"time"

	"github.com/gh4rib/pqpg/internal/app"
)

func handleDetachedSign(reader *bufio.Reader) {
	s, ok := unlockIdentity(reader, useDetached)
	if !ok {
		return
	}
	defer s.Close()

	fmt.Print("Enter path to the massive file to sign (e.g., ubuntu.iso): ")
	filePath := readInput(reader)

	fmt.Println("[*] Streaming file into hashing engine...")
	out, err := s.SignDetached(filePath)
	if err != nil {
		fmt.Printf("[-] Signing failed: %v\n", err)
		return
	}
	fmt.Printf("\n[+] SUCCESS! Detached signature saved to '%s'\n", out)
	fmt.Println("[+] RAM workspace removed.")
}

func handleDetachedVerify(reader *bufio.Reader) {
	signer, ok := pickPublicProfile(reader, useDetached, "SIGNER'S")
	if !ok {
		return
	}

	fmt.Print("Enter path to the massive raw file (e.g., ubuntu.iso): ")
	filePath := readInput(reader)
	fmt.Print("Enter path to the detached signature file (e.g., ubuntu.iso.pqc_sig): ")
	sigPath := readInput(reader)

	fmt.Println("[*] Streaming raw file into verification engine...")
	info, err := app.VerifyDetached(signer, filePath, sigPath)
	if err != nil {
		fmt.Printf("\n[-] %v\n", err)
		return
	}
	fmt.Printf("\n[+] VERIFICATION SUCCESSFUL: signed by %s\n", signer.UserID())
	fmt.Printf("    on %s (key %s).\n", info.Created.Local().Format(time.DateTime), info.Fingerprint)
	fmt.Printf("[+] The file '%s' is unchanged since it was signed.\n", filePath)
}

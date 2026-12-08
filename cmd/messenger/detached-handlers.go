package main

import (
	"bufio"
	"fmt"

	"github.com/gh4rib/pqpg/internal/app"
)

func handleDetachedSign(reader *bufio.Reader) {
	s, ok := unlockIdentity(reader, "./keys_alice/private")
	if !ok {
		return
	}
	defer s.Close()

	fmt.Print("Enter path to the massive file to sign (e.g., ubuntu.iso): ")
	filePath := readInput(reader)

	fmt.Println("\nSelect Cryptographic Hashing Algorithm:")
	fmt.Println(" 1) SHA-512        (Strongest SHA-2)")
	fmt.Println(" 2) SHA3-512       (Strongest SHA-3)")
	fmt.Println(" 3) SHAKE256       (Strongest Keccak XOF)")
	fmt.Println(" 4) KangarooTwelve (High-Speed Parallel Keccak)")
	fmt.Println(" 5) BLAKE3         (Strongest BLAKE3)")
	fmt.Print("Choice [1-5]: ")
	var hash string
	switch readInput(reader) {
	case "1":
		hash = "SHA-512"
	case "2":
		hash = "SHA3-512"
	case "3":
		hash = "SHAKE256"
	case "4":
		hash = "KangarooTwelve"
	case "5":
		hash = "BLAKE3-512"
	default:
		fmt.Println("[-] Invalid selection. Aborting.")
		return
	}

	fmt.Println("[*] Streaming file into hashing engine...")
	out, err := s.SignDetached(filePath, hash)
	if err != nil {
		fmt.Printf("[-] Signing failed: %v\n", err)
		return
	}
	fmt.Printf("\n[+] SUCCESS! Detached signature saved to '%s'\n", out)
	fmt.Println("[+] RAM workspace removed.")
}

func handleDetachedVerify(reader *bufio.Reader) {
	fmt.Print("\nEnter path to SENDER'S public folder (e.g., ./keys_bob/public): ")
	signer, err := app.LoadProfile(readInput(reader))
	if err != nil {
		fmt.Printf("[-] Failed to load sender public keys: %v\n", err)
		return
	}

	fmt.Print("Enter path to the massive raw file (e.g., ubuntu.iso): ")
	filePath := readInput(reader)
	fmt.Print("Enter path to the detached signature file (e.g., ubuntu.iso.pqc_sig): ")
	sigPath := readInput(reader)

	fmt.Println("[*] Streaming raw file into verification engine...")
	if err := app.VerifyDetached(signer, filePath, sigPath); err != nil {
		fmt.Printf("\n[-] %v\n", err)
		return
	}
	fmt.Printf("\n[+] VERIFICATION SUCCESSFUL. Mathematical identity proven.\n")
	fmt.Printf("[+] The file '%s' is authentic and completely unaltered.\n", filePath)
}

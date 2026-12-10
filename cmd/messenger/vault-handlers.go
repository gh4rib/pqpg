package main

import (
	"bufio"
	"fmt"
)

func handleVaultLock(reader *bufio.Reader) {
	s, ok := unlockIdentity(reader, useLock)
	if !ok {
		return
	}
	defer s.Close()

	filePath, err := resolveInputPath(reader, "\nEnter path to the file or directory you want to lock: ")
	if err != nil {
		fmt.Printf("[-] %v\n", err)
		return
	}
	compression := chooseCompression(reader)

	fmt.Println("[*] Sealing the file into your personal vault...")
	out, err := s.LockVault(filePath, compression)
	if err != nil {
		fmt.Printf("[-] Vault encryption failed: %v\n", err)
		return
	}
	fmt.Printf("\n[+] VAULT LOCKED! Stream encrypted, signed, and saved to '%s'\n", out)
	fmt.Println("[+] RAM workspace removed.")
}

func handleVaultUnlock(reader *bufio.Reader) {
	s, ok := unlockIdentity(reader, useAny)
	if !ok {
		return
	}
	defer s.Close()

	fmt.Print("Enter path to the locked vault file (e.g., massive_database.kdbx.pq_vault): ")
	vaultPath := readInput(reader)

	fmt.Println("[*] Verifying and decrypting the vault...")
	out, err := s.UnlockVault(vaultPath)
	if err != nil {
		fmt.Printf("[-] CRITICAL: Vault Authentication failed. Nothing was written. Reason: %v\n", err)
		return
	}

	fmt.Printf("\n[+] VAULT OPENED: decrypted, and your signature on it verified.\n")
	fmt.Printf("[+] Decrypted file written to: %s\n", out)
	fmt.Println("[+] RAM workspace removed.")
}

package main

import (
	"bufio"
	"fmt"
)

func handleVaultLock(reader *bufio.Reader) {
	s, ok := unlockIdentity(reader, "./keys_alice/private")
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
	s, ok := unlockIdentity(reader, "./keys_alice/private")
	if !ok {
		return
	}
	defer s.Close()

	fmt.Print("Enter path to the locked vault file (e.g., massive_database.kdbx.pq_vault): ")
	vaultPath := readInput(reader)

	fmt.Println("[*] Verifying and decrypting the vault...")
	out, info, err := s.UnlockVault(vaultPath)
	if err != nil {
		fmt.Printf("[-] CRITICAL: Vault Authentication failed. Nothing was written. Reason: %v\n", err)
		return
	}

	if info.RecoveredEnd {
		fmt.Println("\n[!] NOTE: this vault was written in format v1 and its data ends exactly on")
		fmt.Println("    a 64 KiB boundary. Older PQPG versions cut bytes off the end of such")
		fmt.Println("    vaults when opening them; the full data has now been restored.")
	}
	if info.AmbiguousEnd {
		fmt.Println("\n[!] WARNING: this vault was written in format v1 and its last chunk is")
		fmt.Println("    exactly 64 KiB. If the original data size was a multiple of 64 KiB,")
		fmt.Println("    the last few bytes of the output may be missing. Compare the output")
		fmt.Println("    with another copy if you have one, then re-lock it to upgrade to v2.")
	}

	fmt.Printf("\n[+] VAULT OPENED. Mathematical identity proven.\n")
	fmt.Printf("[+] Decrypted database restored to: %s\n", out)
	fmt.Println("[+] RAM workspace removed.")
}

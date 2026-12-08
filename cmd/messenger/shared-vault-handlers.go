package main

import (
	"bufio"
	"fmt"
	"strconv"
	"strings"

	"github.com/gh4rib/pqpg/internal/app"
)

func handleSharedVaultLock(reader *bufio.Reader) {
	filePath, err := resolveInputPath(reader, "\nEnter path to the file or directory you want to split-lock: ")
	if err != nil {
		fmt.Printf("[-] %v\n", err)
		return
	}

	fmt.Print("Enter TOTAL number of shares to generate (N) [Max 255]: ")
	parts, _ := strconv.Atoi(readInput(reader))
	fmt.Print("Enter THRESHOLD required to unlock (M) [Must be <= N]: ")
	threshold, _ := strconv.Atoi(readInput(reader))
	if threshold > parts || threshold < 2 {
		fmt.Println("[-] Invalid parameters. Threshold must be >= 2 and <= Total Shares.")
		return
	}

	fmt.Println("\nSelect Cryptographic Cipher for Vault:")
	fmt.Println(" 1) AES-256-GCM       (Hardware Accelerated Standard)")
	fmt.Println(" 2) ChaCha20-Poly1305 (Fast Software Stream Cipher)")
	fmt.Println(" 3) Ascon-128a        (Lightweight IoT Standard)")
	fmt.Print("Choice [1-3]: ")
	aead := "AES-256-GCM"
	switch readInput(reader) {
	case "2":
		aead = "ChaCha20-Poly1305"
	case "3":
		aead = "Ascon-128a"
	}

	fmt.Println("\nSelect Cryptographic Hashing Algorithm:")
	fmt.Println(" 1) SHAKE256       (Standard Keccak XOF)")
	fmt.Println(" 2) SHA3-512       (Maximum FIPS Margin)")
	fmt.Println(" 3) KangarooTwelve (High-Speed Parallel Keccak)")
	fmt.Print("Choice [1-3]: ")
	hash := "SHAKE256"
	switch readInput(reader) {
	case "2":
		hash = "SHA3-512"
	case "3":
		hash = "KangarooTwelve"
	}

	compression := chooseCompression(reader)

	fmt.Println("[*] Generating the vault key and its Feldman VSS shares on Ed25519...")
	out, shares, err := app.LockSharedVault(app.SharedVault{
		InputPath: filePath, AEAD: aead, Hash: hash, Compression: compression,
		Shares: parts, Threshold: threshold,
	})
	if err != nil {
		fmt.Printf("[-] Shared Vault encryption failed: %v\n", err)
		return
	}

	fmt.Printf("\n[+] SHARED VAULT LOCKED! Encrypted file saved to '%s'\n", out)
	fmt.Println(strings.Repeat("=", 89))
	fmt.Printf("   DISTRIBUTE THESE %d SHARES SECURELY. %d ARE REQUIRED TO UNLOCK.\n", parts, threshold)
	fmt.Println(strings.Repeat("=", 89))
	for i, share := range shares {
		fmt.Printf(" Share %d: %s\n", i+1, share)
	}
	fmt.Println(strings.Repeat("=", 89))
}

func handleSharedVaultUnlock(reader *bufio.Reader) {
	fmt.Print("\nEnter path to the locked shared vault (e.g., corporate_passwords.kdbx.pq_shared): ")
	vaultPath := readInput(reader)

	fmt.Print("How many VSS shares are you providing? (Enter the threshold number): ")
	count, _ := strconv.Atoi(readInput(reader))
	if count < 2 {
		fmt.Println("[-] At least 2 shares are required to reconstruct a polynomial.")
		return
	}
	var shares []string
	for i := 0; i < count; i++ {
		fmt.Printf(" Paste Share %d: ", i+1)
		shares = append(shares, strings.TrimSpace(readInput(reader)))
	}

	fmt.Println("[*] Verifying shares against the public commitments and rebuilding the key...")
	out, err := app.UnlockSharedVault(vaultPath, shares)
	if err != nil {
		fmt.Printf("\n[-] CRITICAL: Vault Unlock failed. Nothing was written. Reason: %v\n", err)
		return
	}
	fmt.Printf("\n[+] VAULT OPENED. Mathematical authenticity verified and Key flawlessly reconstructed.\n")
	fmt.Printf("[+] Decrypted database restored to: %s\n", out)
}

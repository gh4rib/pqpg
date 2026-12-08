package main

import (
	"bufio"
	"errors"
	"fmt"
	"strings"

	"github.com/gh4rib/pqpg/internal/app"
	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/gh4rib/pqpg/internal/identity"
)

func handleStatefulDetachedSign(reader *bufio.Reader) {
	fmt.Print("\nEnter path to YOUR private folder (e.g., ./keys_alice/private): ")
	privPath := readInput(reader)
	fmt.Print("Enter Passphrase to unlock your private key: ")
	pass := readSecret(reader)
	defer crypto.Wipe(pass)

	prof, err := app.LoadProfile(privPath)
	if err != nil {
		fmt.Printf("[-] Failed to load your profile: %v\n", err)
		return
	}
	scheme := app.StatefulScheme(prof)
	if scheme == "" {
		fmt.Println("[-] CRITICAL: Your identity does not use a Stateful Hash-Based Signature scheme.")
		fmt.Println("    Please use standard Detached Signing (Option 9) for Lattice/Stateless keys.")
		return
	}
	stateDir, err := app.StateDir()
	if err != nil {
		fmt.Printf("[-] %v\n", err)
		return
	}

	fmt.Print("Enter path to the release artifact to sign (e.g., ubuntu.iso): ")
	filePath := readInput(reader)

	fmt.Printf("\n[*] Identity Profile enforces %s for payload hashing.\n", prof.XOFSuite)
	fmt.Printf("[*] Signing with %s: the advanced key and the anti-rollback canary are\n", scheme)
	fmt.Println("    written to disk (fsync) before the signature is released.")

	res, err := app.SignStateful(privPath, pass, filePath, false)
	if errors.Is(err, identity.ErrCanaryMissing) {
		fmt.Println("\n[!] This key has already signed, but no anti-rollback record exists for it")
		fmt.Printf("    (neither in the key folder nor in %s).\n", stateDir)
		fmt.Println("    If this key folder was restored from a backup, signing now can reuse a")
		fmt.Println("    one-time key and break the signature scheme. Continue ONLY if you are")
		fmt.Println("    certain this is the newest copy of the key.")
		fmt.Print("    Type ACCEPT to record the key's current counter as the baseline: ")
		if readInput(reader) != "ACCEPT" {
			fmt.Println("[-] Aborted. Nothing was signed.")
			return
		}
		res, err = app.SignStateful(privPath, pass, filePath, true)
	}
	var notSaved *app.SignatureNotSavedError
	switch {
	case errors.As(err, &notSaved):
		fmt.Printf("[-] %v\n", err)
		fmt.Println("    The signature is printed below; save it, or it is lost (its index stays used):")
		fmt.Println(res.Signature)
		return
	case err != nil:
		fmt.Printf("\n[-] Stateful signing failed. No signature was released.\n    Reason: %v\n", err)
		return
	}

	fmt.Printf("\n[+] SUCCESS! Artifact signed using %s.\n", res.Scheme)
	fmt.Println("[+] The advanced key and the anti-rollback canary were committed to disk first.")
	fmt.Printf("[+] Signature saved to: %s\n", res.Output)
}

func handleStatefulDetachedVerify(reader *bufio.Reader) {
	fmt.Print("\nEnter path to SENDER'S public folder (e.g., ./keys_bob/public): ")
	signer, err := app.LoadProfile(readInput(reader))
	if err != nil {
		fmt.Printf("[-] Failed to load sender public keys: %v\n", err)
		return
	}
	scheme := app.StatefulScheme(signer)
	if scheme == "" {
		fmt.Println("[-] The sender's identity is not a Stateful Release Engineer profile.")
		fmt.Println("    Please use standard Detached Verification (Option 10).")
		return
	}

	fmt.Print("Enter path to the massive raw file (e.g., ubuntu.iso): ")
	filePath := readInput(reader)
	fmt.Printf("Enter path to the stateful detached signature file (e.g., ubuntu.iso.%s_sig): ", strings.ToLower(scheme))
	sigPath := readInput(reader)

	fmt.Printf("\n[*] Identity Profile enforces %s for payload hashing.\n", signer.XOFSuite)
	fmt.Printf("[*] Streaming raw file into %s verification engine...\n", scheme)
	if err := app.VerifyStateful(signer, filePath, sigPath); err != nil {
		fmt.Printf("\n[-] %v\n", err)
		return
	}
	fmt.Printf("\n[+] %s VERIFICATION SUCCESSFUL. Mathematical identity proven.\n", scheme)
	fmt.Printf("[+] The artifact '%s' is authentic and completely unaltered.\n", filePath)
}

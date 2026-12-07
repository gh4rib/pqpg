package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/gh4rib/pqpg/internal/identity"
	"github.com/gh4rib/pqpg/internal/packet"
)

func handleStatefulDetachedSign(reader *bufio.Reader) {
	fmt.Print("\nEnter path to YOUR private folder (e.g., ./keys_alice/private): ")
	privPath := readInput(reader)

	fmt.Print("Enter Passphrase to unlock your private key: ")
	passphrase := string(readSecret(reader))

	prof, err := identity.LoadProfile(privPath)
	if err != nil {
		fmt.Printf("[-] Failed to load your profile: %v\n", err)
		return
	}
	var ext, algoName string
	switch {
	case strings.HasPrefix(prof.DSASuite, "LMS"):
		ext, algoName = ".lms_sig", "LMS"
	case strings.HasPrefix(prof.DSASuite, "XMSS"):
		ext, algoName = ".xmss_sig", "XMSS"
	default:
		fmt.Println("[-] CRITICAL: Your identity does not use a Stateful Hash-Based Signature scheme.")
		fmt.Println("    Please use standard Detached Signing (Option 9) for Lattice/Stateless keys.")
		return
	}

	stateDir, err := identity.DefaultStateDir()
	if err != nil {
		fmt.Printf("[-] %v\n", err)
		return
	}

	fmt.Print("Enter path to the release artifact to sign (e.g., ubuntu.iso): ")
	filePath := readInput(reader)

	fmt.Printf("\n[*] Identity Profile enforces %s for payload hashing.\n", prof.XOFSuite)
	fmt.Printf("[*] Signing with %s: the advanced key and the anti-rollback canary are\n", algoName)
	fmt.Println("    written to disk (fsync) before the signature is released.")

	opts := packet.StatefulSignOptions{StateDir: stateDir}
	armoredSig, err := signStatefulFile(filePath, privPath, passphrase, opts)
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
		opts.AcceptMissingCanary = true
		armoredSig, err = signStatefulFile(filePath, privPath, passphrase, opts)
	}
	if err != nil {
		fmt.Printf("\n[-] Stateful signing failed. No signature was released.\n    Reason: %v\n", err)
		return
	}

	outboxName := filePath + ext
	if err := os.WriteFile(outboxName, []byte(armoredSig), 0644); err != nil { // #nosec G306 -- a public signature
		fmt.Printf("[-] The key state is saved, but writing %s failed: %v\n", outboxName, err)
		fmt.Println("    The signature is printed below; save it, or it is lost (its index stays used):")
		fmt.Println(armoredSig)
		return
	}

	fmt.Printf("\n[+] SUCCESS! Artifact signed using %s.\n", algoName)
	fmt.Println("[+] The advanced key and the anti-rollback canary were committed to disk first.")
	fmt.Printf("[+] Signature saved to: %s\n", outboxName)
}

// signStatefulFile opens filePath and signs it with packet.SignStatefulDetached.
func signStatefulFile(filePath, privPath, passphrase string, opts packet.StatefulSignOptions) (string, error) {
	in, err := os.Open(filePath) // #nosec G304 -- a file the user chose to sign
	if err != nil {
		return "", fmt.Errorf("open the file to sign: %w", err)
	}
	defer in.Close()
	return packet.SignStatefulDetached(in, privPath, passphrase, opts)
}

func handleStatefulDetachedVerify(reader *bufio.Reader) {
	fmt.Print("\nEnter path to SENDER'S public folder (e.g., ./keys_bob/public): ")
	pubPath := readInput(reader)

	// Verification only requires Public Keys, so it bypasses the Phantom Workspace
	// and executes natively on the SSD.
	senderProf, err := identity.LoadProfile(pubPath)
	if err != nil {
		fmt.Printf("[-] Failed to load sender public keys: %v\n", err)
		return
	}

	// --- DYNAMIC STATEFUL DETECTION ---
	var algoName string
	if strings.HasPrefix(senderProf.DSASuite, "LMS") {
		algoName = "LMS"
	} else if strings.HasPrefix(senderProf.DSASuite, "XMSS") {
		algoName = "XMSS"
	} else {
		fmt.Println("[-] The sender's identity is not a Stateful Release Engineer profile.")
		fmt.Println("    Please use standard Detached Verification (Option 10).")
		return
	}

	fmt.Print("Enter path to the massive raw file (e.g., ubuntu.iso): ")
	filePath := readInput(reader)

	inFile, err := os.Open(filePath)
	if err != nil {
		fmt.Printf("[-] Failed to open raw file: %v\n", err)
		return
	}
	defer inFile.Close()

	fmt.Printf("Enter path to the stateful detached signature file (e.g., ubuntu.iso.%s_sig): ", strings.ToLower(algoName))
	sigPath := readInput(reader)

	sigBytes, err := os.ReadFile(sigPath)
	if err != nil {
		fmt.Printf("[-] Failed to read signature file: %v\n", err)
		return
	}

	// --- UX SYMMETRY: Extract and display the enforced Hash Suite ---
	hashAlgo := senderProf.XOFSuite

	fmt.Printf("\n[*] Identity Profile enforces %s for payload hashing.\n", hashAlgo)
	fmt.Printf("[*] Streaming raw file into %s verification engine...\n", algoName)

	err = packet.VerifyStatefulCleartextStream(inFile, string(sigBytes), senderProf)
	if err != nil {
		fmt.Printf("\n[-] %v\n", err)
		return
	}

	fmt.Printf("\n[+] %s VERIFICATION SUCCESSFUL. Mathematical identity proven.\n", algoName)
	fmt.Printf("[+] The artifact '%s' is authentic and completely unaltered.\n", filePath)
}

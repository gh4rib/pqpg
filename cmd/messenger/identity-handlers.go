package main

import (
	"bufio"
	"crypto/subtle"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/gh4rib/pqpg/internal/identity"
	"github.com/gh4rib/pqpg/internal/phantom"
)

// handleGenerateIdentity creates an identity from a Core engine suite.
func handleGenerateIdentity(reader *bufio.Reader) {
	generateIdentity(reader, crypto.EngineCore)
}

// generateIdentity is the identity flow of both the Core and the OQS menus:
// it asks for the user ID and passphrase, lets the user pick one of the
// engine's suites, and generates the keys in the phantom RAM workspace.
func generateIdentity(reader *bufio.Reader, engine crypto.Engine) {
	fmt.Print("\nEnter Real Name (e.g., Alice Vance): ")
	name := readInput(reader)
	if name == "" {
		return
	}

	fmt.Print("Enter E-mail Address (e.g., alice@example.com): ")
	email := readInput(reader)
	if email == "" || !strings.Contains(email, "@") {
		return
	}

	fmt.Print("Enter Comment/Description (Optional): ")
	comment := readInput(reader)

	fmt.Print("Enter an Identity Protection Passphrase: ")
	pass1 := string(readSecret(reader))
	if len(pass1) < 4 {
		fmt.Println("[-] Passphrase too short. Aborting.")
		return
	}
	fmt.Print("Confirm Identity Protection Passphrase: ")
	pass2 := string(readSecret(reader))
	if subtle.ConstantTimeCompare([]byte(pass1), []byte(pass2)) != 1 {
		fmt.Println("[-] Passphrases do not match. Aborting.")
		return
	}

	suite, ok := chooseSuite(reader, engine)
	if !ok {
		return
	}
	kem, dsa, aead, xof := suite.Names()
	sig, _ := crypto.PubKeyByID(suite.Signature)

	if sig.Stateful {
		fmt.Println("\n=====================================================================")
		fmt.Println("                    STATEFUL SIGNATURE IDENTITY                      ")
		fmt.Println("=====================================================================")
		fmt.Println(" This identity signs with a stateful hash-based scheme (LMS or XMSS).")
		fmt.Println(" Its security rests on the hash function alone, and every signature")
		fmt.Println(" uses up one of a fixed number of one-time keys.")
		fmt.Println("\n [!] LIMITATIONS:")
		fmt.Println("  - You cannot send encrypted files (Option 3): they need a stateless signature.")
		fmt.Println("  - You can still receive and decrypt files sent to you (Option 4).")
		fmt.Println("  - You can issue release signatures (stateful signing menu).")
		fmt.Println("=====================================================================")

		fmt.Print("Do you understand these limitations and wish to proceed? (y/n): ")
		proceed := strings.ToLower(strings.TrimSpace(readInput(reader)))
		if proceed != "y" && proceed != "yes" {
			fmt.Println("[-] Identity generation aborted.")
			return
		}
	}

	// =========================================================================
	// THE PHANTOM PIPELINE INITIATION (Key Generation)
	// =========================================================================
	fmt.Println("\n[*] Creating the RAM workspace on /dev/shm...")
	workspace, err := phantom.NewWorkspace()
	if err != nil {
		fmt.Printf("[-] Phantom workspace initialization failed: %v\n", err)
		return
	}
	defer workspace.Destroy()

	fmt.Println("[*] Generating keys in the RAM workspace...")

	// Pass the RAM-disk MountPoint as the directory for identity generation
	err = identity.GenerateIdentity(name, email, comment, kem, dsa, aead, xof, workspace.MountPoint, pass1)
	if err != nil {
		fmt.Printf("[-] Failed to generate identity: %v\n", err)
		return
	}

	// Calculate the directory name created by GenerateIdentity
	safeName := strings.ReplaceAll(name, " ", "_")
	identityDirName := fmt.Sprintf("keys_%s", safeName)

	srcDir := filepath.Join(workspace.MountPoint, identityDirName)
	dstDir := filepath.Join(".", identityDirName)

	fmt.Println("[*] Key generation complete. Saving the encrypted identity to disk...")

	// Safely copy the encrypted vault out of RAM and onto the physical disk
	err = copyDirToSSD(srcDir, dstDir)
	if err != nil {
		fmt.Printf("[-] Failed to save encrypted identity to SSD: %v\n", err)
		return
	}

	pubDir := filepath.Join(dstDir, "public")
	prof, err := identity.LoadProfile(pubDir)
	if err == nil {
		fmt.Println("\n[+] Identity created; the private key is encrypted with your passphrase.")
		fmt.Printf("    User ID:     %s\n", prof.UserID())
		fmt.Printf("    Suite:       %d (%s)\n", suite.ID, suite.Name())
		fmt.Printf("    Fingerprint: %s\n", prof.Fingerprint)
		fmt.Printf("    -> Encrypted key block: ./keys_%s/private/private_key.asc (PROTECTED)\n", safeName)
		fmt.Println("[+] RAM workspace removed.")
	}
}

func handleViewKeyrings() {
	fmt.Println("\n[*] Scanning current directory for local keyrings...")

	files, err := os.ReadDir(".")
	if err != nil {
		fmt.Printf("[-] Failed to read directory: %v\n", err)
		return
	}

	found := false
	for _, f := range files {
		if f.IsDir() && strings.HasPrefix(f.Name(), "keys_") {
			// Profile reads are exclusively public metadata. No Phantom isolation required.
			pubDir := filepath.Join(f.Name(), "public")
			prof, err := identity.LoadProfile(pubDir)
			if err == nil {
				found = true
				fmt.Println(strings.Repeat("-", 75))
				fmt.Printf("User ID:     %s\n", prof.UserID())
				fmt.Printf("Fingerprint: %s\n", prof.Fingerprint)
				fmt.Printf("Algorithms:  KEM: %s | DSA: %s\n", prof.KEMSuite, prof.DSASuite)
				fmt.Printf("             AEAD: %s | XOF: %s\n", prof.AEADSuite, prof.XOFSuite)
				if suite, ok := crypto.SuiteFor(prof.KEMSuite, prof.DSASuite, prof.AEADSuite, prof.XOFSuite); ok {
					fmt.Printf("Suite:       %d (%s engine)\n", suite.ID, suite.Engine)
				} else {
					fmt.Println("Suite:       none (a combination outside the suite table)")
				}
				fmt.Printf("Local Path:  ./%s\n", f.Name())
			}
		}
	}

	if found {
		fmt.Println(strings.Repeat("-", 75))
	} else {
		fmt.Println("[-] No local keyrings found in the current directory.")
	}
}

// copyDirToSSD performs a recursive, cross-device safe copy from the tmpfs RAM disk to the SSD.
func copyDirToSSD(src string, dst string) error {
	return filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		relPath, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		destPath := filepath.Join(dst, relPath)

		if info.IsDir() {
			return os.MkdirAll(destPath, info.Mode())
		}

		sourceFile, err := os.Open(path)
		if err != nil {
			return err
		}
		defer sourceFile.Close()

		destFile, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode())
		if err != nil {
			return err
		}
		defer destFile.Close()

		_, err = io.Copy(destFile, sourceFile)
		return err
	})
}

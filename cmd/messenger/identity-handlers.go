package main

import (
	"bufio"
	"crypto/subtle"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gh4rib/pqpg/internal/app"
	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/gh4rib/pqpg/internal/identity"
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
	dir, err := app.IdentityDir(name)
	if err == nil {
		err = app.CheckNewKeyDir(dir)
	}
	if err != nil {
		fmt.Printf("[-] %v. PQPG never overwrites keys.\n", err)
		return
	}

	fmt.Print("Enter E-mail Address (e.g., alice@example.com): ")
	email := readInput(reader)
	if email == "" || !strings.Contains(email, "@") {
		return
	}

	fmt.Print("Enter Comment/Description (Optional): ")
	comment := readInput(reader)
	if err := app.CheckUserID(name, comment, email); err != nil {
		fmt.Printf("[-] %v\n", err)
		return
	}
	fmt.Print("Key lifetime [Enter for 3y; e.g. 1y, 18m, 90d, or 0 for never]: ")
	lifetime, err := parseLifetime(readInput(reader))
	if err != nil {
		fmt.Printf("[-] %v\n", err)
		return
	}

	fmt.Print("Enter an Identity Protection Passphrase: ")
	pass1 := readSecret(reader)
	defer crypto.Wipe(pass1)
	if len(pass1) < 4 {
		fmt.Println("[-] Passphrase too short. Aborting.")
		return
	}
	fmt.Print("Confirm Identity Protection Passphrase: ")
	pass2 := readSecret(reader)
	defer crypto.Wipe(pass2)
	if subtle.ConstantTimeCompare(pass1, pass2) != 1 {
		fmt.Println("[-] Passphrases do not match. Aborting.")
		return
	}

	suite, ok := chooseSuite(reader, engine)
	if !ok {
		return
	}
	sig, _ := crypto.PubKeyByID(suite.Signature)

	if sig.Stateful {
		fmt.Println("\n=====================================================================")
		fmt.Println("                    STATEFUL SIGNATURE IDENTITY                      ")
		fmt.Println("=====================================================================")
		fmt.Println(" This identity signs with a stateful hash-based scheme (LMS or XMSS).")
		fmt.Println(" Its security rests on the hash function alone, and every signature")
		fmt.Println(" uses up one of a fixed number of one-time keys.")
		fmt.Println("\n [!] LIMITATIONS:")
		fmt.Printf("  - You cannot send encrypted files (option %s): they need a stateless signature.\n", optSend)
		fmt.Printf("  - You can still receive and decrypt files sent to you (option %s).\n", optReceive)
		fmt.Println("  - You can issue release signatures (stateful signing menu).")
		if n := slowSuiteNote(sig.Name); n != "" {
			fmt.Printf("  - SLOW: %s (estimated on an 8-core desktop).\n", n)
			fmt.Println("    Nothing is printed while it works; a smaller tree (e.g. LMS_H10) is quick.")
		}
		fmt.Println("=====================================================================")

		fmt.Print("Do you understand these limitations and wish to proceed? (y/n): ")
		proceed := strings.ToLower(strings.TrimSpace(readInput(reader)))
		if proceed != "y" && proceed != "yes" {
			fmt.Println("[-] Identity generation aborted.")
			return
		}
	}

	fmt.Println("\n[*] Generating keys in a RAM workspace...")
	prof, dst, err := app.GenerateIdentity(app.NewIdentity{
		Name: name, Email: email, Comment: comment, Passphrase: pass1, Suite: suite, Lifetime: lifetime,
	})
	if err != nil {
		fmt.Printf("[-] Failed to generate identity: %v\n", err)
		return
	}
	fmt.Println("\n[+] Identity created; the private key is encrypted with your passphrase.")
	fmt.Printf("    User ID:     %s\n", prof.UserID())
	fmt.Printf("    Suite:       %d (%s)\n", suite.ID, suite.Name())
	fmt.Printf("    Fingerprint: %s\n", prof.Fingerprint)
	if prof.Info.Expires.IsZero() {
		fmt.Println("    Expires:     never")
	} else {
		fmt.Printf("    Expires:     %s\n", prof.Info.Expires.Local().Format(time.DateOnly))
	}
	fmt.Printf("    -> Public key to share: %s\n", filepath.Join(dst, "public", identity.PublicKeyFile))
	fmt.Printf("    -> Encrypted key block: %s (PROTECTED)\n", filepath.Join(dst, "private", identity.PrivateKeyFile))
	fmt.Printf("    -> Revocation certificate: %s\n", filepath.Join(dst, "private", identity.RevocationFile))
	fmt.Println("[!] Keep a copy of the revocation certificate somewhere safe and separate: it revokes")
	fmt.Println("    the key even if the private key or its passphrase is lost, and anyone who has it")
	fmt.Printf("    can revoke your key (option %s).\n", optApplyRevocation)
	fmt.Println("[+] RAM workspace removed.")
}

func handleViewKeyrings() {
	fmt.Println("\n[*] Scanning current directory for local keyrings...")
	ids, err := app.ListIdentities(".")
	if err != nil {
		fmt.Printf("[-] Failed to read directory: %v\n", err)
		return
	}
	warnRetired(os.Stdout, ".")
	if len(ids) == 0 {
		fmt.Println("[-] No local keyrings found in the current directory.")
		return
	}
	for _, id := range ids {
		fmt.Println(strings.Repeat("-", 75))
		printProfile(os.Stdout, id.Profile)
		if id.InSuite {
			fmt.Printf("Suite:       %d (%s engine)\n", id.Suite.ID, id.Suite.Engine)
		} else {
			fmt.Println("Suite:       none (a combination outside the suite table)")
		}
		fmt.Printf("Local Path:  ./%s\n", filepath.Base(id.Dir))
	}
	fmt.Println(strings.Repeat("-", 75))
}

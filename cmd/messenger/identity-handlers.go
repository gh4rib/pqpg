package main

import (
	"bufio"
	"crypto/subtle"
	"errors"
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
	var name, email, comment string
	var lifetime time.Duration
	cancelled := errors.New("cancelled")
	if !askValid(reader, "\nEnter Real Name (e.g., Alice Vance): ", func(in string) error {
		if in == "" {
			return cancelled
		}
		dir, err := app.IdentityDir(in)
		if err == nil {
			err = app.CheckNewKeyDir(dir)
		}
		if err != nil {
			return fmt.Errorf("%w. PQPG never overwrites keys", err)
		}
		name = in
		return nil
	}) {
		return
	}
	if !askValid(reader, "Enter E-mail Address (e.g., alice@example.com): ", func(in string) error {
		if in == "" {
			return cancelled
		}
		if !strings.Contains(in, "@") {
			return fmt.Errorf("%q is not an e-mail address", in)
		}
		email = in
		return nil
	}) {
		return
	}
	fmt.Print("Enter Comment/Description (Optional): ")
	comment = readInput(reader)
	if err := app.CheckUserID(name, comment, email); err != nil {
		fmt.Printf("[-] %v\n", err)
		return
	}
	if !askValid(reader, "Key lifetime [Enter for 3y; e.g. 1y, 18m, 90d, or 0 for never]: ", func(in string) (err error) {
		lifetime, err = parseLifetime(in)
		return err
	}) {
		return
	}
	pass1, ok := newIdentityPassphrase(reader)
	if !ok {
		return
	}
	defer crypto.Wipe(pass1)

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
	fmt.Printf("    Suite:       %s\n", suiteLabel(suite))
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

// newIdentityPassphrase asks for a new identity's passphrase twice, again
// after a mistake at a terminal.
func newIdentityPassphrase(reader *bufio.Reader) (pass []byte, ok bool) {
	for {
		fmt.Print("Enter an Identity Protection Passphrase: ")
		pass = readSecret(reader)
		empty := len(pass) == 0
		if len(pass) < 4 {
			fmt.Println("[-] Passphrase too short: use at least 4 characters.")
		} else {
			fmt.Print("Confirm Identity Protection Passphrase: ")
			again := readSecret(reader)
			same := subtle.ConstantTimeCompare(pass, again) == 1
			crypto.Wipe(again)
			if same {
				return pass, true
			}
			fmt.Println("[-] Passphrases do not match.")
		}
		crypto.Wipe(pass)
		if !interactive() || empty {
			fmt.Println("[-] Cancelled.")
			return nil, false
		}
		fmt.Println("    Try again, or press Enter to cancel.")
	}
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
		if id.Suite.IsCustom() {
			fmt.Printf("Suite:       custom (%s engine)\n", id.Suite.Engine)
		} else {
			fmt.Printf("Suite:       %d (%s engine)\n", id.Suite.ID, id.Suite.Engine)
		}
		fmt.Printf("Local Path:  ./%s\n", filepath.Base(id.Dir))
	}
	fmt.Println(strings.Repeat("-", 75))
}

package main

import (
	"bufio"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/gh4rib/pqpg/internal/app"
	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/gh4rib/pqpg/internal/identity"
	"github.com/gh4rib/pqpg/internal/pqkey"
)

// identityStatus describes whether a key can be used for new messages now: "",
// or why not (revoked, with its reasons, or expired).
func identityStatus(p *identity.Profile, now time.Time) string {
	if p.Info.RevokedNow() {
		r := p.Info.Revocations[len(p.Info.Revocations)-1]
		return "revoked: " + r.Reason.String()
	}
	if p.Info.Expired(now) {
		return "expired " + p.Info.Expires.Local().Format(time.DateOnly)
	}
	return ""
}

// printProfile writes the user ID, fingerprint, algorithms, validity and
// revocations of a key.
func printProfile(w io.Writer, p *identity.Profile) {
	fmt.Fprintf(w, "User ID:     %s\n", p.UserID())
	fmt.Fprintf(w, "Fingerprint: %s\n", p.Fingerprint)
	fmt.Fprintf(w, "Algorithms:  KEM: %s | DSA: %s\n", p.KEMSuite, p.DSASuite)
	fmt.Fprintf(w, "             AEAD: %s | XOF: %s\n", p.AEADSuite, p.XOFSuite)
	fmt.Fprintf(w, "Created:     %s\n", p.Info.Created.Local().Format(time.DateTime))
	if p.Info.Expires.IsZero() {
		fmt.Fprintln(w, "Expires:     never")
	} else {
		fmt.Fprintf(w, "Expires:     %s\n", p.Info.Expires.Local().Format(time.DateTime))
	}
	status := identityStatus(p, time.Now())
	if status == "" {
		status = "valid"
	}
	fmt.Fprintf(w, "Status:      %s\n", status)
	for _, r := range p.Info.Revocations {
		kind := "hard: all its signatures are void"
		if r.Reason.Soft() {
			kind = "soft: signatures made before it stay valid"
		}
		fmt.Fprintf(w, "  revoked %s, %s (%s)\n", r.Created.Local().Format(time.DateTime), r.Reason, kind)
		if r.Text != "" {
			fmt.Fprintf(w, "    %q\n", r.Text)
		}
	}
}

// handleInspectKey shows a public key: a local identity, a contact's
// public folder or a key file.
func handleInspectKey(reader *bufio.Reader) {
	fmt.Println("\nKey to inspect (a local identity, a contact's public folder or a key file):")
	dir, ok := pickKeyFolder(reader, useAny, "public", "the")
	if !ok {
		return
	}
	p, err := app.InspectKey(dir)
	if err != nil {
		fmt.Printf("[-] %v\n", err)
		return
	}
	fmt.Println()
	printProfile(os.Stdout, p)
	fmt.Println("[*] Compare the fingerprint with its owner (in person or over a channel you trust) before you rely on the key.")
}

// handleSetExpiry gives a local identity a new expiry.
func handleSetExpiry(reader *bufio.Reader) {
	fmt.Println("\nIdentity whose expiry to change (its private key signs the change):")
	priv, ok := pickKeyFolder(reader, useAny, "private", "YOUR")
	if !ok {
		return
	}
	dir := filepath.Dir(filepath.Clean(priv))
	if filepath.Base(filepath.Clean(priv)) != "private" {
		fmt.Println("[-] Choose an identity's private folder (keys_<name>/private).")
		return
	}
	fmt.Print("Valid for, from now [Enter for 3y; e.g. 1y, 18m, 90d, or 0 for never]: ")
	lifetime, err := parseLifetime(readInput(reader))
	if err != nil {
		fmt.Printf("[-] %v\n", err)
		return
	}
	fmt.Print("Enter the passphrase of your private key: ")
	pass := readSecret(reader)
	defer crypto.Wipe(pass)

	warnSlowSigningKey(os.Stdout, priv)
	u, expires, err := app.SetIdentityExpiry(dir, pass, lifetime, false)
	if errors.Is(err, identity.ErrCanaryMissing) {
		fmt.Println("\n[!] This stateful key has already signed, but no anti-rollback record exists for it.")
		fmt.Println("    Changing the expiry signs once more. Continue ONLY if this is the newest copy of the key.")
		fmt.Print("    Type ACCEPT to record the key's current counter as the baseline: ")
		if readInput(reader) != "ACCEPT" {
			fmt.Println("[-] Aborted. Nothing was signed.")
			return
		}
		u, expires, err = app.SetIdentityExpiry(dir, pass, lifetime, true)
	}
	printUpdate(u)
	if err != nil {
		fmt.Printf("[-] Changing the expiry failed: %v\n", err)
		return
	}
	fmt.Printf("[+] The identity now %s. Give the updated public key (public/public_key.asc) to your contacts.\n", expiryText(expires))
}

// handleChangePassphrase gives a local identity a new passphrase.
func handleChangePassphrase(reader *bufio.Reader) {
	fmt.Println("\nIdentity whose passphrase to change:")
	priv, ok := pickKeyFolder(reader, useAny, "private", "YOUR")
	if !ok {
		return
	}
	fmt.Print("Enter the current passphrase: ")
	old := readSecret(reader)
	defer crypto.Wipe(old)
	fmt.Print("Enter the new passphrase: ")
	pass := readSecret(reader)
	defer crypto.Wipe(pass)
	fmt.Print("Confirm the new passphrase: ")
	again := readSecret(reader)
	defer crypto.Wipe(again)
	if subtle.ConstantTimeCompare(pass, again) != 1 {
		fmt.Println("[-] The new passphrases do not match. Nothing was changed.")
		return
	}
	if err := app.ChangePassphrase(priv, old, pass); err != nil {
		fmt.Printf("[-] Changing the passphrase failed: %v\n", err)
		return
	}
	fmt.Printf("[+] Done: %s.\n", passphraseChanged)
}

// revocationReasons are offered in this order when revoking.
var revocationReasons = []pqkey.RevocationReason{pqkey.ReasonCompromised, pqkey.ReasonSuperseded, pqkey.ReasonRetired, pqkey.ReasonNone}

// handleRevokeIdentity revokes a local identity with its private key.
func handleRevokeIdentity(reader *bufio.Reader) {
	fmt.Println("\nIdentity to revoke (its private key signs the revocation):")
	priv, ok := pickKeyFolder(reader, useAny, "private", "YOUR")
	if !ok {
		return
	}
	dir := filepath.Dir(filepath.Clean(priv))
	if filepath.Base(filepath.Clean(priv)) != "private" {
		fmt.Println("[-] Choose an identity's private folder (keys_<name>/private).")
		return
	}
	fmt.Println("\nReason:")
	for i, r := range revocationReasons {
		kind := "hard: every signature of the key becomes invalid"
		if r.Soft() {
			kind = "soft: signatures made before now stay valid"
		}
		fmt.Printf(" %d) %s (%s)\n", i+1, r, kind)
	}
	fmt.Printf("Choice [1-%d]: ", len(revocationReasons))
	n, err := strconv.Atoi(readInput(reader))
	if err != nil || n < 1 || n > len(revocationReasons) {
		fmt.Println("[-] Invalid selection.")
		return
	}
	reason := revocationReasons[n-1]
	fmt.Print("Short explanation (optional, published with the revocation): ")
	text := readInput(reader)
	fmt.Println("\n[!] A revocation cannot be undone: others will refuse this key for new messages for good.")
	fmt.Print("Type REVOKE to revoke the key: ")
	if readInput(reader) != "REVOKE" {
		fmt.Println("[-] Cancelled.")
		return
	}
	fmt.Print("Enter the passphrase of your private key: ")
	pass := readSecret(reader)
	defer crypto.Wipe(pass)

	warnSlowSigningKey(os.Stdout, priv)
	u, err := app.RevokeIdentity(dir, pass, reason, text, false)
	if errors.Is(err, identity.ErrCanaryMissing) {
		fmt.Println("\n[!] This stateful key has already signed, but no anti-rollback record exists for it.")
		fmt.Println("    Revoking signs once more. Continue ONLY if this is the newest copy of the key.")
		fmt.Print("    Type ACCEPT to record the key's current counter as the baseline: ")
		if readInput(reader) != "ACCEPT" {
			fmt.Println("[-] Aborted. Nothing was signed.")
			return
		}
		u, err = app.RevokeIdentity(dir, pass, reason, text, true)
	}
	printUpdate(u)
	if err != nil {
		fmt.Printf("[-] Revocation failed: %v\n", err)
		return
	}
	fmt.Println("[+] Identity revoked. Give the updated public key to your contacts so they stop using it:")
	fmt.Printf("    %s\n", filepath.Join(dir, "public", identity.PublicKeyFile))
}

// handleApplyRevocation applies a revocation certificate to a local
// identity, a contact's public folder or a key file.
func handleApplyRevocation(reader *bufio.Reader) {
	ids, _ := app.ListIdentities(".")
	target := ""
	if len(ids) > 0 {
		printKeyList(os.Stdout, ids, useAny, false)
		fmt.Printf("Key the revocation is for [1-%d, or the path to a key file or folder]: ", len(ids))
		in := readInput(reader)
		if n, err := strconv.Atoi(in); err == nil {
			if n < 1 || n > len(ids) {
				fmt.Println("[-] Invalid selection.")
				return
			}
			target = ids[n-1].Dir // both copies of a local identity
		} else {
			target = in
		}
	} else {
		fmt.Print("\nPath to the key the revocation is for (a key file or folder): ")
		target = readInput(reader)
	}
	fmt.Print("Path to the revocation certificate: ")
	u, p, err := app.ApplyRevocation(target, readInput(reader))
	printUpdate(u)
	if err != nil {
		fmt.Printf("[-] %v\n", err)
		return
	}
	fmt.Printf("[+] %s is now revoked. Only revocations made by the key itself are accepted.\n", p.UserID())
	fmt.Printf("    To update a contact in your address book, import the revoked key again (option %s).\n", optImportContact)
}

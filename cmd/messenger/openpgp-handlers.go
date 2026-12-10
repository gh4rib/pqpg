package main

import (
	"bufio"
	"crypto/subtle"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/gh4rib/pqpg/internal/app"
	"github.com/gh4rib/pqpg/internal/crypto"
	openpgp_pqc "github.com/gh4rib/pqpg/internal/openpgp-pqc"
)

// minMessagePassword is the shortest password PQPG accepts for encrypting a
// message. Argon2 slows guessing, but a password protects the message only
// as much as it is hard to guess.
const minMessagePassword = 8

// readMessagePassword asks twice for a password to encrypt a message.
func readMessagePassword(reader *bufio.Reader) ([]byte, bool) {
	fmt.Printf("Enter the message password (at least %d characters): ", minMessagePassword)
	pw := readSecret(reader)
	fmt.Print("Confirm the password: ")
	confirm := readSecret(reader)
	defer crypto.Wipe(confirm)
	if subtle.ConstantTimeCompare(pw, confirm) != 1 {
		crypto.Wipe(pw)
		fmt.Println("[-] Passwords do not match.")
		return nil, false
	}
	if len(pw) < minMessagePassword {
		crypto.Wipe(pw)
		fmt.Println("[-] Password too short.")
		return nil, false
	}
	return pw, true
}

// printUpdate reports replaced key files and their backups.
func printUpdate(u app.KeyUpdate) {
	for i, p := range u.Updated {
		fmt.Printf("[+] Updated %s (previous version kept as %s)\n", p, u.Backups[i])
	}
}

func handlePGPGenerateKey(reader *bufio.Reader, engine *openpgp_pqc.OpenPGPEngine) {
	fmt.Print("\nEnter your name: ")
	name := readInput(reader)
	if err := app.CheckNewKeyDir(app.PGPKeyDir(name)); err != nil {
		fmt.Printf("[-] %v. Move it away or use another name; PQPG never overwrites keys.\n", err)
		return
	}
	fmt.Print("Enter your email: ")
	email := readInput(reader)

	fmt.Println("\nAlgorithms:")
	fmt.Println(" 1) ML-DSA-65+Ed25519 with ML-KEM-768+X25519   (NIST category 3)")
	fmt.Println(" 2) ML-DSA-87+Ed448 with ML-KEM-1024+X448      (NIST category 5)")
	fmt.Print("Choice [1-2]: ")
	var high bool
	switch readInput(reader) {
	case "1":
	case "2":
		high = true
	default:
		fmt.Println("[-] Invalid selection.")
		return
	}
	fmt.Print("Key lifetime [Enter for 3y; e.g. 1y, 18m, 90d, or 0 for never]: ")
	lifetime, err := parseLifetime(readInput(reader))
	if err != nil {
		fmt.Printf("[-] %v\n", err)
		return
	}

	pass, ok := readNewPassphrase(reader, "the private key")
	if !ok {
		return
	}
	defer crypto.Wipe(pass)

	fmt.Println("\n[*] Generating a post-quantum OpenPGP v6 key...")
	kp, err := app.GeneratePGPKey(engine, app.NewPGPKey{Name: name, Email: email, Passphrase: pass, High: high, Lifetime: lifetime})
	if err != nil {
		fmt.Printf("[-] %v\n", err)
		return
	}
	fmt.Print("[+] Key generated:")
	printKeyInfo(os.Stdout, kp.Info)
	fmt.Printf("[+] Saved:\n  - %s (share this)\n  - %s (keep secret)\n  - %s (revocation certificate)\n", kp.PublicPath, kp.PrivatePath, kp.RevocationPath)
	fmt.Println("[!] Keep a copy of the revocation certificate somewhere safe and separate: it revokes")
	fmt.Println("    the key even if the private key or its passphrase is lost, and anyone who has it")
	fmt.Println("    can revoke your key.")
}

func handlePGPInspect(reader *bufio.Reader, _ *openpgp_pqc.OpenPGPEngine) {
	path, ok := pickPGPKey(reader, pgpAnyKey, "\nKey to inspect")
	if !ok {
		return
	}
	info, err := app.PGPInspect(path, ".")
	if err != nil {
		fmt.Printf("[-] %v\n", err)
		return
	}
	fmt.Printf("[*] %s:", path)
	printKeyInfo(os.Stdout, info)
	fmt.Println("[*] Certifications are checked against the keys in the *_openpgp_keys folders here.")
}

func handlePGPCertify(reader *bufio.Reader, engine *openpgp_pqc.OpenPGPEngine) {
	target, ok := pickPGPKey(reader, pgpRecipient, "\nPublic key to certify")
	if !ok {
		return
	}
	info, err := app.PGPInspect(target, ".")
	if err != nil {
		fmt.Printf("[-] %v\n", err)
		return
	}
	printKeyInfo(os.Stdout, info)
	fmt.Println("\n[!] Certify a key only after checking this fingerprint with its owner, in person or")
	fmt.Println("    over a channel you trust. Others may rely on your certification.")
	fmt.Print("Is the fingerprint confirmed by the owner? Type yes to continue: ")
	if readInput(reader) != "yes" {
		fmt.Println("[-] Cancelled.")
		return
	}
	userID := ""
	if len(info.UserIDs) > 1 {
		for i, id := range info.UserIDs {
			fmt.Printf(" %d) %s\n", i+1, printable(id.ID))
		}
		fmt.Printf("User ID to certify [1-%d, Enter for all]: ", len(info.UserIDs))
		if in := readInput(reader); in != "" {
			n, err := strconv.Atoi(in)
			if err != nil || n < 1 || n > len(info.UserIDs) {
				fmt.Println("[-] Invalid selection.")
				return
			}
			userID = info.UserIDs[n-1].ID
		}
	}
	signer, ok := pickPGPKey(reader, pgpSign, "Certify with YOUR key")
	if !ok {
		return
	}
	fmt.Print("Enter the passphrase of your private key: ")
	pass := readSecret(reader)
	defer crypto.Wipe(pass)
	u, err := app.PGPCertify(engine, target, userID, signer, pass)
	if err != nil {
		fmt.Printf("[-] Certification failed: %v\n", err)
		return
	}
	printUpdate(u)
	fmt.Println("[+] Certified. Give the updated public key back to its owner or publish it.")
}

func handlePGPRevoke(reader *bufio.Reader, engine *openpgp_pqc.OpenPGPEngine) {
	priv, ok := pickPGPKey(reader, pgpRevoke, "\nYOUR key to revoke")
	if !ok {
		return
	}
	if filepath.Base(priv) != app.PGPPrivateFile {
		fmt.Printf("[-] Choose a key folder (one holding %s and %s).\n", app.PGPPrivateFile, app.PGPPublicFile)
		return
	}
	dir := filepath.Dir(priv)
	fmt.Println("\nReason:")
	reasons := []openpgp_pqc.RevocationReason{openpgp_pqc.ReasonCompromised, openpgp_pqc.ReasonSuperseded, openpgp_pqc.ReasonRetired, openpgp_pqc.ReasonNone}
	for i, r := range reasons {
		fmt.Printf(" %d) %s\n", i+1, openpgp_pqc.ReasonText(r))
	}
	fmt.Printf("Choice [1-%d]: ", len(reasons))
	n, err := strconv.Atoi(readInput(reader))
	if err != nil || n < 1 || n > len(reasons) {
		fmt.Println("[-] Invalid selection.")
		return
	}
	fmt.Print("Short explanation (optional, published with the revocation): ")
	text := readInput(reader)
	fmt.Println("\n[!] A revocation cannot be undone: others will refuse this key for good.")
	fmt.Print("Type REVOKE to revoke the key: ")
	if readInput(reader) != "REVOKE" {
		fmt.Println("[-] Cancelled.")
		return
	}
	fmt.Print("Enter the passphrase of your private key: ")
	pass := readSecret(reader)
	defer crypto.Wipe(pass)
	u, err := app.PGPRevoke(engine, dir, pass, reasons[n-1], text)
	printUpdate(u)
	if err != nil {
		fmt.Printf("[-] Revocation failed: %v\n", err)
		return
	}
	fmt.Println("[+] Key revoked. Publish the updated public key so others stop using it.")
}

func handlePGPSetExpiry(reader *bufio.Reader, engine *openpgp_pqc.OpenPGPEngine) {
	priv, ok := pickPGPKey(reader, pgpRevoke, "\nYOUR key")
	if !ok {
		return
	}
	if filepath.Base(priv) != app.PGPPrivateFile {
		fmt.Printf("[-] Choose a key folder (one holding %s and %s).\n", app.PGPPrivateFile, app.PGPPublicFile)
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
	u, expires, err := app.PGPSetExpiry(engine, filepath.Dir(priv), pass, lifetime)
	printUpdate(u)
	if err != nil {
		fmt.Printf("[-] Changing the expiry failed: %v\n", err)
		return
	}
	fmt.Printf("[+] The key now %s. Publish the updated public key so others see it.\n", expiryText(expires))
}

// expiryText says when a key expires.
func expiryText(t time.Time) string {
	if t.IsZero() {
		return "never expires"
	}
	return "expires " + t.Local().Format("2006-01-02 15:04 MST")
}

func handlePGPApplyRevocation(reader *bufio.Reader, _ *openpgp_pqc.OpenPGPEngine) {
	keys, ok := pickPGPKeys(reader, pgpAnyKey, "\nKey the revocation is for", false)
	if !ok || len(keys) == 0 {
		return
	}
	target := keys[0]
	// In a key folder holding the private key too, both files are revoked.
	if filepath.Base(target) == app.PGPPublicFile {
		if _, err := os.Stat(filepath.Join(filepath.Dir(target), app.PGPPrivateFile)); err == nil {
			target = filepath.Dir(target)
		}
	}
	fmt.Print("Path to the revocation certificate: ")
	u, err := app.PGPApplyRevocation(target, readInput(reader))
	printUpdate(u)
	if err != nil {
		fmt.Printf("[-] %v\n", err)
		return
	}
	fmt.Println("[+] The key is now revoked. Only revocations made by the key itself are accepted.")
}

func handlePGPEncryptSign(reader *bufio.Reader, engine *openpgp_pqc.OpenPGPEngine) {
	req := app.PGPEncryptRequest{}
	recipients, ok := pickPGPKeys(reader, pgpRecipient, "\nRecipients (several: 1 3 or 1,3; Enter for none)", true)
	if !ok {
		return
	}
	req.RecipientFiles = recipients
	fmt.Print("Also encrypt with a password (anyone who knows it can decrypt)? (y/N): ")
	if strings.ToLower(readInput(reader)) == "y" {
		pw, ok := readMessagePassword(reader)
		if !ok {
			return
		}
		defer crypto.Wipe(pw)
		req.Password = pw
	}
	if len(req.RecipientFiles) == 0 && req.Password == nil {
		fmt.Println("[-] Choose at least one recipient or a password.")
		return
	}

	prompt := "Sign as YOUR key"
	if len(req.RecipientFiles) == 0 {
		prompt += " (Enter to leave a password message unsigned)"
	}
	signers, ok := pickPGPKeys(reader, pgpSign, prompt, false)
	if !ok {
		return
	}
	if len(signers) == 0 && len(req.RecipientFiles) > 0 {
		fmt.Println("[-] Messages to keys are always signed, so the recipients can check who sent them.")
		return
	}
	if len(signers) == 1 {
		req.SignerPrivPath = signers[0]
		fmt.Print("Enter the passphrase of your private key: ")
		req.Passphrase = readSecret(reader)
		defer crypto.Wipe(req.Passphrase)
		fmt.Print("Also encrypt to yourself, so you can read it later? (Y/n): ")
		req.EncryptToSelf = strings.ToLower(readInput(reader)) != "n"
	}

	fmt.Print("Enter path to the file to encrypt: ")
	req.Path = readInput(reader)
	fmt.Println("[*] Encrypting...")
	outPath, err := app.PGPEncrypt(engine, req)
	if err != nil {
		fmt.Printf("[-] Failed: %v\n", err)
		return
	}
	fmt.Printf("[+] Encrypted file saved to: %s\n", outPath)
}

func handlePGPDecryptVerify(reader *bufio.Reader, engine *openpgp_pqc.OpenPGPEngine) {
	req := app.PGPDecryptRequest{}
	fmt.Println("\nDecrypt with:")
	fmt.Println(" 1) your private key")
	fmt.Println(" 2) a password")
	fmt.Print("Choice [1-2]: ")
	switch readInput(reader) {
	case "1":
		priv, ok := pickPGPKey(reader, pgpDecrypt, "YOUR key")
		if !ok {
			return
		}
		req.PrivatePath = priv
		fmt.Print("Enter the passphrase of your private key: ")
		req.Passphrase = readSecret(reader)
		defer crypto.Wipe(req.Passphrase)
	case "2":
		fmt.Print("Enter the message password: ")
		req.Password = readSecret(reader)
		defer crypto.Wipe(req.Password)
	default:
		fmt.Println("[-] Invalid selection.")
		return
	}

	prompt := "Sender's public key (several allowed)"
	if req.Password != nil {
		prompt += ", or Enter if the message is unsigned"
	}
	senders, ok := pickPGPKeys(reader, pgpSender, prompt, true)
	if !ok {
		return
	}
	req.SenderFiles = senders
	if len(senders) == 0 {
		if req.Password == nil {
			fmt.Println("[-] A sender key is required: PQPG releases nothing whose signature it cannot check.")
			return
		}
		fmt.Println("\n[!] Without a sender key, PQPG cannot tell who wrote the message: the password only")
		fmt.Println("    proves it was made by someone who knows the password.")
		fmt.Print("Type UNSIGNED to open it without checking a signature: ")
		if readInput(reader) != "UNSIGNED" {
			fmt.Println("[-] Cancelled.")
			return
		}
		req.AllowUnsigned = true
	}
	for _, s := range senders {
		if fp, algs, err := app.PGPKeyInfo(mustReadKey(s)); err == nil {
			fmt.Printf("[*] Sender key %s (%s)\n", fp, algs)
		}
	}

	fmt.Print("Enter path to the encrypted file (.pgp): ")
	req.Path = readInput(reader)
	fmt.Println("[*] Decrypting and verifying...")
	outPath, err := app.PGPDecrypt(engine, req)
	if err != nil {
		fmt.Printf("[-] Failed: %v\n", err)
		return
	}
	if req.AllowUnsigned {
		fmt.Printf("[+] Decrypted (no signature checked). Saved to: %s\n", outPath)
		return
	}
	fmt.Printf("[+] Signature valid. Decrypted file saved to: %s\n", outPath)
}

// mustReadKey reads a key file for display; errors surface later, when the
// operation reads it again.
func mustReadKey(path string) []byte {
	b, _ := app.ReadKeyFile(path)
	return b
}

// pickSigner picks your key and reads its passphrase. The caller wipes the
// returned key and passphrase.
func pickSigner(reader *bufio.Reader) (priv, pass []byte, ok bool) {
	path, ok := pickPGPKey(reader, pgpSign, "\nSign as YOUR key")
	if !ok {
		return nil, nil, false
	}
	priv, err := app.ReadKeyFile(path)
	if err != nil {
		fmt.Printf("[-] %v\n", err)
		return nil, nil, false
	}
	fmt.Print("Enter the passphrase of your private key: ")
	return priv, readSecret(reader), true
}

// pickSenderKey picks the signer's public key and shows its fingerprint.
func pickSenderKey(reader *bufio.Reader) ([]byte, bool) {
	path, ok := pickPGPKey(reader, pgpSender, "\nSigner's public key")
	if !ok {
		return nil, false
	}
	pub, err := app.ReadKeyFile(path)
	if err != nil {
		fmt.Printf("[-] %v\n", err)
		return nil, false
	}
	fp, algs, err := app.PGPKeyInfo(pub)
	if err != nil {
		fmt.Printf("[-] %v\n", err)
		return nil, false
	}
	fmt.Printf("[*] Signer key %s (%s)\n", fp, algs)
	return pub, true
}

func handlePGPCleartextSign(reader *bufio.Reader, engine *openpgp_pqc.OpenPGPEngine) {
	priv, pass, ok := pickSigner(reader)
	if !ok {
		return
	}
	defer crypto.Wipe(priv)
	defer crypto.Wipe(pass)

	fmt.Print("Enter the message to sign (one line): ")
	msg := readInput(reader)
	signed, err := engine.SignCleartext([]byte(msg), priv, pass)
	if err != nil {
		fmt.Printf("[-] Failed: %v\n", err)
		return
	}
	fmt.Printf("\n%s\n", signed)
}

func handlePGPCleartextVerify(reader *bufio.Reader, engine *openpgp_pqc.OpenPGPEngine) {
	senderPub, ok := pickSenderKey(reader)
	if !ok {
		return
	}
	fmt.Println("Paste the signed message, from -----BEGIN PGP SIGNED MESSAGE----- to -----END PGP SIGNATURE----- (Ctrl+D to finish early):")
	msg, err := readArmoredBlock(reader, "-----END PGP SIGNATURE-----")
	if err != nil {
		fmt.Printf("[-] %v\n", err)
		return
	}
	text, err := engine.VerifyCleartext([]byte(msg), senderPub)
	if err != nil {
		fmt.Printf("[-] Failed: %v\n", err)
		return
	}
	fmt.Println("[+] Signature valid. The signed text is exactly:")
	fmt.Println("-------------------------------------------------------------------------")
	fmt.Println(string(text))
	fmt.Println("-------------------------------------------------------------------------")
}

func handlePGPDetachedSign(reader *bufio.Reader, engine *openpgp_pqc.OpenPGPEngine) {
	priv, pass, ok := pickSigner(reader)
	if !ok {
		return
	}
	defer crypto.Wipe(priv)
	defer crypto.Wipe(pass)

	fmt.Print("Enter path to the file to sign: ")
	outPath, err := app.PGPSignDetached(engine, readInput(reader), priv, pass)
	if err != nil {
		fmt.Printf("[-] Failed: %v\n", err)
		return
	}
	fmt.Printf("[+] Detached signature saved to: %s\n", outPath)
}

func handlePGPDetachedVerify(reader *bufio.Reader, engine *openpgp_pqc.OpenPGPEngine) {
	senderPub, ok := pickSenderKey(reader)
	if !ok {
		return
	}
	fmt.Print("Enter path to the signed file: ")
	dataPath := readInput(reader)
	fmt.Print("Enter path to the detached signature (.sig): ")
	sigPath := readInput(reader)
	if err := app.PGPVerifyDetached(engine, dataPath, sigPath, senderPub); err != nil {
		fmt.Printf("[-] Failed: %v\n", err)
		return
	}
	fmt.Println("[+] Signature valid.")
}

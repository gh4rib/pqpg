package main

import (
	"bufio"
	"fmt"

	"github.com/gh4rib/pqpg/internal/app"
	"github.com/gh4rib/pqpg/internal/crypto"
	openpgp_pqc "github.com/gh4rib/pqpg/internal/openpgp-pqc"
)

// promptFile asks for a key or signature file and reads it.
func promptFile(reader *bufio.Reader, prompt string) ([]byte, error) {
	fmt.Print(prompt)
	return app.ReadKeyFile(readInput(reader))
}

// promptSenderKey reads the sender's public key and shows what it is, so
// the user can check the fingerprint against one obtained in person.
func promptSenderKey(reader *bufio.Reader) ([]byte, error) {
	pub, err := promptFile(reader, "Enter path to the sender's public key (.asc): ")
	if err != nil {
		return nil, err
	}
	fp, algs, err := app.PGPKeyInfo(pub)
	if err != nil {
		return nil, err
	}
	fmt.Printf("[*] Sender key %s (%s)\n", fp, algs)
	return pub, nil
}

func handlePGPGenerateKey(reader *bufio.Reader, engine *openpgp_pqc.OpenPGPEngine, highSecurity bool) {
	fmt.Print("\nEnter your name: ")
	name := readInput(reader)
	fmt.Print("Enter your email: ")
	email := readInput(reader)

	if err := app.CheckNewKeyDir(app.PGPKeyDir(name)); err != nil {
		fmt.Printf("[-] %v. Move it away or use another name; PQPG never overwrites keys.\n", err)
		return
	}
	pass, ok := readNewPassphrase(reader, "the private key")
	if !ok {
		return
	}
	defer crypto.Wipe(pass)

	fmt.Println("\n[*] Generating a post-quantum OpenPGP v6 key...")
	kp, err := app.GeneratePGPKey(engine, name, email, pass, highSecurity)
	if err != nil {
		fmt.Printf("[-] %v\n", err)
		return
	}
	fmt.Printf("[+] Key %s (%s)\n", kp.Fingerprint, kp.Algorithms)
	fmt.Printf("[+] Saved:\n  - %s\n  - %s\n", kp.PublicPath, kp.PrivatePath)
}

func handlePGPEncryptSign(reader *bufio.Reader, engine *openpgp_pqc.OpenPGPEngine) {
	recipientPub, err := promptFile(reader, "\nEnter path to the recipient's public key (.asc): ")
	if err != nil {
		fmt.Printf("[-] %v\n", err)
		return
	}
	myPriv, err := promptFile(reader, "Enter path to YOUR private key (.asc): ")
	if err != nil {
		fmt.Printf("[-] %v\n", err)
		return
	}
	defer crypto.Wipe(myPriv)
	fmt.Print("Enter the passphrase of your private key: ")
	pass := readSecret(reader)
	defer crypto.Wipe(pass)

	fmt.Print("Enter path to the file to encrypt: ")
	filePath := readInput(reader)
	fmt.Println("[*] Encrypting and signing...")
	outPath, err := app.PGPEncrypt(engine, filePath, recipientPub, myPriv, pass)
	if err != nil {
		fmt.Printf("[-] Failed: %v\n", err)
		return
	}
	fmt.Printf("[+] Encrypted file saved to: %s\n", outPath)
}

func handlePGPDecryptVerify(reader *bufio.Reader, engine *openpgp_pqc.OpenPGPEngine) {
	myPriv, err := promptFile(reader, "\nEnter path to YOUR private key (.asc): ")
	if err != nil {
		fmt.Printf("[-] %v\n", err)
		return
	}
	defer crypto.Wipe(myPriv)
	fmt.Print("Enter the passphrase of your private key: ")
	pass := readSecret(reader)
	defer crypto.Wipe(pass)
	senderPub, err := promptSenderKey(reader)
	if err != nil {
		fmt.Printf("[-] %v\n", err)
		return
	}

	fmt.Print("Enter path to the encrypted file (.pgp): ")
	filePath := readInput(reader)
	fmt.Println("[*] Decrypting and verifying the signature...")
	outPath, err := app.PGPDecrypt(engine, filePath, myPriv, pass, senderPub)
	if err != nil {
		fmt.Printf("[-] Failed: %v\n", err)
		return
	}
	fmt.Printf("[+] Signature valid. Decrypted file saved to: %s\n", outPath)
}

func handlePGPCleartextSign(reader *bufio.Reader, engine *openpgp_pqc.OpenPGPEngine) {
	myPriv, err := promptFile(reader, "\nEnter path to YOUR private key (.asc): ")
	if err != nil {
		fmt.Printf("[-] %v\n", err)
		return
	}
	defer crypto.Wipe(myPriv)
	fmt.Print("Enter the passphrase of your private key: ")
	pass := readSecret(reader)
	defer crypto.Wipe(pass)

	fmt.Print("Enter the message to sign (one line): ")
	msg := readInput(reader)

	signed, err := engine.SignCleartext([]byte(msg), myPriv, pass)
	if err != nil {
		fmt.Printf("[-] Failed: %v\n", err)
		return
	}
	fmt.Printf("\n%s\n", signed)
}

func handlePGPCleartextVerify(reader *bufio.Reader, engine *openpgp_pqc.OpenPGPEngine) {
	senderPub, err := promptSenderKey(reader)
	if err != nil {
		fmt.Printf("[-] %v\n", err)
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
	myPriv, err := promptFile(reader, "\nEnter path to YOUR private key (.asc): ")
	if err != nil {
		fmt.Printf("[-] %v\n", err)
		return
	}
	defer crypto.Wipe(myPriv)
	fmt.Print("Enter the passphrase of your private key: ")
	pass := readSecret(reader)
	defer crypto.Wipe(pass)

	fmt.Print("Enter path to the file to sign: ")
	filePath := readInput(reader)
	outPath, err := app.PGPSignDetached(engine, filePath, myPriv, pass)
	if err != nil {
		fmt.Printf("[-] Failed: %v\n", err)
		return
	}
	fmt.Printf("[+] Detached signature saved to: %s\n", outPath)
}

func handlePGPDetachedVerify(reader *bufio.Reader, engine *openpgp_pqc.OpenPGPEngine) {
	senderPub, err := promptSenderKey(reader)
	if err != nil {
		fmt.Printf("[-] %v\n", err)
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

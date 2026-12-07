package main

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/gh4rib/pqpg/internal/crypto"
	openpgp_pqc "github.com/gh4rib/pqpg/internal/openpgp-pqc"
)

// keyDirName returns the folder name for a new OpenPGP key pair. Only
// letters, digits, '-', '_' and '.' are kept from name (spaces become '_'),
// so the folder is always created in the current directory.
func keyDirName(name string) string {
	safe := strings.Map(func(r rune) rune {
		switch {
		case unicode.IsLetter(r), unicode.IsDigit(r), r == '-', r == '_', r == '.':
			return r
		case r == ' ':
			return '_'
		}
		return -1
	}, strings.TrimSpace(name))
	safe = strings.TrimLeft(safe, ".")
	if safe == "" {
		safe = "openpgp"
	}
	return safe + "_openpgp_keys"
}

// writeNewFile writes data to a file that must not exist yet.
func writeNewFile(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm) // #nosec G304 -- path built by PQPG
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close() // the write error is the one to report
		removeLeftover(path)
		return err
	}
	if err := f.Close(); err != nil {
		removeLeftover(path)
		return err
	}
	return nil
}

// removeLeftover deletes a file or empty folder that an operation created
// before it failed, and warns if that is not possible.
func removeLeftover(path string) {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		fmt.Printf("[!] WARNING: could not remove the incomplete %s: %v\n", path, err)
	}
}

// promptFile asks for a key or signature file and reads it.
func promptFile(reader *bufio.Reader, prompt string) ([]byte, error) {
	fmt.Print(prompt)
	return readSmallFile(readInput(reader))
}

// promptSenderKey reads the sender's public key and shows what it is, so
// the user can check the fingerprint against one obtained in person.
func promptSenderKey(reader *bufio.Reader) ([]byte, error) {
	pub, err := promptFile(reader, "Enter path to the sender's public key (.asc): ")
	if err != nil {
		return nil, err
	}
	key, err := openpgp_pqc.PublicKey(pub)
	if err != nil {
		return nil, err
	}
	fmt.Printf("[*] Sender key %s (%s)\n", key.GetFingerprint(), openpgp_pqc.Algorithms(key))
	return pub, nil
}

func handlePGPGenerateKey(reader *bufio.Reader, engine *openpgp_pqc.OpenPGPEngine, highSecurity bool) {
	fmt.Print("\nEnter your name: ")
	name := readInput(reader)
	fmt.Print("Enter your email: ")
	email := readInput(reader)

	dir := keyDirName(name)
	if _, err := os.Lstat(dir); err == nil {
		fmt.Printf("[-] %s already exists. Move it away or use another name; PQPG never overwrites keys.\n", dir)
		return
	} else if !errors.Is(err, fs.ErrNotExist) {
		fmt.Printf("[-] Cannot check %s: %v\n", dir, err)
		return
	}

	pass, ok := readNewPassphrase(reader, "the private key")
	if !ok {
		return
	}
	defer crypto.Wipe(pass)

	fmt.Println("\n[*] Generating a post-quantum OpenPGP v6 key...")
	pub, priv, err := engine.GenerateKey(name, email, pass, highSecurity)
	if err != nil {
		fmt.Printf("[-] Key generation failed: %v\n", err)
		return
	}
	defer crypto.Wipe(priv)

	if err := os.Mkdir(dir, 0700); err != nil {
		fmt.Printf("[-] Cannot create %s: %v\n", dir, err)
		return
	}
	pubPath := filepath.Join(dir, "public_key.asc")
	privPath := filepath.Join(dir, "private_key.asc")
	if err := writeNewFile(privPath, priv, 0600); err != nil {
		fmt.Printf("[-] Cannot save the private key: %v\n", err)
		removeLeftover(dir)
		return
	}
	if err := writeNewFile(pubPath, pub, 0644); err != nil {
		fmt.Printf("[-] Cannot save the public key: %v\n", err)
		removeLeftover(privPath)
		removeLeftover(dir)
		return
	}

	if key, err := openpgp_pqc.PublicKey(pub); err == nil {
		fmt.Printf("[+] Key %s (%s)\n", key.GetFingerprint(), openpgp_pqc.Algorithms(key))
	}
	fmt.Printf("[+] Saved:\n  - %s\n  - %s\n", pubPath, privPath)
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
	in, err := os.Open(filePath) // #nosec G304 -- path chosen by the user
	if err != nil {
		fmt.Printf("[-] Cannot open file: %v\n", err)
		return
	}
	defer in.Close()

	out, outPath, err := createOutputFile(filePath + ".pgp")
	if err != nil {
		fmt.Printf("[-] Cannot create output file: %v\n", err)
		return
	}
	fmt.Println("[*] Encrypting and signing...")
	err = engine.EncryptAndSign(in, out, recipientPub, myPriv, pass)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		removeLeftover(outPath)
		fmt.Printf("[-] Failed: %v\n", err)
		return
	}
	fmt.Printf("[+] Encrypted file saved to: %s\n", outPath)
}

// decryptedName returns the output name for a decrypted file: the input's
// base name without its .pgp, .gpg or .asc extension, prefixed "decrypted_".
func decryptedName(path string) string {
	base := filepath.Base(path)
	for _, ext := range []string{".pgp", ".gpg", ".asc"} {
		if trimmed := strings.TrimSuffix(base, ext); trimmed != base && trimmed != "" {
			base = trimmed
			break
		}
	}
	return "decrypted_" + base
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
	in, err := os.Open(filePath) // #nosec G304 -- path chosen by the user
	if err != nil {
		fmt.Printf("[-] Cannot open file: %v\n", err)
		return
	}
	defer in.Close()

	out, outPath, err := createOutputFile(decryptedName(filePath))
	if err != nil {
		fmt.Printf("[-] Cannot create output file: %v\n", err)
		return
	}
	fmt.Println("[*] Decrypting and verifying the signature...")
	err = engine.DecryptAndVerify(in, out, myPriv, pass, senderPub)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		removeLeftover(outPath)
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
	in, err := os.Open(filePath) // #nosec G304 -- path chosen by the user
	if err != nil {
		fmt.Printf("[-] Cannot open file: %v\n", err)
		return
	}
	defer in.Close()

	out, outPath, err := createOutputFile(filePath + ".sig")
	if err != nil {
		fmt.Printf("[-] Cannot create output file: %v\n", err)
		return
	}
	err = engine.SignDetached(in, out, myPriv, pass)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		removeLeftover(outPath)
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
	data, err := os.Open(readInput(reader)) // #nosec G304 -- path chosen by the user
	if err != nil {
		fmt.Printf("[-] Cannot open file: %v\n", err)
		return
	}
	defer data.Close()
	fmt.Print("Enter path to the detached signature (.sig): ")
	sig, err := os.Open(readInput(reader)) // #nosec G304 -- path chosen by the user
	if err != nil {
		fmt.Printf("[-] Cannot open signature: %v\n", err)
		return
	}
	defer sig.Close()

	if err := engine.VerifyDetached(data, sig, senderPub); err != nil {
		fmt.Printf("[-] Failed: %v\n", err)
		return
	}
	fmt.Println("[+] Signature valid.")
}

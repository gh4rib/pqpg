package main

import (
	"bufio"
	"bytes"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/gh4rib/pqpg/internal/crypto"
	"golang.org/x/term"
)

// readSecret reads a passphrase. On a terminal the typed characters are not
// shown; with piped input it reads a line like readInput. Surrounding space
// is trimmed in both cases, as readInput always did, so passphrases chosen
// before this function existed still match. If stdin is closed it panics
// with errInputClosed, like readInput.
func readSecret(reader *bufio.Reader) []byte {
	fd := int(os.Stdin.Fd()) // #nosec G115 -- a file descriptor fits in an int
	if reader.Buffered() > 0 || !term.IsTerminal(fd) {
		return []byte(readInput(reader))
	}
	secret, err := term.ReadPassword(fd)
	fmt.Println()
	if err != nil {
		panic(errInputClosed{})
	}
	trimmed := bytes.TrimSpace(secret)
	if len(trimmed) == len(secret) {
		return secret
	}
	out := append([]byte(nil), trimmed...)
	crypto.Wipe(secret)
	return out
}

// maxPastedBlock limits readArmoredBlock, so pasting without an end marker
// cannot use unbounded memory.
const maxPastedBlock = 16 << 20

var errPasteTooLong = errors.New("pasted text too long")

// readArmoredBlock reads pasted lines exactly as typed, blank lines and
// spacing included, up to and including the first line that is endMarker
// (ignoring surrounding space), or until the input ends (Ctrl+D). An input
// end here ends only the paste, not PQPG.
func readArmoredBlock(reader *bufio.Reader, endMarker string) (string, error) {
	var sb strings.Builder
	for {
		line, err := reader.ReadString('\n')
		if sb.Len()+len(line) > maxPastedBlock {
			return "", errPasteTooLong
		}
		sb.WriteString(line)
		if strings.TrimSpace(line) == endMarker {
			return sb.String(), nil
		}
		if err == io.EOF {
			return sb.String(), nil
		}
		if err != nil {
			return "", err
		}
	}
}

// readNewPassphrase asks for a new passphrase twice. An empty passphrase is
// accepted only if the user types UNPROTECTED to confirm it. ok is false if
// the passphrases differ or the user declines.
func readNewPassphrase(reader *bufio.Reader, what string) (pass []byte, ok bool) {
	fmt.Printf("Enter a passphrase to protect %s: ", what)
	pass = readSecret(reader)
	fmt.Print("Confirm the passphrase: ")
	confirm := readSecret(reader)
	defer crypto.Wipe(confirm)
	if subtle.ConstantTimeCompare(pass, confirm) != 1 {
		crypto.Wipe(pass)
		fmt.Println("[-] Passphrases do not match.")
		return nil, false
	}
	if len(pass) == 0 {
		fmt.Printf("[!] WARNING: with no passphrase, %s is stored unencrypted. Anyone who can read the file can use it.\n", what)
		fmt.Print("Type UNPROTECTED to continue without a passphrase: ")
		if readInput(reader) != "UNPROTECTED" {
			fmt.Println("[-] Cancelled.")
			return nil, false
		}
	}
	return pass, true
}

// maxKeyFile limits the size of key and signature files read into memory.
// The largest RFC 9980 keys (SLH-DSA-SHAKE-256s) are about 150 KiB armored.
const maxKeyFile = 4 << 20

// readSmallFile reads a key or signature file of at most maxKeyFile bytes.
func readSmallFile(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- path chosen by the user
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxKeyFile {
		return nil, fmt.Errorf("%s is larger than %d MiB; not a key file", path, maxKeyFile>>20)
	}
	return data, nil
}

package main

import (
	"bufio"
	"strings"
	"testing"
)

func TestReadArmoredBlockKeepsBlankLines(t *testing.T) {
	block := "-----BEGIN PGP SIGNED MESSAGE-----\n\nline one\n\n  indented  \n-----BEGIN PGP SIGNATURE-----\n\nAAAA\n-----END PGP SIGNATURE-----\n"
	r := bufio.NewReader(strings.NewReader(block + "next menu choice\n"))
	got, err := readArmoredBlock(r, "-----END PGP SIGNATURE-----")
	if err != nil || got != block {
		t.Fatalf("got %q, err=%v", got, err)
	}
	if rest := readInput(r); rest != "next menu choice" {
		t.Errorf("read past the end marker: next input %q", rest)
	}
}

func TestReadArmoredBlockEndsAtEOF(t *testing.T) {
	got, err := readArmoredBlock(bufio.NewReader(strings.NewReader("partial\nno newline")), "-----END PGP SIGNATURE-----")
	if err != nil || got != "partial\nno newline" {
		t.Errorf("got %q, err=%v", got, err)
	}
}

func TestReadArmoredBlockLimit(t *testing.T) {
	huge := strings.Repeat(strings.Repeat("A", 1000)+"\n", maxPastedBlock/1000+2)
	if _, err := readArmoredBlock(bufio.NewReader(strings.NewReader(huge)), "-----END PGP SIGNATURE-----"); err != errPasteTooLong {
		t.Errorf("err = %v, want errPasteTooLong", err)
	}
}

func TestReadSecretFromPipe(t *testing.T) {
	// Not a terminal: reads one trimmed line, like readInput.
	r := bufio.NewReader(strings.NewReader("  pass word \nnext\n"))
	if got := string(readSecret(r)); got != "pass word" {
		t.Errorf("readSecret = %q", got)
	}
}

func TestKeyDirName(t *testing.T) {
	for in, want := range map[string]string{
		"Alice Smith":      "Alice_Smith_openpgp_keys",
		"../../etc/passwd": "etcpasswd_openpgp_keys",
		"..":               "openpgp_openpgp_keys",
		"":                 "openpgp_openpgp_keys",
		"a/b\\c":           "abc_openpgp_keys",
		"Ålesund-2.0":      "Ålesund-2.0_openpgp_keys",
	} {
		if got := keyDirName(in); got != want {
			t.Errorf("keyDirName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDecryptedName(t *testing.T) {
	for in, want := range map[string]string{
		"dir/report.pdf.pgp": "decrypted_report.pdf",
		"a.gpg":              "decrypted_a",
		"msg.asc":            "decrypted_msg",
		".pgp":               "decrypted_.pgp",
		"plain":              "decrypted_plain",
	} {
		if got := decryptedName(in); got != want {
			t.Errorf("decryptedName(%q) = %q, want %q", in, got, want)
		}
	}
}

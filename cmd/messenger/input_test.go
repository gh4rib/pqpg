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

package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/gh4rib/pqpg/internal/app"
	openpgp_pqc "github.com/gh4rib/pqpg/internal/openpgp-pqc"
)

// pgpUse is what an OpenPGP key is picked for; it decides which file of a
// key folder is used and which keys are offered.
type pgpUse int

const (
	pgpSign      pgpUse = iota // your key, to sign or certify: private, valid now
	pgpDecrypt                 // your key, to decrypt: private
	pgpRevoke                  // your key, to revoke or change its expiry: private, not yet revoked
	pgpRecipient               // someone's public key to encrypt to: valid now
	pgpSender                  // someone's public key to verify with
	pgpAnyKey                  // any key, to inspect, certify or revoke
)

func (u pgpUse) private() bool { return u == pgpSign || u == pgpDecrypt || u == pgpRevoke }

// pgpUnusable says why a local key cannot be used for u, or "".
func pgpUnusable(k app.PGPLocalKey, u pgpUse) string {
	switch {
	case u.private() && k.PrivatePath == "":
		return "no private key in this folder"
	case (u == pgpSign || u == pgpRecipient || u == pgpRevoke) && k.Info.Revoked:
		return "revoked"
	case (u == pgpSign || u == pgpRecipient) && k.Info.Expired:
		return "expired"
	}
	return ""
}

// keyStatus is a short summary of a key's validity.
func keyStatus(info openpgp_pqc.KeyInfo) string {
	switch {
	case info.Revoked:
		return "REVOKED"
	case info.Expired:
		return "EXPIRED " + info.Expires.Local().Format(time.DateOnly)
	case info.Expires.IsZero():
		return "no expiry"
	}
	return "expires " + info.Expires.Local().Format(time.DateOnly)
}

func primaryUserID(info openpgp_pqc.KeyInfo) string {
	if len(info.UserIDs) == 0 {
		return "(no user ID)"
	}
	return printable(info.UserIDs[0].ID)
}

// printPGPKeys lists the local key folders, marking keys unusable for u.
func printPGPKeys(w io.Writer, keys []app.PGPLocalKey, u pgpUse) {
	fmt.Fprintln(w, "\n Local OpenPGP keys:")
	for i, k := range keys {
		line := fmt.Sprintf(" %3d) %s  (%s..., %s)", i+1, primaryUserID(k.Info), k.Info.Fingerprint[:16], keyStatus(k.Info))
		if why := pgpUnusable(k, u); why != "" {
			line += "  [unavailable: " + why + "]"
		}
		fmt.Fprintln(w, line)
	}
}

// resolvePGPPath turns a typed path into a key file: a key folder gives its
// private or public key file, depending on u.
func resolvePGPPath(path string, u pgpUse) string {
	if fi, err := os.Stat(path); err == nil && fi.IsDir() { // #nosec G703 -- a path the user named
		if u.private() {
			return filepath.Join(path, app.PGPPrivateFile)
		}
		return filepath.Join(path, app.PGPPublicFile)
	}
	return path
}

// pickPGPKeys lets the user choose keys for u: numbers from the local list
// and paths to key files or folders. A path may contain spaces only if it
// is the whole answer. It returns the key files and the local keys chosen
// by number (nil entries for paths). With many false only one key is
// accepted; empty input returns no keys.
func pickPGPKeys(reader *bufio.Reader, u pgpUse, prompt string, many bool) (files []string, ok bool) {
	keys, _ := app.ListPGPKeys(".")
	if len(keys) > 0 {
		printPGPKeys(os.Stdout, keys, u)
		fmt.Printf("%s [number or path to a key file/folder]: ", prompt)
	} else {
		fmt.Printf("%s [path to a key file or folder]: ", prompt)
	}
	in := readInput(reader)
	if in == "" {
		return nil, true
	}
	tokens := []string{in}
	if _, err := os.Stat(in); err != nil && many {
		tokens = strings.FieldsFunc(in, func(r rune) bool { return r == ' ' || r == ',' })
	}
	if len(tokens) > 1 && !many {
		fmt.Println("[-] Choose one key.")
		return nil, false
	}
	for _, tok := range tokens {
		n, err := strconv.Atoi(tok)
		if err != nil {
			files = append(files, resolvePGPPath(tok, u))
			continue
		}
		if n < 1 || n > len(keys) {
			fmt.Printf("[-] No key %d.\n", n)
			return nil, false
		}
		k := keys[n-1]
		if why := pgpUnusable(k, u); why != "" {
			fmt.Printf("[-] %s cannot be used here: %s.\n", primaryUserID(k.Info), why)
			return nil, false
		}
		if u.private() {
			files = append(files, k.PrivatePath)
		} else {
			files = append(files, k.PublicPath)
		}
	}
	return files, true
}

// pickPGPKey picks exactly one key; empty input cancels.
func pickPGPKey(reader *bufio.Reader, u pgpUse, prompt string) (string, bool) {
	files, ok := pickPGPKeys(reader, u, prompt, false)
	if !ok || len(files) == 0 {
		if ok {
			fmt.Println("[-] No key chosen.")
		}
		return "", false
	}
	return files[0], true
}

// printKeyInfo describes a key, with its fingerprint to compare with the
// owner's.
func printKeyInfo(w io.Writer, info openpgp_pqc.KeyInfo) {
	kind := "public key"
	if info.Private {
		kind = "private key"
	}
	fmt.Fprintf(w, "\n    Fingerprint: %s\n", info.Fingerprint)
	fmt.Fprintf(w, "    Algorithms:  %s (%s)\n", info.Algorithms, kind)
	fmt.Fprintf(w, "    Created:     %s\n", info.Created.Local().Format(time.DateTime+" MST"))
	if info.Expires.IsZero() {
		fmt.Fprintln(w, "    Expires:     never")
	} else {
		fmt.Fprintf(w, "    Expires:     %s", info.Expires.Local().Format(time.DateTime+" MST"))
		if info.Expired {
			fmt.Fprint(w, "  (EXPIRED)")
		}
		fmt.Fprintln(w)
	}
	for _, r := range info.Revocations {
		fmt.Fprintf(w, "    REVOKED:     %s: %s", r.Created.Local().Format(time.DateOnly), openpgp_pqc.ReasonText(r.Reason))
		if r.Text != "" {
			fmt.Fprintf(w, " (%q)", r.Text)
		}
		fmt.Fprintln(w)
	}
	for _, id := range info.UserIDs {
		fmt.Fprintf(w, "    User ID:     %s\n", printable(id.ID))
		for _, c := range id.Certifications {
			if c.Verified {
				fmt.Fprintf(w, "      certified by %s (%s), %s\n", printable(c.Signer), c.Issuer, c.Created.Local().Format(time.DateOnly))
			} else {
				fmt.Fprintf(w, "      certification by unknown or unverified key %s, %s\n", c.Issuer, c.Created.Local().Format(time.DateOnly))
			}
		}
	}
}

// parseLifetime reads a key lifetime: "" is the default (3 years), "0" or
// "never" means no expiry, otherwise a number of days with an optional
// unit: d (days), w (weeks), m (months of 30 days) or y (years of 365 days).
func parseLifetime(s string) (time.Duration, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "":
		return openpgp_pqc.DefaultLifetime, nil
	case "0", "never":
		return 0, nil
	}
	unit := 24 * time.Hour
	switch s[len(s)-1] {
	case 'd':
		s = s[:len(s)-1]
	case 'w':
		unit, s = 7*24*time.Hour, s[:len(s)-1]
	case 'm':
		unit, s = 30*24*time.Hour, s[:len(s)-1]
	case 'y':
		unit, s = 365*24*time.Hour, s[:len(s)-1]
	}
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("%q is not a lifetime (examples: 3y, 18m, 90d, 0 for never)", s)
	}
	d := time.Duration(n) * unit
	if d/unit != time.Duration(n) || d > openpgp_pqc.MaxLifetime {
		return 0, fmt.Errorf("lifetime too long: at most %d days", int64(openpgp_pqc.MaxLifetime/(24*time.Hour)))
	}
	return d, nil
}

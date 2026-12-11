package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/gh4rib/pqpg/internal/app"
	"github.com/gh4rib/pqpg/internal/identity"
)

// keyUse is what a picked key is for; it decides which keys are offered.
type keyUse int

const (
	useAny      keyUse = iota // decrypt, unlock vaults, contacts, revoke
	useLock                   // lock a vault: encrypts to your own key
	useSend                   // signs envelopes: needs a stateless signature
	useDetached               // stateless detached signatures
	useStateful               // LMS/XMSS signatures
)

// keyUnusable says why an identity cannot be used for use, or "". own is
// true when the private key is picked (to sign or encrypt with), false when
// the public key is (to verify): a revoked or expired key makes nothing new
// but its older signatures may still verify.
func keyUnusable(p *identity.Profile, use keyUse, own bool) string {
	stateful := app.StatefulScheme(p) != ""
	switch {
	case own && use != useAny && identityStatus(p, time.Now()) != "":
		return identityStatus(p, time.Now())
	case use == useSend && stateful:
		return "LMS/XMSS keys cannot sign envelopes"
	case use == useDetached && stateful:
		return "LMS/XMSS key: use the stateful signature menu"
	case use == useStateful && !stateful:
		return "not an LMS/XMSS key: use detached signatures"
	}
	return ""
}

// pickKeyFolder lists the identities in the current directory and returns
// the chosen one's private or public folder (sub), or the path the user
// typed instead. ok is false if the choice is invalid or unusable; the
// reason has been printed.
func pickKeyFolder(reader *bufio.Reader, use keyUse, sub, whose string) (string, bool) {
	ids, _ := app.ListIdentities(".")
	if len(ids) == 0 {
		fmt.Printf("\nEnter path to %s %s folder (e.g., ./keys_alice/%s): ", whose, sub, sub)
		return readInput(reader), true
	}
	own := sub == "private"
	printKeyList(os.Stdout, ids, use, own)
	fmt.Printf("%s key [1-%d, or the path to a %s folder]: ", whose, len(ids), sub)
	in := readInput(reader)
	n, err := strconv.Atoi(in)
	if err != nil {
		return in, true // a path
	}
	if n < 1 || n > len(ids) {
		fmt.Println("[-] Invalid selection.")
		return "", false
	}
	id := ids[n-1]
	if why := keyUnusable(id.Profile, use, own); why != "" {
		fmt.Printf("[-] %s cannot be used here: %s.\n", id.Profile.UserID(), why)
		return "", false
	}
	return filepath.Join(id.Dir, sub), true
}

// printKeyList writes the numbered identity list, marking unusable keys.
func printKeyList(w io.Writer, ids []app.LocalIdentity, use keyUse, own bool) {
	fmt.Fprintln(w, "\n Local identities:")
	for i, id := range ids {
		suite := "custom suite, " + id.Suite.Engine.String()
		if !id.Suite.IsCustom() {
			suite = fmt.Sprintf("suite %d, %s", id.Suite.ID, id.Suite.Engine)
		}
		fp := id.Profile.Fingerprint
		if len(fp) > 16 {
			fp = fp[:16] + "..."
		}
		line := fmt.Sprintf(" %3d) %s  (%s, %s)", i+1, id.Profile.UserID(), suite, fp)
		if why := keyUnusable(id.Profile, use, own); why != "" {
			line += "  [unavailable: " + why + "]"
		} else if status := identityStatus(id.Profile, time.Now()); status != "" {
			line += "  [" + status + "]"
		}
		fmt.Fprintln(w, line)
	}
}

// pickPublicProfile picks a signer's public folder and loads its profile.
func pickPublicProfile(reader *bufio.Reader, use keyUse, whose string) (*identity.Profile, bool) {
	dir, ok := pickKeyFolder(reader, use, "public", whose)
	if !ok {
		return nil, false
	}
	p, err := app.LoadProfile(dir)
	if err != nil {
		fmt.Printf("[-] Failed to load the public keys: %v\n", err)
		return nil, false
	}
	return p, true
}

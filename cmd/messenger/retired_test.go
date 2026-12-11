package main

import (
	"bytes"
	"encoding/binary"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/gh4rib/pqpg/internal/identity"
	"github.com/gh4rib/pqpg/internal/pqkey"
)

// TestRetiredIdentity: an identity whose algorithm is retired is refused with
// the reason, and list-keys says why it is not in the list.
func TestRetiredIdentity(t *testing.T) {
	t.Chdir(t.TempDir())
	writeFile(t, "a.pw", []byte(testPass))
	pw := []string{"--passphrase-file", "a.pw"}
	mustRun(t, "", append([]string{"gen-key", "--name", "Old", "--email", "old@example.invalid", "--suite", "1"}, pw...)...)

	// Turn the KEM of both public key copies into retired HQC.
	prof, err := identity.LoadProfile(filepath.Join("keys_Old", "public"))
	if err != nil {
		t.Fatal(err)
	}
	id := func(name string) []byte {
		info, ok := crypto.PubKeyByName(name)
		if !ok {
			t.Fatalf("no algorithm %s", name)
		}
		return binary.BigEndian.AppendUint16(nil, uint16(info.ID))
	}
	armored, err := prof.Armored()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := pqkey.Dearmor(armored)
	if err != nil {
		t.Fatal(err)
	}
	// A subkey starts with version 0x50, the time (4 octets) and the algorithm.
	created := binary.BigEndian.AppendUint32([]byte{0x50}, uint32(prof.Key.Subkey.Created.Unix()))
	before := append(bytes.Clone(created), id(prof.KEMSuite)...)
	if bytes.Count(raw, before) != 1 {
		t.Fatalf("subkey found %d times", bytes.Count(raw, before))
	}
	raw = bytes.Replace(raw, before, append(created, id("Hybrid-Oqs-HQC-5+X448")...), 1)
	if armored, err = pqkey.Armor(raw); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"public", "private"} {
		writeFile(t, filepath.Join("keys_Old", d, identity.PublicKeyFile), armored)
	}

	status, out, errOut := pqpg(t, "", "list-keys")
	if status != 0 || out != "" || !strings.Contains(errOut, "keys_Old") || !strings.Contains(errOut, "HQC-5+X448") || !strings.Contains(errOut, "generated again") {
		t.Errorf("list-keys: status %d, %q, %q", status, out, errOut)
	}
	const want = "must be generated again"
	mustFail(t, 1, want, "", "inspect", "keys_Old")
	mustFail(t, 1, want, "x", append([]string{"encrypt", "-k", "keys_Old", "-r", "keys_Old"}, pw...)...)
}

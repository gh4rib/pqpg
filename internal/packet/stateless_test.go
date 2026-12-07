package packet

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/gh4rib/pqpg/internal/identity"
)

func sealStateless(t *testing.T, from *identity.Keyring, to *identity.Profile, data []byte, compression string) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := StatelessSeal(bytes.NewReader(data), &out, from, to, compression); err != nil {
		t.Fatalf("StatelessSeal: %v", err)
	}
	return out.Bytes()
}

func openStateless(store *identity.SessionStore, me *identity.Keyring, sender *identity.Profile, envelope []byte) ([]byte, error) {
	got, _, err := openStatelessInfo(store, me, sender, envelope)
	return got, err
}

func openStatelessInfo(store *identity.SessionStore, me *identity.Keyring, sender *identity.Profile, envelope []byte) ([]byte, OpenInfo, error) {
	var out bytes.Buffer
	info, err := StatelessOpen(bytes.NewReader(envelope), &out, store, me, sender)
	return out.Bytes(), info, err
}

func TestStatelessRoundTrip(t *testing.T) {
	alice, alicePub := loadTestIdentity(t, "alice")
	bob, bobPub := loadTestIdentity(t, "bob")
	pairs := []struct {
		name           string
		from           *identity.Keyring
		fromPub, toPub *identity.Profile
		to             *identity.Keyring
	}{
		{"alice->bob", alice, alicePub, bobPub, bob},
		{"bob->alice", bob, bobPub, alicePub, alice},
	}
	for _, p := range pairs {
		for _, comp := range compressions {
			for _, n := range payloadSizes {
				t.Run(fmt.Sprintf("%s/%s/%d", p.name, comp, n), func(t *testing.T) {
					data := randomBytes(t, n)
					env := sealStateless(t, p.from, p.toPub, data, comp)
					got, err := openStateless(newTestStore(t), p.to, p.fromPub, env)
					if err != nil {
						t.Fatalf("StatelessOpen: %v", err)
					}
					if !bytes.Equal(got, data) {
						t.Fatalf("round trip mismatch: got %d bytes, want %d", len(got), n)
					}
				})
			}
		}
	}
}

// TestStatelessSuites runs the envelope under every AEAD and several XOFs.
// The sender uses the AEAD and XOF named in the recipient's profile.
func TestStatelessSuites(t *testing.T) {
	alice, alicePub := loadTestIdentity(t, "alice")
	bob, bobPub := loadTestIdentity(t, "bob")
	aeads := []string{"AES-256-GCM", "XAES-256-GCM", "AES-256-GCM-SIV", "AES-256-SIV-CMAC", "Deoxys-II-256-128",
		"ChaCha20-Poly1305", "XChaCha20-Poly1305", "Camellia-256-EtM", "Serpent-256-EtM",
		"Threefish-256-EtM", "Threefish-512-EtM", "Threefish-1024-EtM"}
	xofs := []string{"SHAKE256", "SHA3-512", "SHA-512", "KangarooTwelve", "BLAKE3-512", "Skein-1024"}
	data := randomBytes(t, ChunkSize+17)
	for _, aead := range aeads {
		for _, xof := range xofs {
			t.Run(aead+"/"+xof, func(t *testing.T) {
				to := *bobPub
				to.AEADSuite, to.XOFSuite = aead, xof
				env := sealStateless(t, alice, &to, data, "None")
				got, err := openStateless(newTestStore(t), withSuites(bob, aead, xof), alicePub, env)
				if err != nil {
					t.Fatalf("StatelessOpen: %v", err)
				}
				if !bytes.Equal(got, data) {
					t.Fatal("round trip mismatch")
				}
			})
		}
	}
}

// withSuites returns a copy of kr whose profile names the given AEAD and XOF.
func withSuites(kr *identity.Keyring, aead, xof string) *identity.Keyring {
	c := *kr
	c.Profile.AEADSuite, c.Profile.XOFSuite = aead, xof
	return &c
}

// TestStatelessRejectsOtherSuites: an envelope must use the receiver's own
// AEAD and XOF, so a contact file with a changed AEAD (which the fingerprint
// does not cover) cannot make the sender downgrade unnoticed.
func TestStatelessRejectsOtherSuites(t *testing.T) {
	alice, alicePub := loadTestIdentity(t, "alice")
	bob, bobPub := loadTestIdentity(t, "bob")
	for _, s := range [][2]string{{"AES-256-GCM", bobPub.XOFSuite}, {bobPub.AEADSuite, "SHAKE256"}} {
		to := *bobPub
		to.AEADSuite, to.XOFSuite = s[0], s[1]
		env := sealStateless(t, alice, &to, []byte("x"), "None")
		if got, err := openStateless(newTestStore(t), bob, alicePub, env); err == nil || len(got) != 0 {
			t.Errorf("envelope with %v opened: err=%v", s, err)
		}
	}
}

// envelopeLine returns the index of the line that follows the boundary line
// (skip lines further on), so a test can tamper with that section.
func envelopeLine(t *testing.T, lines []string, boundary string, skip int) int {
	t.Helper()
	for i, l := range lines {
		if l == boundary {
			return i + 1 + skip
		}
	}
	t.Fatalf("boundary %q not found", boundary)
	return -1
}

func flipBase64Line(t *testing.T, line string, at int) string {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(line)
	if err != nil {
		t.Fatalf("decode line: %v", err)
	}
	if at < 0 {
		at += len(b)
	}
	b[at] ^= 0x01
	return base64.StdEncoding.EncodeToString(b)
}

func TestStatelessRejectsTampering(t *testing.T) {
	alice, alicePub := loadTestIdentity(t, "alice")
	bob, bobPub := loadTestIdentity(t, "bob")
	data := randomBytes(t, ChunkSize+100)
	env := sealStateless(t, alice, bobPub, data, "None")
	lines := strings.Split(string(env), "\n")

	cases := []struct {
		name     string
		boundary string
		skip, at int
	}{
		// Byte 60 of the outer header sits inside a base64 value, so the
		// JSON stays valid and the AEAD associated data check has to catch it.
		{"outer header", OuterHeaderBoundary, 0, 60},
		{"inner header", InnerHeaderBoundary, 0, 10},
		{"first payload chunk", PayloadBoundary, 0, 5},
		{"last payload chunk", PayloadBoundary, 1, -1},
		{"signature", SignatureBoundary, 0, 20},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tampered := append([]string(nil), lines...)
			i := envelopeLine(t, tampered, c.boundary, c.skip)
			tampered[i] = flipBase64Line(t, tampered[i], c.at)
			got, err := openStateless(newTestStore(t), bob, alicePub, []byte(strings.Join(tampered, "\n")))
			if err == nil {
				t.Fatal("tampered envelope opened without error")
			}
			if len(got) != 0 {
				t.Fatalf("tampered envelope released %d bytes of output", len(got))
			}
		})
	}

	t.Run("truncated", func(t *testing.T) {
		i := envelopeLine(t, lines, PayloadBoundary, 1)
		truncated := strings.Join(lines[:i], "\n") + "\n"
		got, err := openStateless(newTestStore(t), bob, alicePub, []byte(truncated))
		if err == nil || len(got) != 0 {
			t.Fatalf("truncated envelope: err=%v, %d bytes of output", err, len(got))
		}
	})
}

func TestStatelessRejectsWrongParties(t *testing.T) {
	alice, alicePub := loadTestIdentity(t, "alice")
	bob, bobPub := loadTestIdentity(t, "bob")
	env := sealStateless(t, alice, bobPub, []byte("for bob only"), "None")

	if _, err := openStateless(newTestStore(t), alice, alicePub, env); err == nil {
		t.Error("a non-recipient opened the envelope")
	}
	if _, err := openStateless(newTestStore(t), bob, bobPub, env); err == nil {
		t.Error("envelope opened against the wrong sender profile")
	}
}

func TestStatelessRejectsReplay(t *testing.T) {
	alice, alicePub := loadTestIdentity(t, "alice")
	bob, bobPub := loadTestIdentity(t, "bob")
	env := sealStateless(t, alice, bobPub, []byte("once"), "None")
	store := newTestStore(t)
	if _, err := openStateless(store, bob, alicePub, env); err != nil {
		t.Fatalf("first open: %v", err)
	}
	if _, err := openStateless(store, bob, alicePub, env); err == nil {
		t.Fatal("the same envelope opened twice")
	}
}

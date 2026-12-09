package packet

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/gh4rib/pqpg/internal/identity"
	"github.com/gh4rib/pqpg/internal/pqkey"
)

func seal(t *testing.T, from *identity.Keyring, data []byte, compression string, to ...*identity.Profile) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := Seal(bytes.NewReader(data), &out, from, to, compression); err != nil {
		t.Fatalf("Seal: %v", err)
	}
	return out.Bytes()
}

func open(store *identity.SessionStore, me *identity.Keyring, msg []byte, senders ...*identity.Profile) ([]byte, *Opened, error) {
	var out bytes.Buffer
	o, err := Open(bytes.NewReader(msg), &out, store, me, senders)
	return out.Bytes(), o, err
}

func TestMessageRoundTrip(t *testing.T) {
	alice, alicePub := loadTestIdentity(t, "alice")
	bob, bobPub := loadTestIdentity(t, "bob")
	for _, p := range []struct {
		name           string
		from, to       *identity.Keyring
		fromPub, toPub *identity.Profile
	}{
		{"alice->bob", alice, bob, alicePub, bobPub},
		{"bob->alice", bob, alice, bobPub, alicePub},
	} {
		for _, comp := range compressions {
			for _, n := range payloadSizes {
				t.Run(fmt.Sprintf("%s/%s/%d", p.name, comp, n), func(t *testing.T) {
					data := randomBytes(t, n)
					msg := seal(t, p.from, data, comp, p.toPub)
					if !bytes.HasPrefix(msg, []byte("-----BEGIN PQPG MESSAGE-----")) {
						t.Fatalf("armor: %.40q", msg)
					}
					got, o, err := open(newTestStore(t), p.to, msg, p.fromPub)
					if err != nil {
						t.Fatalf("Open: %v", err)
					}
					if !bytes.Equal(got, data) {
						t.Fatalf("got %d bytes, want %d", len(got), n)
					}
					if o.Signer.Fingerprint != p.fromPub.Fingerprint || time.Since(o.At) > time.Minute {
						t.Fatalf("signer %s at %v", o.Signer.Fingerprint, o.At)
					}
				})
			}
		}
	}
}

// TestMessageSeveralRecipients: every recipient opens the message, the
// sender (not a recipient) cannot, and the AEAD is one both accept.
func TestMessageSeveralRecipients(t *testing.T) {
	alice, alicePub := loadTestIdentity(t, "alice")
	bob, bobPub := loadTestIdentity(t, "bob")
	data := []byte("to both")
	msg := seal(t, alice, data, "Zstd", bobPub, alicePub)
	for name, kr := range map[string]*identity.Keyring{"alice": alice, "bob": bob} {
		if got, _, err := open(newTestStore(t), kr, msg, alicePub); err != nil || !bytes.Equal(got, data) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Alice and Bob prefer different AEADs: the message falls back to
	// AES-256-GCM, which both accept.
	if alicePub.AEADSuite == bobPub.AEADSuite || messageAEAD([]*identity.Profile{bobPub, alicePub}) != defaultAEAD() {
		t.Fatal("expected the AES-256-GCM fallback")
	}
	if a := messageAEAD([]*identity.Profile{bobPub}); a != bobPub.Info.AEAD[0] {
		t.Errorf("single recipient gets AEAD %d, not its first preference", a)
	}
	toBob := seal(t, alice, data, "None", bobPub)
	if _, _, err := open(newTestStore(t), alice, toBob, alicePub); !errors.Is(err, pqkey.ErrNotForYou) {
		t.Errorf("non-recipient: %v", err)
	}
}

func TestMessageEncryptToSelf(t *testing.T) {
	alice, alicePub := loadTestIdentity(t, "alice")
	data := []byte("note to self")
	got, o, err := open(newTestStore(t), alice, seal(t, alice, data, "None", alicePub))
	if err != nil || !bytes.Equal(got, data) || o.Signer.Fingerprint != alicePub.Fingerprint {
		t.Fatalf("err=%v", err)
	}
}

func TestMessageUnknownSigner(t *testing.T) {
	alice, _ := loadTestIdentity(t, "alice")
	_, bobPub := loadTestIdentity(t, "bob")
	bob, _ := loadTestIdentity(t, "bob")
	msg := seal(t, alice, []byte("x"), "None", bobPub)
	store := newTestStore(t)
	if got, _, err := open(store, bob, msg); !errors.Is(err, ErrUnknownSigner) || len(got) != 0 {
		t.Fatalf("unknown signer: %v, %d bytes", err, len(got))
	}
	// The refused open did not burn the message ID.
	_, alicePub := loadTestIdentity(t, "alice")
	if _, _, err := open(store, bob, msg, alicePub); err != nil {
		t.Fatalf("after importing the sender: %v", err)
	}
}

func TestMessageRejectsTampering(t *testing.T) {
	alice, alicePub := loadTestIdentity(t, "alice")
	bob, bobPub := loadTestIdentity(t, "bob")
	data := randomBytes(t, 70000)
	msg := seal(t, alice, data, "None", bobPub)
	store := newTestStore(t)
	lines := strings.Split(string(msg), "\n")
	// Change one base64 character in several body lines (the armor
	// checksum is changed accordingly by decoding, flipping and re-encoding
	// would be needed; a changed character is caught by the checksum or by
	// the cryptography, either way nothing is released).
	for _, i := range []int{2, 3, len(lines) / 2, len(lines) - 5} {
		bad := append([]string(nil), lines...)
		b := []byte(bad[i])
		b[10] = map[bool]byte{true: 'B', false: 'A'}[b[10] == 'A']
		bad[i] = string(b)
		if got, _, err := open(store, bob, []byte(strings.Join(bad, "\n")), alicePub); err == nil || len(got) != 0 {
			t.Fatalf("line %d changed: err=%v, %d bytes", i, err, len(got))
		}
	}
	// None of the refused copies burned the message ID.
	if got, _, err := open(store, bob, msg, alicePub); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("real message after forged copies: %v", err)
	}
	if _, _, err := open(store, bob, msg, alicePub); !errors.Is(err, identity.ErrReplay) {
		t.Fatalf("second open: %v, want ErrReplay", err)
	}
}

func TestMessageRejectsTruncation(t *testing.T) {
	alice, alicePub := loadTestIdentity(t, "alice")
	bob, bobPub := loadTestIdentity(t, "bob")
	msg := seal(t, alice, randomBytes(t, 3000), "None", bobPub)
	for _, n := range []int{0, 40, len(msg) / 2, len(msg) - 40} {
		if got, _, err := open(newTestStore(t), bob, msg[:n], alicePub); err == nil || len(got) != 0 {
			t.Fatalf("cut to %d: err=%v", n, err)
		}
	}
}

func TestMessageRefusesOldEnvelope(t *testing.T) {
	_, alicePub := loadTestIdentity(t, "alice")
	bob, _ := loadTestIdentity(t, "bob")
	old := "-----BEGIN PQC OUTER ENVELOPE-----\n" + b64(`{"v":3}`) + "\n-----BEGIN PQC INNER METADATA-----\n"
	if _, _, err := open(newTestStore(t), bob, []byte(old), alicePub); err == nil {
		t.Fatal("v3 envelope accepted")
	}
}

func TestVaultRoundTrip(t *testing.T) {
	alice, _ := loadTestIdentity(t, "alice")
	bob, _ := loadTestIdentity(t, "bob")
	for _, comp := range compressions {
		for _, n := range payloadSizes {
			data := randomBytes(t, n)
			var v bytes.Buffer
			if err := VaultSeal(bytes.NewReader(data), &v, alice, comp); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			if err := VaultOpen(bytes.NewReader(v.Bytes()), &out, alice); err != nil || !bytes.Equal(out.Bytes(), data) {
				t.Fatalf("%s/%d: %v", comp, n, err)
			}
			out.Reset()
			if err := VaultOpen(bytes.NewReader(v.Bytes()), &out, bob); err == nil || out.Len() != 0 {
				t.Fatalf("another identity opened the vault: %v", err)
			}
			cut := v.Bytes()[:v.Len()-60]
			if err := VaultOpen(bytes.NewReader(cut), &out, alice); err == nil || out.Len() != 0 {
				t.Fatalf("truncated vault opened: %v", err)
			}
		}
	}
	old := "-----BEGIN PQPG VAULT METADATA-----\n" + b64(`{"v":3}`) + "\n"
	if err := VaultOpen(strings.NewReader(old), &bytes.Buffer{}, alice); err == nil {
		t.Fatal("v3 vault accepted")
	}
}

type failingWriter struct{ n int }

func (w *failingWriter) Write(p []byte) (int, error) {
	if w.n <= 0 {
		return 0, errors.New("disk full")
	}
	w.n--
	return len(p), nil
}

func TestSealersReportErrors(t *testing.T) {
	alice, _ := loadTestIdentity(t, "alice")
	_, bobPub := loadTestIdentity(t, "bob")
	data := randomBytes(t, 300000)
	for n := 0; n < 4; n++ {
		if err := Seal(bytes.NewReader(data), &failingWriter{n: n}, alice, []*identity.Profile{bobPub}, "None"); err == nil {
			t.Errorf("Seal ignored a write error after %d writes", n)
		}
		if err := VaultSeal(bytes.NewReader(data), &failingWriter{n: n}, alice, "None"); err == nil {
			t.Errorf("VaultSeal ignored a write error after %d writes", n)
		}
	}
	for _, c := range []string{"lz77", "zstd "} {
		if err := Seal(bytes.NewReader(nil), &bytes.Buffer{}, alice, []*identity.Profile{bobPub}, c); err == nil {
			t.Errorf("Seal accepted compression %q", c)
		}
		if err := VaultSeal(bytes.NewReader(nil), &bytes.Buffer{}, alice, c); err == nil {
			t.Errorf("VaultSeal accepted compression %q", c)
		}
	}
}

// TestReplayRefusedBeforeDecrypting: a replayed message is refused from its
// ID alone, before decryption or the signer lookup.
func TestReplayRefusedBeforeDecrypting(t *testing.T) {
	alice, alicePub := loadTestIdentity(t, "alice")
	bob, bobPub := loadTestIdentity(t, "bob")
	msg := seal(t, alice, []byte("once"), "None", bobPub)
	store := newTestStore(t)
	if _, _, err := open(store, bob, msg, alicePub); err != nil {
		t.Fatal(err)
	}
	if _, _, err := open(store, bob, msg); !errors.Is(err, identity.ErrReplay) {
		t.Fatalf("replay with an unknown signer: %v, want ErrReplay", err)
	}
}

// TestOpenRefusesUnacceptedAEAD: a sender whose copy of Bob's key lists
// another AEAD (an unsigned change) cannot make Bob accept it.
func TestOpenRefusesUnacceptedAEAD(t *testing.T) {
	alice, alicePub := loadTestIdentity(t, "alice")
	bob, bobPub := loadTestIdentity(t, "bob")
	ascon, _ := crypto.AEADByName("Ascon-128")
	changed := *bobPub
	changed.Info.AEAD = []crypto.AEADAlgo{ascon.ID}
	msg := seal(t, alice, []byte("x"), "None", &changed)
	if got, _, err := open(newTestStore(t), bob, msg, alicePub); err == nil || len(got) != 0 {
		t.Fatalf("message with an AEAD Bob's key does not list opened: %v", err)
	}
}

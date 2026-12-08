package openpgp_pqc

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/ProtonMail/gopenpgp/v3/crypto"
	"github.com/ProtonMail/gopenpgp/v3/profile"
)

var passphrase = []byte("correct horse")

type keyPair struct{ pub, priv, rev []byte }

// Key generation is slow, so the tests share one pair per security level.
var (
	keysOnce sync.Once
	keys     map[bool][2]keyPair // [highSecurity] -> two different identities
	keysErr  error
)

func testKeys(t *testing.T, highSecurity bool) (alice, bob keyPair) {
	t.Helper()
	keysOnce.Do(func() {
		keys = map[bool][2]keyPair{}
		e := NewEngine()
		for _, hs := range []bool{false, true} {
			var pair [2]keyPair
			for i := range pair {
				name := []string{"Alice", "Bob"}[i]
				k, err := e.GenerateKey(KeyOptions{Name: name, Email: strings.ToLower(name) + "@example.org", Passphrase: passphrase, HighSecurity: hs})
				if err != nil {
					keysErr = err
					return
				}
				pair[i] = keyPair{k.Public, k.Private, k.Revocation}
			}
			keys[hs] = pair
		}
	})
	if keysErr != nil {
		t.Fatal(keysErr)
	}
	return keys[highSecurity][0], keys[highSecurity][1]
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// classicalKey returns an RFC 9580 Ed25519/X25519 key pair.
func classicalKey(t *testing.T) keyPair {
	t.Helper()
	k, err := crypto.PGPWithProfile(profile.RFC9580()).KeyGeneration().AddUserId("C", "c@example.org").New().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return armorPair(t, k)
}

func armorPair(t *testing.T, k *crypto.Key) keyPair {
	t.Helper()
	pub, err := k.ToPublic()
	if err != nil {
		t.Fatal(err)
	}
	pubText, err := pub.Armor()
	if err != nil {
		t.Fatal(err)
	}
	privText, err := k.Armor()
	if err != nil {
		t.Fatal(err)
	}
	return keyPair{pub: []byte(pubText), priv: []byte(privText)}
}

func readVector(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "rfc9980", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestGenerateKeyAlgorithms(t *testing.T) {
	for _, c := range []struct {
		high      bool
		primary   packet.PublicKeyAlgorithm
		subkey    packet.PublicKeyAlgorithm
		algorithm string
	}{
		{false, packet.PubKeyAlgoMldsa65Ed25519, packet.PubKeyAlgoMlkem768X25519, "ML-DSA-65+Ed25519 / ML-KEM-768+X25519"},
		{true, packet.PubKeyAlgoMldsa87Ed448, packet.PubKeyAlgoMlkem1024X448, "ML-DSA-87+Ed448 / ML-KEM-1024+X448"},
	} {
		pair, _ := testKeys(t, c.high)
		key, err := PublicKey(pair.pub)
		if err != nil {
			t.Fatal(err)
		}
		e := key.GetEntity()
		if e.PrimaryKey.Version != 6 || e.PrimaryKey.PubKeyAlgo != c.primary {
			t.Errorf("high=%v: primary key v%d algorithm %d", c.high, e.PrimaryKey.Version, e.PrimaryKey.PubKeyAlgo)
		}
		if len(e.Subkeys) != 1 || e.Subkeys[0].PublicKey.Version != 6 || e.Subkeys[0].PublicKey.PubKeyAlgo != c.subkey {
			t.Errorf("high=%v: unexpected subkeys", c.high)
		}
		if got := Algorithms(key); got != c.algorithm {
			t.Errorf("high=%v: Algorithms = %q, want %q", c.high, got, c.algorithm)
		}

		priv, err := crypto.NewKeyFromArmored(string(pair.priv))
		if err != nil {
			t.Fatal(err)
		}
		if locked, err := priv.IsLocked(); err != nil || !locked {
			t.Errorf("high=%v: private key is not passphrase-protected", c.high)
		}
	}

	gen, err := NewEngine().GenerateKey(KeyOptions{Name: "Test", Email: "test@example.org"})
	if err != nil {
		t.Fatal(err)
	}
	k, err := crypto.NewKeyFromArmored(string(gen.Private))
	if err != nil {
		t.Fatal(err)
	}
	if locked, _ := k.IsLocked(); locked {
		t.Error("key generated without a passphrase is locked")
	}
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	e := NewEngine()
	for _, high := range []bool{false, true} {
		alice, bob := testKeys(t, high)
		for _, n := range []int{0, 7, 200 * 1024} {
			data := randomBytes(t, n)
			var msg bytes.Buffer
			if err := e.EncryptAndSign(bytes.NewReader(data), &msg, bob.pub, alice.priv, passphrase); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			if err := e.DecryptAndVerify(&msg, &out, bob.priv, passphrase, alice.pub); err != nil || !bytes.Equal(out.Bytes(), data) {
				t.Fatalf("high=%v n=%d: err=%v, plaintext ok=%v", high, n, err, bytes.Equal(out.Bytes(), data))
			}
		}
	}
}

// TestDecryptReleasesNothingOnFailure: a tampered, unsigned or wrongly signed
// message writes nothing to the output.
func TestDecryptReleasesNothingOnFailure(t *testing.T) {
	e := NewEngine()
	alice, bob := testKeys(t, false)
	data := randomBytes(t, 100*1024)
	var msg bytes.Buffer
	if err := e.EncryptAndSign(bytes.NewReader(data), &msg, bob.pub, alice.priv, passphrase); err != nil {
		t.Fatal(err)
	}
	good := msg.Bytes()

	expectFail := func(name string, message, myPriv, pass, senderPub []byte) {
		t.Helper()
		var out bytes.Buffer
		if err := e.DecryptAndVerify(bytes.NewReader(message), &out, myPriv, pass, senderPub); err == nil || out.Len() != 0 {
			t.Errorf("%s: err=%v, %d bytes written", name, err, out.Len())
		}
	}

	lines := strings.Split(string(good), "\n")
	for _, i := range []int{3, len(lines) / 2, len(lines) - 4} {
		tampered := append([]string(nil), lines...)
		b := []byte(tampered[i])
		b[10] ^= 'A' ^ 'B'
		if b[10] == tampered[i][10] {
			b[10] ^= 1
		}
		tampered[i] = string(b)
		expectFail("tampered line", []byte(strings.Join(tampered, "\n")), bob.priv, passphrase, alice.pub)
	}
	expectFail("wrong sender key", good, bob.priv, passphrase, bob.pub)
	expectFail("wrong passphrase", good, bob.priv, []byte("wrong"), alice.pub)
	expectFail("not the recipient", good, alice.priv, passphrase, alice.pub)

	recipient, err := PublicKey(bob.pub)
	if err != nil {
		t.Fatal(err)
	}
	h, err := e.pgp.Encryption().Recipient(recipient).New()
	if err != nil {
		t.Fatal(err)
	}
	unsigned, err := h.Encrypt([]byte("unsigned"))
	if err != nil {
		t.Fatal(err)
	}
	armored, err := unsigned.ArmorBytes()
	if err != nil {
		t.Fatal(err)
	}
	expectFail("unsigned message", armored, bob.priv, passphrase, alice.pub)
}

func TestDecryptSizeLimit(t *testing.T) {
	e := NewEngine()
	alice, bob := testKeys(t, false)
	// EncryptAndSign does not compress (RFC 9580 advises against it), but a
	// message from elsewhere may be compressed. Zeros compress well, so this
	// one is small but inflates past the limit.
	signer, err := privateKey(alice.priv, passphrase)
	if err != nil {
		t.Fatal(err)
	}
	defer signer.ClearPrivateParams()
	h, err := e.pgp.Encryption().Recipient(mustKey(t, bob.pub)).SigningKey(signer).Compress().New()
	if err != nil {
		t.Fatal(err)
	}
	m, err := h.Encrypt(make([]byte, 4<<20))
	if err != nil {
		t.Fatal(err)
	}
	var msg bytes.Buffer
	msg.Write(m.Bytes())
	if msg.Len() > 1<<20 {
		t.Fatalf("message not compressed: %d bytes", msg.Len())
	}
	limited := NewEngine()
	limited.maxMessageSize = 1 << 20
	var out bytes.Buffer
	if err := limited.DecryptAndVerify(bytes.NewReader(msg.Bytes()), &out, bob.priv, passphrase, alice.pub); err == nil || out.Len() != 0 {
		t.Errorf("message over the size limit: err=%v, %d bytes written", err, out.Len())
	}
	if err := e.DecryptAndVerify(bytes.NewReader(msg.Bytes()), &out, bob.priv, passphrase, alice.pub); err != nil {
		t.Errorf("message under the size limit: %v", err)
	}
}

func TestRefusesClassicalKeys(t *testing.T) {
	e := NewEngine()
	alice, bob := testKeys(t, false)
	classic := classicalKey(t)
	var buf bytes.Buffer

	checks := map[string]error{
		"encrypt to classical recipient": e.EncryptAndSign(strings.NewReader("x"), &buf, classic.pub, alice.priv, passphrase),
		"encrypt with classical signer":  e.EncryptAndSign(strings.NewReader("x"), &buf, bob.pub, classic.priv, nil),
		"decrypt with classical key":     e.DecryptAndVerify(strings.NewReader("x"), &buf, classic.priv, nil, alice.pub),
		"decrypt from classical sender":  e.DecryptAndVerify(strings.NewReader("x"), &buf, bob.priv, passphrase, classic.pub),
		"detached sign classical":        e.SignDetached(strings.NewReader("x"), &buf, classic.priv, nil),
		"detached verify classical":      e.VerifyDetached(strings.NewReader("x"), strings.NewReader("x"), classic.pub),
	}
	_, err := e.SignCleartext([]byte("x"), classic.priv, nil)
	checks["cleartext sign classical"] = err
	signed, err := crypto.PGPWithProfile(profile.RFC9580()).Sign().SigningKey(mustKey(t, classic.priv)).New()
	if err != nil {
		t.Fatal(err)
	}
	cleartext, err := signed.SignCleartext([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.VerifyCleartext(cleartext, classic.pub)
	checks["cleartext verify classical"] = err

	for name, err := range checks {
		if !errors.Is(err, ErrNotPostQuantum) {
			t.Errorf("%s: %v, want ErrNotPostQuantum", name, err)
		}
	}
}

// TestRefusesMixedKey: a post-quantum primary key with a classical
// encryption subkey is refused, so a message can never be encrypted to the
// classical subkey.
func TestRefusesMixedKey(t *testing.T) {
	gen, err := NewEngine().GenerateKey(KeyOptions{Name: "M", Email: "m@example.org"})
	if err != nil {
		t.Fatal(err)
	}
	key := mustKey(t, gen.Private)
	if err := key.GetEntity().AddEncryptionSubkey(&packet.Config{Algorithm: packet.PubKeyAlgoX25519, V6Keys: true}); err != nil {
		t.Fatal(err)
	}
	mixed := armorPair(t, key)
	if _, err := PublicKey(mixed.pub); !errors.Is(err, ErrNotPostQuantum) {
		t.Errorf("mixed key accepted: %v", err)
	}

	// RFC 9980 A.1: a classical Ed25519 primary key with an ML-KEM subkey.
	if _, err := PublicKey(readVector(t, "a1-public.asc")); !errors.Is(err, ErrNotPostQuantum) {
		t.Errorf("RFC 9980 A.1 key (Ed25519 primary) accepted: %v", err)
	}
}

func mustKey(t *testing.T, armored []byte) *crypto.Key {
	t.Helper()
	k, err := crypto.NewKeyFromArmored(string(armored))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestCleartextSignatures(t *testing.T) {
	e := NewEngine()
	alice, bob := testKeys(t, false)
	text := []byte("line one\n\nline three, after a blank line\n- dash line\n")
	signed, err := e.SignCleartext(text, alice.priv, passphrase)
	if err != nil {
		t.Fatal(err)
	}
	got, err := e.VerifyCleartext(signed, alice.pub)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != strings.TrimSuffix(string(text), "\n") && string(got) != string(text) {
		t.Errorf("verified text = %q, want %q", got, text)
	}

	for name, input := range map[string][]byte{
		"text before the block": append([]byte("Pay Mallory 100 EUR\n"), signed...),
		"text after the block":  append(append([]byte(nil), signed...), "\nPay Mallory 100 EUR\n"...),
		"changed text":          bytes.Replace(signed, []byte("line three"), []byte("line 3"), 1),
	} {
		if _, err := e.VerifyCleartext(input, alice.pub); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
	if _, err := e.VerifyCleartext(signed, bob.pub); err == nil {
		t.Error("verified against the wrong key")
	}
}

func TestDetachedSignatures(t *testing.T) {
	e := NewEngine()
	for _, high := range []bool{false, true} {
		alice, bob := testKeys(t, high)
		data := randomBytes(t, 300*1024)
		var sig bytes.Buffer
		if err := e.SignDetached(bytes.NewReader(data), &sig, alice.priv, passphrase); err != nil {
			t.Fatal(err)
		}
		if err := e.VerifyDetached(bytes.NewReader(data), bytes.NewReader(sig.Bytes()), alice.pub); err != nil {
			t.Errorf("high=%v: %v", high, err)
		}
		changed := append([]byte(nil), data...)
		changed[len(changed)/2] ^= 1
		if err := e.VerifyDetached(bytes.NewReader(changed), bytes.NewReader(sig.Bytes()), alice.pub); err == nil {
			t.Errorf("high=%v: verified changed data", high)
		}
		if err := e.VerifyDetached(bytes.NewReader(data), bytes.NewReader(sig.Bytes()), bob.pub); err == nil {
			t.Errorf("high=%v: verified against the wrong key", high)
		}
	}
}

// TestRFC9980Vectors decrypts and verifies the RFC 9980 appendix A.3
// (ML-DSA-65+Ed25519, ML-KEM-768+X25519) and A.4 (ML-DSA-87+Ed448,
// ML-KEM-1024+X448) samples, so the engine reads what other implementations
// of the standard write.
func TestRFC9980Vectors(t *testing.T) {
	e := NewEngine()
	for _, v := range []string{"a3", "a4"} {
		pub := readVector(t, v+"-public.asc")
		priv := readVector(t, v+"-secret.asc")
		var out bytes.Buffer
		if err := e.DecryptAndVerify(bytes.NewReader(readVector(t, v+"-message.asc")), &out, priv, nil, pub); err != nil || out.String() != "Testing\n" {
			t.Errorf("%s message: err=%v, plaintext %q", v, err, out.String())
		}
		sig := readVector(t, v+"-detached.asc")
		if err := e.VerifyDetached(strings.NewReader("Testing\n"), bytes.NewReader(sig), pub); err != nil {
			t.Errorf("%s detached signature: %v", v, err)
		}
		if err := e.VerifyDetached(strings.NewReader("Testing!\n"), bytes.NewReader(sig), pub); err == nil {
			t.Errorf("%s detached signature verified other data", v)
		}
	}
}

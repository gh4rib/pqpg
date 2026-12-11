package pqkey

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha3"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/klauspost/compress/zstd"
)

// party is a test identity with its KEM private key.
type party struct {
	key    *Key
	sign   SignFunc
	secret []byte
}

func newParty(t testing.TB, sigName, kemName string) party {
	t.Helper()
	nk, sign := signer(t, sigName, kemName)
	kem, err := crypto.NewRegistry().GetKEM(kemName)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := kem.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	nk.KEMPublic = pub
	k, err := Build(nk, sign)
	if err != nil {
		t.Fatal(err)
	}
	return party{key: k, sign: sign, secret: priv}
}

func aeadID(t testing.TB, name string) crypto.AEADAlgo {
	t.Helper()
	a, ok := crypto.AEADByName(name)
	if !ok {
		t.Fatalf("no AEAD %s", name)
	}
	return a.ID
}

func compID(t testing.TB, name string) crypto.CompressionAlgo {
	t.Helper()
	c, ok := crypto.CompressionByName(name)
	if !ok {
		t.Fatalf("no compression %s", name)
	}
	return c.ID
}

var tMsg = t0.Add(time.Hour)

func encryptTo(t testing.TB, from party, data []byte, aead, comp string, armored bool, to ...party) []byte {
	t.Helper()
	var keys []*Key
	for _, p := range to {
		keys = append(keys, p.key)
	}
	var buf bytes.Buffer
	w, err := Encrypt(&buf, EncryptParams{
		Recipients: keys, AEAD: aeadID(t, aead), Compression: compID(t, comp),
		Signer: from.key.Primary, Sign: from.sign, Created: tMsg, Armor: armored,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func decryptAs(to party, signers []party, msg []byte) ([]byte, *MessageInfo, error) {
	var out bytes.Buffer
	info, err := Decrypt(bytes.NewReader(msg), &out, DecryptParams{
		Key: to.key, Secret: to.secret, Now: tMsg,
		Signer: func(fp Fingerprint) (PublicKey, error) {
			for _, s := range signers {
				if s.key.Primary.Fingerprint() == fp {
					return s.key.Primary, nil
				}
			}
			return PublicKey{}, errors.New("unknown signer")
		},
	})
	return out.Bytes(), info, err
}

func randomBytes(t testing.TB, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestMessageRoundTrip(t *testing.T) {
	alice := newParty(t, "ML-DSA-65", "ML-KEM-768")
	bob := newParty(t, "Hybrid-ML-DSA-65+Ed25519", "Hybrid-ML-KEM-768+X25519")
	carol := newParty(t, "ML-DSA-65", "Hybrid-ML-KEM-1024+X448")
	chunk := 1 << (chunkOctet + 6)
	sizes := []int{0, 1, chunk - 1, chunk, chunk + 1, 3*chunk + 17, partialSize - 1, partialSize, partialSize + 1}
	aeads := []string{"AES-256-GCM", "XChaCha20-Poly1305", "Tink-AES-256-SIV", "Tink-AES-256-GCM-SIV", "Tink-AES-256-CTR-HMAC-SHA256", "Serpent-256-EtM", "Threefish-1024-EtM", "Ascon-128", "Deoxys-II-256-128"}
	comps := []string{"None", "Zstd", "Gzip"}
	for i, n := range sizes {
		aead, comp := aeads[i%len(aeads)], comps[i%len(comps)]
		armored := i%2 == 0
		t.Run(fmt.Sprintf("%d/%s/%s/armor=%v", n, aead, comp, armored), func(t *testing.T) {
			data := randomBytes(t, n)
			msg := encryptTo(t, alice, data, aead, comp, armored, bob, carol)
			if armored != bytes.HasPrefix(msg, []byte("-----BEGIN "+MessageArmorType+"-----")) {
				t.Fatalf("armor = %v, message starts %.30q", armored, msg)
			}
			for _, to := range []party{bob, carol} {
				got, info, err := decryptAs(to, []party{alice}, msg)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, data) {
					t.Fatal("content differs")
				}
				if info.Signature.Issuer != alice.key.Primary.Fingerprint() || !info.Signature.Created.Equal(tMsg.Truncate(time.Second)) {
					t.Fatal("wrong signer or time")
				}
				if len(info.Signature.Recipients) != 2 || len(info.ID) != encryptedSaltSize {
					t.Fatalf("recipients %d, ID %d octets", len(info.Signature.Recipients), len(info.ID))
				}
			}
			if _, _, err := decryptAs(alice, []party{alice}, msg); !errors.Is(err, ErrNotForYou) {
				t.Fatalf("decrypted by a non-recipient: %v", err)
			}
		})
	}
}

// TestMessageEveryAEAD runs a short message through every usable AEAD.
func TestMessageEveryAEAD(t *testing.T) {
	alice := newParty(t, "ML-DSA-65", "ML-KEM-768")
	for _, a := range crypto.AEADAlgos() {
		if a.Status == crypto.Retired {
			continue
		}
		t.Run(a.Name, func(t *testing.T) {
			data := randomBytes(t, 70000)
			msg := encryptTo(t, alice, data, a.Name, "None", false, alice)
			got, _, err := decryptAs(alice, []party{alice}, msg)
			if err != nil || !bytes.Equal(got, data) {
				t.Fatalf("err=%v equal=%v", err, bytes.Equal(got, data))
			}
		})
	}
}

func TestMessageTamper(t *testing.T) {
	alice := newParty(t, "ML-DSA-65", "ML-KEM-768")
	data := randomBytes(t, 150000)
	msg := encryptTo(t, alice, data, "AES-256-GCM", "None", false, alice)
	// Every position in the first and last 2 KiB, and a stride through the
	// rest: any change must make Decrypt fail.
	var positions []int
	for i := 0; i < len(msg); i++ {
		if i < 2048 || i >= len(msg)-2048 || i%997 == 0 {
			positions = append(positions, i)
		}
	}
	for _, i := range positions {
		bad := bytes.Clone(msg)
		bad[i] ^= 0x01
		if _, _, err := decryptAs(alice, []party{alice}, bad); err == nil {
			t.Fatalf("flipping octet %d of %d went unnoticed", i, len(msg))
		}
	}
}

func TestMessageTruncation(t *testing.T) {
	alice := newParty(t, "ML-DSA-65", "ML-KEM-768")
	data := randomBytes(t, 3*(1<<(chunkOctet+6)))
	msg := encryptTo(t, alice, data, "ChaCha20-Poly1305", "None", false, alice)
	for n := 0; n < len(msg); n += 1 + n/7 {
		if _, _, err := decryptAs(alice, []party{alice}, msg[:n]); err == nil {
			t.Fatalf("message cut to %d of %d octets accepted", n, len(msg))
		}
	}
	if _, _, err := decryptAs(alice, []party{alice}, append(bytes.Clone(msg), 0xC0|tagPadding, 0)); err == nil {
		t.Fatal("trailing packet accepted")
	}
}

func TestMessageUnknownSigner(t *testing.T) {
	alice := newParty(t, "ML-DSA-65", "ML-KEM-768")
	bob := newParty(t, "ML-DSA-65", "ML-KEM-768")
	msg := encryptTo(t, alice, []byte("hi"), "AES-256-GCM", "Zstd", true, bob)
	if _, _, err := decryptAs(bob, nil, msg); err == nil {
		t.Fatal("message from an unknown signer accepted")
	}
	// A signer lookup that returns another key fails the issuer check.
	var out bytes.Buffer
	_, err := Decrypt(bytes.NewReader(msg), &out, DecryptParams{
		Key: bob.key, Secret: bob.secret, Now: tMsg,
		Signer: func(Fingerprint) (PublicKey, error) { return bob.key.Primary, nil },
	})
	if err == nil {
		t.Fatal("signature verified with the wrong key")
	}
}

func TestMessageCheckID(t *testing.T) {
	alice := newParty(t, "ML-DSA-65", "ML-KEM-768")
	msg := encryptTo(t, alice, []byte("hi"), "AES-256-GCM", "None", false, alice)
	var seen []byte
	var out bytes.Buffer
	stop := errors.New("replayed")
	_, err := Decrypt(bytes.NewReader(msg), &out, DecryptParams{
		Key: alice.key, Secret: alice.secret, Now: tMsg,
		CheckID: func(id []byte) error { seen = id; return stop },
		Signer:  func(Fingerprint) (PublicKey, error) { return alice.key.Primary, nil },
	})
	if !errors.Is(err, stop) || len(seen) != encryptedSaltSize || out.Len() != 0 {
		t.Fatalf("err=%v id=%d octets, output %d", err, len(seen), out.Len())
	}
}

func TestMessageSizeLimit(t *testing.T) {
	alice := newParty(t, "ML-DSA-65", "ML-KEM-768")
	data := make([]byte, 1<<20) // compresses to almost nothing
	msg := encryptTo(t, alice, data, "AES-256-GCM", "Zstd", false, alice)
	var out bytes.Buffer
	_, err := Decrypt(bytes.NewReader(msg), &out, DecryptParams{
		Key: alice.key, Secret: alice.secret, Now: tMsg, MaxSize: 1 << 19,
		Signer: func(Fingerprint) (PublicKey, error) { return alice.key.Primary, nil },
	})
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
}

func TestMessageFutureSignature(t *testing.T) {
	alice := newParty(t, "ML-DSA-65", "ML-KEM-768")
	msg := encryptTo(t, alice, []byte("hi"), "AES-256-GCM", "None", false, alice)
	var out bytes.Buffer
	_, err := Decrypt(bytes.NewReader(msg), &out, DecryptParams{
		Key: alice.key, Secret: alice.secret, Now: tMsg.Add(-MaxClockSkew - time.Minute),
		Signer: func(Fingerprint) (PublicKey, error) { return alice.key.Primary, nil },
	})
	if err == nil {
		t.Fatal("signature from the future accepted")
	}
}

// TestMessageReencrypted: bob decrypts alice's message to him and
// re-encrypts the same signed content to carol. Carol must refuse it, since
// the signature names bob only.
func TestMessageReencrypted(t *testing.T) {
	alice := newParty(t, "ML-DSA-65", "ML-KEM-768")
	bob := newParty(t, "ML-DSA-65", "ML-KEM-768")
	carol := newParty(t, "ML-DSA-65", "ML-KEM-768")
	msg := encryptTo(t, alice, []byte("for bob only"), "AES-256-GCM", "None", false, bob)

	inner := innerPackets(t, msg, bob)
	out := reencrypt(t, inner, carol)
	_, _, err := decryptAs(carol, []party{alice}, out)
	if err == nil {
		t.Fatal("a message re-encrypted to another recipient was accepted")
	}
}

func TestVaultRoundTrip(t *testing.T) {
	alice := newParty(t, "ML-DSA-65", "ML-KEM-768")
	owner := alice.key.Primary.Fingerprint()
	for _, n := range []int{0, 5, 1 << (chunkOctet + 6), 200000} {
		for _, comp := range []string{"None", "Zstd"} {
			data := randomBytes(t, n)
			var buf bytes.Buffer
			w, err := SealVault(&buf, owner, alice.secret, aeadID(t, "XAES-256-GCM"), compID(t, comp), n%2 == 0)
			if err != nil {
				t.Fatal(err)
			}
			w.Write(data)
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			if err := OpenVault(bytes.NewReader(buf.Bytes()), &out, owner, alice.secret, nil, 0); err != nil || !bytes.Equal(out.Bytes(), data) {
				t.Fatalf("%d/%s: err=%v equal=%v", n, comp, err, bytes.Equal(out.Bytes(), data))
			}
			if err := OpenVault(bytes.NewReader(buf.Bytes()), io.Discard, owner, randomBytes(t, len(alice.secret)), nil, 0); err == nil {
				t.Fatal("vault opened with another secret")
			}
			var other Fingerprint
			if err := OpenVault(bytes.NewReader(buf.Bytes()), io.Discard, other, alice.secret, nil, 0); err == nil {
				t.Fatal("vault opened as another owner")
			}
			raw := buf.Bytes()
			if n%2 != 0 {
				for i := 0; i < len(raw); i += 1 + i/5 {
					bad := bytes.Clone(raw)
					bad[i] ^= 0x80
					if err := OpenVault(bytes.NewReader(bad), io.Discard, owner, alice.secret, nil, 0); err == nil {
						t.Fatalf("vault with octet %d changed opened", i)
					}
				}
				if err := OpenVault(bytes.NewReader(raw[:len(raw)-1]), io.Discard, owner, alice.secret, nil, 0); err == nil {
					t.Fatal("truncated vault opened")
				}
			}
		}
	}
	// A message is not a vault and the other way round.
	msg := encryptTo(t, alice, []byte("x"), "AES-256-GCM", "None", false, alice)
	if err := OpenVault(bytes.NewReader(msg), io.Discard, owner, alice.secret, nil, 0); err == nil {
		t.Fatal("message opened as a vault")
	}
}

func TestPartialLengths(t *testing.T) {
	for _, n := range []int{0, 1, 511, 512, partialSize - 1, partialSize, partialSize + 1, 3*partialSize + 5} {
		data := randomBytes(t, n)
		var buf bytes.Buffer
		pw := newPacketWriter(&buf, tagLiteral)
		// Odd write sizes exercise the buffering.
		for rest := data; len(rest) > 0; {
			k := min(len(rest), 7777)
			pw.Write(rest[:k])
			rest = rest[k:]
		}
		if err := pw.Close(); err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(&buf)
		tag, body, err := readHeader(br)
		if err != nil || tag != tagLiteral {
			t.Fatalf("%d: tag %d, err %v", n, tag, err)
		}
		got, err := io.ReadAll(body)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("%d: err=%v equal=%v", n, err, bytes.Equal(got, data))
		}
		if _, _, err := readHeader(br); err != io.EOF {
			t.Fatalf("%d: data after the packet: %v", n, err)
		}
	}
	// Partial lengths are refused outside data packets, and a first part
	// under 512 octets is refused.
	for name, b := range map[string][]byte{
		"partial PKESK":       append([]byte{0xC0 | tagPKESK, 224 + 9}, make([]byte, 600)...),
		"short first partial": append([]byte{0xC0 | tagLiteral, 224 + 8}, make([]byte, 300)...),
	} {
		_, body, err := readHeader(bufio.NewReader(bytes.NewReader(b)))
		if err == nil {
			_, err = io.ReadAll(body)
		}
		if err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// TestEncryptedChunkOrder swaps, drops and duplicates whole chunks of an
// encrypted data packet: each chunk's nonce carries its index (for the Tink
// AEADs, through the associated data), so every change fails.
func TestEncryptedChunkOrder(t *testing.T) {
	for _, name := range []string{"AES-256-GCM", "Tink-AES-256-GCM-SIV", "Tink-AES-256-CTR-HMAC-SHA256", "Tink-AES-256-SIV"} {
		t.Run(name, func(t *testing.T) { testChunkOrder(t, name) })
	}
}

func testChunkOrder(t *testing.T, aeadName string) {
	key := randomBytes(t, SessionKeySize)
	data := randomBytes(t, 3*(1<<(chunkOctet+6)))
	var buf bytes.Buffer
	enc, err := NewEncryptedWriter(&buf, aeadID(t, aeadName), key)
	if err != nil {
		t.Fatal(err)
	}
	enc.Write(data)
	if err := enc.Close(); err != nil {
		t.Fatal(err)
	}
	_, body, err := readHeader(bufio.NewReader(&buf))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(body)
	if err != nil {
		t.Fatal(err)
	}
	const hdr = 3 + encryptedSaltSize
	st, err := newAEADState(aeadID(t, aeadName), chunkOctet, key, make([]byte, encryptedSaltSize))
	if err != nil {
		t.Fatal(err)
	}
	ct := (1 << (chunkOctet + 6)) + st.overhead
	c := func(i int) []byte { return raw[hdr+i*ct : hdr+(i+1)*ct] }
	final := raw[hdr+3*ct:]
	open := func(parts ...[]byte) error {
		var framed bytes.Buffer
		pw := newPacketWriter(&framed, tagEncrypted)
		pw.Write(raw[:hdr])
		for _, p := range parts {
			pw.Write(p)
		}
		pw.Close()
		_, b, err := readHeader(bufio.NewReader(&framed))
		if err != nil {
			return err
		}
		h, err := readEncryptedHeader(b)
		if err != nil {
			return err
		}
		er, err := newEncryptedReader(b, h, key)
		if err != nil {
			return err
		}
		_, err = io.ReadAll(er)
		return err
	}
	if err := open(c(0), c(1), c(2), final); err != nil {
		t.Fatalf("unchanged chunks: %v", err)
	}
	for name, parts := range map[string][][]byte{
		"swapped":      {c(1), c(0), c(2), final},
		"dropped last": {c(0), c(1), final},
		"dropped mid":  {c(0), c(2), final},
		"duplicated":   {c(0), c(0), c(1), c(2), final},
		"no final tag": {c(0), c(1), c(2)},
	} {
		if err := open(parts...); err == nil {
			t.Errorf("%s chunks accepted", name)
		}
	}
}

// innerPackets decrypts msg as to and returns the packets inside the
// encrypted data, as a recipient can.
func innerPackets(t testing.TB, msg []byte, to party) []byte {
	t.Helper()
	br, err := openInput(bytes.NewReader(msg))
	if err != nil {
		t.Fatal(err)
	}
	_, raw, err := readSmallPacket(br)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := parsePKESK(raw)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := pk.Decrypt(to.key.Subkey, to.secret)
	if err != nil {
		t.Fatal(err)
	}
	_, body, err := readHeader(br)
	if err != nil {
		t.Fatal(err)
	}
	hdr, err := readEncryptedHeader(body)
	if err != nil {
		t.Fatal(err)
	}
	er, err := newEncryptedReader(body, hdr, sk)
	if err != nil {
		t.Fatal(err)
	}
	inner, err := io.ReadAll(er)
	if err != nil {
		t.Fatal(err)
	}
	return inner
}

// reencrypt encrypts inner packets to to under a new session key, as
// anyone holding to's public key can.
func reencrypt(t testing.TB, inner []byte, to party) []byte {
	t.Helper()
	key := randomBytes(t, SessionKeySize)
	pk, err := NewPKESK(to.key.Subkey, key)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	out.Write(appendPacket(nil, tagPKESK, pk.body()))
	enc, err := NewEncryptedWriter(&out, aeadID(t, "AES-256-GCM"), key)
	if err != nil {
		t.Fatal(err)
	}
	enc.Write(inner)
	if err := enc.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// TestMessageForgedInside changes the signed packets and encrypts them
// validly to the recipient: only the signature can catch these.
func TestMessageForgedInside(t *testing.T) {
	alice := newParty(t, "ML-DSA-65", "ML-KEM-768")
	bob := newParty(t, "ML-DSA-65", "ML-KEM-768")
	content := []byte("pay 10 to carol")
	inner := innerPackets(t, encryptTo(t, alice, content, "AES-256-GCM", "None", false, bob), bob)
	if _, _, err := decryptAs(bob, []party{alice}, reencrypt(t, inner, bob)); err != nil {
		t.Fatalf("unchanged inner packets: %v", err)
	}
	i := bytes.Index(inner, content)
	if i < 0 {
		t.Fatal("content not found")
	}
	changed := bytes.Clone(inner)
	changed[i+4] = '9'
	sigValueEnd := bytes.Clone(inner)
	sigValueEnd[len(sigValueEnd)-1] ^= 1
	br := bufio.NewReader(bytes.NewReader(inner))
	_, ops, _ := readSmallPacket(br)
	opsLen := len(appendPacket(nil, tagOnePass, ops))
	for name, b := range map[string][]byte{
		"content":           changed,
		"signature value":   sigValueEnd,
		"packet after":      append(bytes.Clone(inner), appendPacket(nil, tagPadding, []byte{0})...),
		"no one-pass":       inner[opsLen:],
		"signature dropped": inner[:i+len(content)],
		"one-pass twice":    append(inner[:opsLen:opsLen], inner...),
	} {
		if _, _, err := decryptAs(bob, []party{alice}, reencrypt(t, b, bob)); err == nil {
			t.Errorf("forged message (%s) accepted", name)
		}
	}
}

// TestEncryptedGolden pins the encrypted data packet for a fixed session key
// and salt.
func TestEncryptedGolden(t *testing.T) {
	saved := randReader
	randReader = fixedReader(0x5A)
	defer func() { randReader = saved }()
	key := bytes.Repeat([]byte{7}, SessionKeySize)
	var buf bytes.Buffer
	enc, err := NewEncryptedWriter(&buf, aeadID(t, "AES-256-GCM"), key)
	if err != nil {
		t.Fatal(err)
	}
	enc.Write(bytes.Repeat([]byte("PQPG"), 20000)) // two chunks
	if err := enc.Close(); err != nil {
		t.Fatal(err)
	}
	sum := sha3.Sum256(buf.Bytes())
	got := fmt.Sprintf("%d %x", buf.Len(), sum)
	golden := filepath.Join("testdata", "encrypted-v4.golden")
	if *update {
		if err := os.WriteFile(golden, []byte(got+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if got != strings.TrimSpace(string(want)) {
		t.Fatalf("encrypted data = %s, want %s", got, want)
	}
}

func TestPKESKRefusesOtherKey(t *testing.T) {
	alice := newParty(t, "ML-DSA-65", "ML-KEM-768")
	bob := newParty(t, "ML-DSA-65", "ML-KEM-768")
	key := randomBytes(t, SessionKeySize)
	pk, err := NewPKESK(alice.key.Subkey, key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := pk.Decrypt(alice.key.Subkey, alice.secret)
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("own key: err=%v", err)
	}
	if _, err := pk.Decrypt(bob.key.Subkey, bob.secret); err == nil || errors.Is(err, ErrDecrypt) {
		t.Fatalf("another key: err=%v, want a not-for-this-key error", err)
	}
	pk2, err := parsePKESK(pk.body())
	if err != nil || pk2.Recipient != pk.Recipient || !bytes.Equal(pk2.Ciphertext, pk.Ciphertext) {
		t.Fatalf("reparse: %v", err)
	}
}

func TestDecryptRefusesUnacceptedAEAD(t *testing.T) {
	alice := newParty(t, "ML-DSA-65", "ML-KEM-768")
	msg := encryptTo(t, alice, []byte("x"), "Ascon-128", "None", false, alice)
	var out bytes.Buffer
	_, err := Decrypt(bytes.NewReader(msg), &out, DecryptParams{
		Key: alice.key, Secret: alice.secret, Now: tMsg, AEADs: []crypto.AEADAlgo{aeadID(t, "AES-256-GCM")},
		Signer: func(Fingerprint) (PublicKey, error) { return alice.key.Primary, nil },
	})
	if err == nil {
		t.Fatal("message with an AEAD the key does not accept opened")
	}
	owner := alice.key.Primary.Fingerprint()
	var v bytes.Buffer
	w, _ := SealVault(&v, owner, alice.secret, aeadID(t, "Ascon-128"), compID(t, "None"), false)
	w.Close()
	if err := OpenVault(bytes.NewReader(v.Bytes()), io.Discard, owner, alice.secret, []crypto.AEADAlgo{aeadID(t, "AES-256-GCM")}, 0); err == nil {
		t.Fatal("vault with an AEAD the key does not accept opened")
	}
}

// nested wraps the literal data packet of a message's inner packets in
// layers of compression. The signature covers the content only, so it
// stays valid.
func nested(t testing.TB, inner []byte, layers int) []byte {
	t.Helper()
	split := func(b []byte) (body, rest []byte) {
		br := bufio.NewReader(bytes.NewReader(b))
		_, r, err := readHeader(br)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadAll(r); err != nil {
			t.Fatal(err)
		}
		rest, err = io.ReadAll(br)
		if err != nil {
			t.Fatal(err)
		}
		return b[:len(b)-len(rest)], rest
	}
	onePass, rest := split(inner)
	lit, sig := split(rest)
	zw, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	for range layers {
		lit = appendPacket(nil, tagCompressed, zw.EncodeAll(lit, []byte{byte(compID(t, "Zstd"))}))
	}
	return append(append(bytes.Clone(onePass), lit...), sig...)
}

// TestNestedCompression: one layer of compression opens, more are refused.
// Each would cost memory before the signature is checked.
func TestNestedCompression(t *testing.T) {
	alice := newParty(t, "ML-DSA-65", "ML-KEM-768")
	inner := innerPackets(t, encryptTo(t, alice, []byte("hello"), "AES-256-GCM", "None", false, alice), alice)
	for _, layers := range []int{0, 1, 2, 3, 500} {
		out, _, err := decryptAs(alice, []party{alice}, reencrypt(t, nested(t, inner, layers), alice))
		if layers <= 1 {
			if err != nil || string(out) != "hello" {
				t.Errorf("%d layers: %q, %v", layers, out, err)
			}
		} else if err == nil || !strings.Contains(err.Error(), "compressed data inside compressed data") {
			t.Errorf("%d layers: %v", layers, err)
		}
	}
}

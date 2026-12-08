package pqkey

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gh4rib/pqpg/internal/crypto"
)

var update = flag.Bool("update", false, "rewrite the golden files")

var (
	t0      = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	testUID = "Alice (test) <alice@example.org>"
)

func algo(t testing.TB, name string) crypto.PubKeyAlgo {
	t.Helper()
	info, ok := crypto.PubKeyByName(name)
	if !ok {
		t.Fatalf("no algorithm %s", name)
	}
	return info.ID
}

func prefs(t testing.TB) ([]crypto.AEADAlgo, []crypto.HashAlgo, []crypto.CompressionAlgo) {
	t.Helper()
	a, _ := crypto.AEADByName("AES-256-GCM")
	h, _ := crypto.HashByName("SHA3-512")
	c, _ := crypto.CompressionByName("Zstd")
	return []crypto.AEADAlgo{a.ID}, []crypto.HashAlgo{h.ID}, []crypto.CompressionAlgo{c.ID}
}

// signer returns a NewKey with fresh keys of the given algorithms and the
// primary key's SignFunc. Stateful keys advance their private key.
func signer(t testing.TB, sigName, kemName string) (NewKey, SignFunc) {
	t.Helper()
	reg := crypto.NewRegistry()
	kem, err := reg.GetKEM(kemName)
	if err != nil {
		t.Fatal(err)
	}
	kemPub, _, err := kem.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	a, h, c := prefs(t)
	nk := NewKey{Created: t0, Sign: algo(t, sigName), KEM: algo(t, kemName), KEMPublic: kemPub, UserID: testUID,
		Lifetime: 365 * 24 * time.Hour, AEAD: a, Hash: h, Compression: c}
	var sign SignFunc
	if info, _ := crypto.PubKeyByName(sigName); info.Stateful {
		s, err := reg.GetStatefulDSA(sigName)
		if err != nil {
			t.Fatal(err)
		}
		pub, priv, err := s.GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		nk.SignPublic = pub
		sign = func(m []byte) ([]byte, error) {
			sig, next, err := s.Sign(priv, m, "")
			priv = next
			return sig, err
		}
	} else {
		d, err := reg.GetDSA(sigName)
		if err != nil {
			t.Fatal(err)
		}
		pub, priv, err := d.GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		nk.SignPublic = pub
		sign = func(m []byte) ([]byte, error) { return d.Sign(priv, m) }
	}
	return nk, sign
}

func build(t testing.TB, sigName, kemName string) (*Key, SignFunc) {
	t.Helper()
	nk, sign := signer(t, sigName, kemName)
	k, err := Build(nk, sign)
	if err != nil {
		t.Fatal(err)
	}
	return k, sign
}

func reparse(t testing.TB, k *Key) *Key {
	t.Helper()
	armored, err := Armor(k.Encode())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(armored, []byte("-----BEGIN "+ArmorType+"-----")) {
		t.Fatalf("armor header: %.40q", armored)
	}
	raw, err := Dearmor(armored)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return k2
}

func TestBuildRoundTrip(t *testing.T) {
	for _, c := range [][2]string{
		{"Hybrid-ML-DSA-65+Ed25519", "Hybrid-ML-KEM-768+X25519"},
		{"ML-DSA-65", "ML-KEM-768"},
		{"LMS_H10_W2", "Hybrid-ML-KEM-1024+X448"},
	} {
		t.Run(c[0], func(t *testing.T) {
			k, _ := build(t, c[0], c[1])
			k2 := reparse(t, k)
			if !bytes.Equal(k2.Encode(), k.Encode()) {
				t.Fatal("encoding changed across a round trip")
			}
			info, err := k2.Verify()
			if err != nil {
				t.Fatal(err)
			}
			a, h, comp := prefs(t)
			if info.Fingerprint != k.Primary.Fingerprint() || !info.Created.Equal(t0) ||
				!info.Expires.Equal(t0.Add(365*24*time.Hour)) || info.UserID != testUID ||
				info.Sign != algo(t, c[0]) || info.KEM != algo(t, c[1]) ||
				fmt.Sprint(info.AEAD, info.Hash, info.Compression) != fmt.Sprint(a, h, comp) || len(info.Revocations) != 0 {
				t.Errorf("info %+v", info)
			}
			if err := info.UsableNow(t0.Add(time.Hour)); err != nil {
				t.Error(err)
			}
			if err := info.UsableNow(t0.Add(366 * 24 * time.Hour)); !errors.Is(err, ErrExpired) {
				t.Errorf("after expiry: %v", err)
			}
			if err := info.ValidAt(t0.Add(-time.Second)); !errors.Is(err, ErrNotCreated) {
				t.Errorf("before creation: %v", err)
			}
		})
	}
}

func TestFingerprintString(t *testing.T) {
	var fp Fingerprint
	for i := range fp {
		fp[i] = byte(i)
	}
	want := "0001 0203 0405 0607 0809 0A0B 0C0D 0E0F 1011 1213 1415 1617 1819 1A1B 1C1D 1E1F"
	if fp.String() != want {
		t.Errorf("%s", fp)
	}
}

// TestTamper flips bytes all over a key: each change must make Parse or
// Verify fail.
func TestTamper(t *testing.T) {
	k, _ := build(t, "Hybrid-ML-DSA-65+Ed25519", "Hybrid-ML-KEM-768+X25519")
	enc := k.Encode()
	// Every octet of each packet's header and first 128 body octets (key
	// fields, signature fields, subpackets and salt); every 7th octet of the
	// key material and signature values after them.
	var offsets []int
	for pos := 0; pos < len(enc); {
		n, used, err := readLength(enc[pos+1:])
		if err != nil {
			t.Fatal(err)
		}
		body := pos + 1 + used
		for i := pos; i < body+n; i++ {
			if i < body+128 || (i-body)%7 == 0 {
				offsets = append(offsets, i)
			}
		}
		pos = body + n
	}
	for _, i := range offsets {
		b := bytes.Clone(enc)
		b[i] ^= 0x01
		k2, err := Parse(b)
		if err != nil {
			continue
		}
		if _, err := k2.Verify(); err == nil {
			t.Fatalf("flipping byte %d still verifies", i)
		}
	}
	for n := 0; n < len(enc); n += 97 {
		if k2, err := Parse(enc[:n]); err == nil {
			if _, err := k2.Verify(); err == nil {
				t.Fatalf("truncated to %d octets verifies", n)
			}
		}
	}
}

func TestSignatureSwaps(t *testing.T) {
	alice, _ := build(t, "Hybrid-ML-DSA-65+Ed25519", "Hybrid-ML-KEM-768+X25519")
	bob, _ := build(t, "Hybrid-ML-DSA-65+Ed25519", "Hybrid-ML-KEM-768+X25519")

	// Bob's subkey with Alice's binding, and Alice's user ID with Bob's
	// certification, must not verify.
	k := *alice
	k.Subkey = bob.Subkey
	if _, err := k.Verify(); err == nil {
		t.Error("Alice's binding verified Bob's subkey")
	}
	k = *alice
	k.UserIDSigs = bob.UserIDSigs
	if _, err := k.Verify(); err == nil {
		t.Error("Bob's certification verified on Alice's key")
	}
	k = *alice
	k.UserID = "Mallory <mallory@example.org>"
	if _, err := k.Verify(); err == nil {
		t.Error("a changed user ID verified")
	}
	// A binding signature in the direct-key place must be refused.
	k = *alice
	k.DirectSigs = append([]*Signature{}, alice.SubkeySigs...)
	if k2, err := Parse(k.Encode()); err == nil {
		t.Errorf("subkey binding on the primary key parsed: %+v", k2.DirectSigs)
	}
}

func TestRevocation(t *testing.T) {
	k, sign := build(t, "Hybrid-ML-DSA-65+Ed25519", "Hybrid-ML-KEM-768+X25519")
	other, otherSign := build(t, "Hybrid-ML-DSA-65+Ed25519", "Hybrid-ML-KEM-768+X25519")
	contact := reparse(t, k)

	at := t0.Add(48 * time.Hour)
	if _, err := k.Revoke(ReasonSuperseded, "line\nbreak", at, sign); err == nil {
		t.Error("multi-line revocation text accepted")
	}
	sig, err := k.Revoke(ReasonSuperseded, "new key", at, sign)
	if err != nil {
		t.Fatal(err)
	}
	info, err := reparse(t, k).Verify()
	if err != nil {
		t.Fatal(err)
	}
	if len(info.Revocations) != 1 || info.Revocations[0].Reason != ReasonSuperseded || info.Revocations[0].Text != "new key" || !info.Revocations[0].Created.Equal(at) {
		t.Fatalf("revocations %+v", info.Revocations)
	}
	// Soft: earlier signatures stay valid, later ones and new use do not.
	if err := info.ValidAt(at.Add(-time.Hour)); err != nil {
		t.Errorf("before a soft revocation: %v", err)
	}
	if err := info.ValidAt(at); !errors.Is(err, ErrRevoked) {
		t.Errorf("at a soft revocation: %v", err)
	}
	if err := info.UsableNow(t0.Add(time.Hour)); !errors.Is(err, ErrRevoked) {
		t.Errorf("use of a revoked key: %v", err)
	}

	// The certificate applies to a contact copy, once.
	cert := k.RevocationCertificate(sig)
	if _, err := other.ApplyRevocationCertificate(cert); !errors.Is(err, ErrNoValidRevocation) {
		t.Errorf("another key took the certificate: %v", err)
	}
	if n, err := contact.ApplyRevocationCertificate(cert); err != nil || n != 1 || len(contact.Revocations) != 1 {
		t.Fatalf("apply: %d, %v", n, err)
	}
	if _, err := contact.ApplyRevocationCertificate(cert); err != nil || len(contact.Revocations) != 1 {
		t.Errorf("second apply: %v, %d revocations", err, len(contact.Revocations))
	}
	// A revocation by another key, even with this key's packet in front.
	if _, err := k.Revoke(ReasonCompromised, "", at, otherSign); err == nil || len(k.Revocations) != 1 {
		t.Errorf("Revoke took another key's signer: %v", err)
	}
	reason := ReasonCompromised
	forged, err := newSignature(sigTemplate{typ: SigKeyRevocation, reason: &reason}, at, k.Primary, "", nil, otherSign)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := contact.ApplyRevocationCertificate(k.RevocationCertificate(forged)); !errors.Is(err, ErrNoValidRevocation) {
		t.Errorf("forged revocation applied: %v", err)
	}

	// Hard: every signature is void.
	if _, err := k.Revoke(ReasonCompromised, "", at, sign); err != nil {
		t.Fatal(err)
	}
	info, err = reparse(t, k).Verify()
	if err != nil {
		t.Fatal(err)
	}
	if err := info.ValidAt(t0.Add(time.Second)); !errors.Is(err, ErrRevoked) {
		t.Errorf("before a hard revocation: %v", err)
	}

	// Merge takes new revocations from a newer copy of the same key only.
	fresh := reparse(t, contact)
	fresh.Revocations = nil
	if n, err := fresh.Merge(k); err != nil || n != 2 {
		t.Errorf("merge: %d, %v", n, err)
	}
	if _, err := fresh.Merge(other); err == nil {
		t.Error("merged another key")
	}
}

func TestUserID(t *testing.T) {
	for _, c := range []struct{ name, comment, email string }{
		{"Alice", "", "alice@example.org"},
		{"Alice Smith", "work", "a@b.c"},
		{"Ünïcødé", "x y", "u@example.org"},
	} {
		id, err := JoinUserID(c.name, c.comment, c.email)
		if err != nil {
			t.Fatal(err)
		}
		n, cm, e, err := SplitUserID(id)
		if err != nil || n != c.name || cm != c.comment || e != c.email {
			t.Errorf("%q: %q %q %q %v", id, n, cm, e, err)
		}
	}
	for _, c := range [][3]string{
		{"", "", "a@b"}, {"A", "", ""}, {"A", "", "nomail"}, {"A<", "", "a@b"}, {"A", "c)", "a@b"},
		{"A", "", "a@b>"}, {"A\n", "", "a@b"}, {"A", "(", "a@b"}, {"A\x7f", "", "a@b"},
	} {
		if id, err := JoinUserID(c[0], c[1], c[2]); err == nil {
			t.Errorf("JoinUserID(%q) = %q", c, id)
		}
	}
}

func TestBuildRefuses(t *testing.T) {
	nk, sign := signer(t, "ML-DSA-65", "ML-KEM-768")
	for name, mod := range map[string]func(*NewKey){
		"short key":     func(n *NewKey) { n.SignPublic = n.SignPublic[1:] },
		"KEM as signer": func(n *NewKey) { n.Sign = n.KEM },
		"signer as KEM": func(n *NewKey) { n.KEM = n.Sign },
		"unknown":       func(n *NewKey) { n.Sign = 0xFFFF },
		"negative life": func(n *NewKey) { n.Lifetime = -time.Hour },
		"long life":     func(n *NewKey) { n.Lifetime = MaxLifetime + time.Second },
		"no AEAD":       func(n *NewKey) { n.AEAD = nil },
		"bad user ID":   func(n *NewKey) { n.UserID = "nobody" },
		"before 1970":   func(n *NewKey) { n.Created = time.Unix(-1, 0) },
		"empty KEM key": func(n *NewKey) { n.KEMPublic = nil },
		"retired KEM":   func(n *NewKey) { n.KEM = algo(t, "Hybrid-Oqs-BIKE-L1+X25519") },
	} {
		n := nk
		mod(&n)
		if _, err := Build(n, sign); err == nil {
			t.Errorf("%s: built", name)
		}
	}
	failing := func([]byte) ([]byte, error) { return nil, errors.New("no") }
	if _, err := Build(nk, failing); err == nil {
		t.Error("built with a failing signer")
	}
}

func TestDearmor(t *testing.T) {
	if b, err := Dearmor([]byte{0xC6, 1, 2}); err != nil || !bytes.Equal(b, []byte{0xC6, 1, 2}) {
		t.Errorf("binary input: %x, %v", b, err)
	}
	pgp := "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nxgo=\n-----END PGP PUBLIC KEY BLOCK-----\n"
	if _, err := Dearmor([]byte(pgp)); !errors.Is(err, ErrMalformed) {
		t.Errorf("OpenPGP armor: %v", err)
	}
}

func TestParseRefuses(t *testing.T) {
	k, _ := build(t, "ML-DSA-65", "ML-KEM-768")
	enc := k.Encode()
	pkts, err := parsePackets(enc)
	if err != nil {
		t.Fatal(err)
	}
	join := func(ps []packet) []byte {
		var b []byte
		for _, p := range ps {
			b = appendPacket(b, p.tag, p.body)
		}
		return b
	}
	cases := map[string][]byte{
		"empty":             nil,
		"old-format header": append([]byte{0x99}, enc[1:]...),
		"partial length":    {0xC6, 0xE0},
		"long length form":  {0xC6, 0xFF, 0, 0, 0, 1, 0},
		"trailing packet":   append(bytes.Clone(enc), join(pkts[1:2])...),
		"two user IDs":      join(append(append(append([]packet{}, pkts[:3]...), pkts[2:4]...), pkts[4:]...)),
		"no subkey":         join(pkts[:4]),
		"subkey first":      join(append([]packet{pkts[4]}, pkts...)),
	}
	for name, b := range cases {
		if _, err := Parse(b); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

// fixedReader is an endless stream of one octet.
type fixedReader byte

func (r fixedReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(r)
	}
	return len(p), nil
}

// TestGolden pins the encoding and the signed messages of a key built with
// fixed key material, salts and signature values.
func TestGolden(t *testing.T) {
	old := randReader
	randReader = fixedReader(0x5A)
	defer func() { randReader = old }()

	reg := crypto.NewRegistry()
	d, _ := reg.GetDSA("ML-DSA-65")
	kem, _ := reg.GetKEM("ML-KEM-768")
	a, h, c := prefs(t)
	nk := NewKey{
		Created: t0, Sign: algo(t, "ML-DSA-65"), SignPublic: bytes.Repeat([]byte{0x11}, d.PublicKeySize()),
		KEM: algo(t, "ML-KEM-768"), KEMPublic: bytes.Repeat([]byte{0x22}, kem.PublicKeySize()),
		UserID: testUID, Lifetime: 3 * 365 * 24 * time.Hour, AEAD: a, Hash: h, Compression: c,
	}
	var out strings.Builder
	n := 0
	sign := func(m []byte) ([]byte, error) {
		n++
		fmt.Fprintf(&out, "message %d: %s\n", n, hex.EncodeToString(m))
		return bytes.Repeat([]byte{byte(0x30 + n)}, 8), nil
	}
	k, err := Build(nk, sign)
	if err != nil {
		t.Fatal(err)
	}
	reason := ReasonCompromised
	rev, err := newSignature(sigTemplate{typ: SigKeyRevocation, reason: &reason, reasonText: "test"}, t0.Add(time.Hour), k.Primary, "", nil, sign)
	if err != nil {
		t.Fatal(err)
	}
	k.Revocations = append(k.Revocations, rev)
	enc := k.Encode()
	fmt.Fprintf(&out, "fingerprint: %s\n", k.Primary.Fingerprint())
	fmt.Fprintf(&out, "key sha256: %x\n", sha256.Sum256(enc))
	// Everything but the long key material, in full.
	for _, p := range mustPackets(t, enc) {
		body := p.body
		if p.tag == tagPublicKey || p.tag == tagPublicSubkey {
			body = body[:11]
		}
		fmt.Fprintf(&out, "packet %d (%d octets): %x\n", p.tag, len(p.body), body)
	}

	path := filepath.Join("testdata", "key-v2.golden")
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(out.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update)", err)
	}
	if out.String() != string(want) {
		t.Errorf("key v2 encoding changed; diff against %s:\n%s", path, out.String())
	}
	k2, err := Parse(enc)
	if err != nil || !bytes.Equal(k2.Encode(), enc) {
		t.Fatalf("golden key does not reparse: %v", err)
	}
}

func mustPackets(t *testing.T, b []byte) []packet {
	t.Helper()
	p, err := parsePackets(b)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestSelfSignatureContents signs, with the key's own signer, self-signatures
// that verify cryptographically but lack or misuse what their type needs.
func TestSelfSignatureContents(t *testing.T) {
	k, sign := build(t, "ML-DSA-65", "ML-KEM-768")
	a, h, _ := prefs(t)
	reason := ReasonRetired
	at := t0.Add(time.Minute)
	for name, c := range map[string]struct {
		tmpl  sigTemplate
		place func(*Key, *Signature)
	}{
		"binding without flags": {sigTemplate{typ: SigSubkeyBinding},
			func(k *Key, s *Signature) { k.SubkeySigs = append(k.SubkeySigs, s) }},
		"binding marks signing": {sigTemplate{typ: SigSubkeyBinding, flags: FlagSign},
			func(k *Key, s *Signature) { k.SubkeySigs = append(k.SubkeySigs, s) }},
		"binding with expiry": {sigTemplate{typ: SigSubkeyBinding, flags: FlagEncryptComms | FlagEncryptStored, lifetime: 60},
			func(k *Key, s *Signature) { k.SubkeySigs = append(k.SubkeySigs, s) }},
		"direct without preferences": {sigTemplate{typ: SigDirectKey, flags: FlagCertify | FlagSign},
			func(k *Key, s *Signature) { k.DirectSigs = append(k.DirectSigs, s) }},
		"direct marks encryption": {sigTemplate{typ: SigDirectKey, flags: FlagEncryptComms, prefAEAD: a, prefHash: h},
			func(k *Key, s *Signature) { k.DirectSigs = append(k.DirectSigs, s) }},
		"direct with a reason": {sigTemplate{typ: SigDirectKey, flags: FlagCertify | FlagSign, prefAEAD: a, prefHash: h, reason: &reason},
			func(k *Key, s *Signature) { k.DirectSigs = append(k.DirectSigs, s) }},
		"certification with flags": {sigTemplate{typ: SigPositiveCert, flags: FlagSign},
			func(k *Key, s *Signature) { k.UserIDSigs = append(k.UserIDSigs, s) }},
		"revocation with flags": {sigTemplate{typ: SigKeyRevocation, flags: FlagSign, reason: &reason},
			func(k *Key, s *Signature) { k.Revocations = append(k.Revocations, s) }},
	} {
		var uid string
		var sub *PublicKey
		switch c.tmpl.typ {
		case SigPositiveCert:
			uid = k.UserID
		case SigSubkeyBinding:
			sub = &k.Subkey
		}
		s, err := newSignature(c.tmpl, at, k.Primary, uid, sub, sign)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.verify(k.Primary, uid, sub); err != nil {
			t.Fatalf("%s: does not verify: %v", name, err)
		}
		bad := *k
		c.place(&bad, s)
		if _, err := reparse(t, &bad).Verify(); err == nil {
			t.Errorf("%s: key verified", name)
		}
	}
	if _, err := k.Verify(); err != nil {
		t.Fatal(err)
	}
}

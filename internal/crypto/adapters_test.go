package crypto

import (
	"bytes"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"testing"
)

// TestXOFKnownAnswers: each hash against the standard library or the
// published digest of a short input.
func TestXOFKnownAnswers(t *testing.T) {
	msg := []byte("The quick brown fox")
	sha512Sum := sha512.Sum512(msg)
	sha3256, sha3384, sha3512 := sha3.Sum256(msg), sha3.Sum384(msg), sha3.Sum512(msg)
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, c := range []struct {
		name     string
		in, want []byte
	}{
		{"SHA-512", msg, sha512Sum[:]},
		{"SHA3-256", msg, sha3256[:]},
		{"SHA3-384", msg, sha3384[:]},
		{"SHA3-512", msg, sha3512[:]},
		{"SHAKE128", msg, sha3.SumSHAKE128(msg, 100)},
		{"SHAKE256", msg, sha3.SumSHAKE256(msg, 100)},
		{"BLAKE3-512", nil, unhex("af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262")},
		{"KangarooTwelve", nil, unhex("1ac2d450fc3b4205d19da7bfca1b37513c0803577ac7167f06fe2ce1f0ef39e5")},
		// Not the empty input: aead/skein gets a new hash that nothing was
		// written to wrong (PQPG always writes something).
		{"Skein-256", []byte{0xff}, unhex("0b98dcd198ea0e50a7a244c444e25c23da30c10fc9a1f270a6637f1f34e67ed2")},
		{"Skein-512", []byte{0xff}, unhex("71b7bce6fe6452227b9ced6014249e5bf9a9754c3ad618ccc4e0aae16b316cc8ca698d864307ed3e80b6ef1570812ac5272dc409b5a012df2a579102f340617a")},
		{"Skein-1024", []byte{0xff}, unhex("e62c05802ea0152407cdd8787fda9e35703de862a4fbc119cff8590afe79250bccc8b3faf1bd2422ab5c0d263fb2f8afb3f796f048000381531b6f00d85161bc0fff4bef2486b1ebcd3773fabf50ad4ad5639af9040e3f29c6c931301bf79832e9da09857e831e82ef8b4691c235656515d437d2bda33bcec001c67ffde15ba8")},
	} {
		x, err := NewRegistry().GetXOF(c.name)
		if err != nil {
			t.Fatal(err)
		}
		if got := x.Derive(c.in, len(c.want)); !bytes.Equal(got, c.want) {
			t.Errorf("%s = %x, want %x", c.name, got, c.want)
		}
	}
}

// TestXOFInterface: for every hash, however the input gets in, the output is
// the same, and Derive resets the instance.
func TestXOFInterface(t *testing.T) {
	for _, info := range HashAlgos() {
		x, err := NewRegistry().GetXOF(info.Name)
		if err != nil {
			t.Fatal(err)
		}
		if x.Name() == "" {
			t.Errorf("%s has no name", info.Name)
		}
		if got, ok := HashByID(info.ID); !ok || got.Name != info.Name {
			t.Errorf("%s: HashByID = %v", info.Name, got)
		}
		want := x.Derive([]byte("ab"), 300)
		if bytes.Equal(want[:150], want[150:]) || bytes.Contains(want, make([]byte, 16)) {
			t.Errorf("%s: long output repeats or is padded", info.Name)
		}
		if _, err := x.Write([]byte("a")); err != nil {
			t.Fatal(err)
		}
		if got := x.Derive([]byte("b"), 300); !bytes.Equal(got, want) {
			t.Errorf("%s: Write then Derive differs", info.Name)
		}
		if _, err := x.NewWriter().Write([]byte("ab")); err != nil {
			t.Fatal(err)
		}
		if got := x.Derive(nil, 300); !bytes.Equal(got, want) {
			t.Errorf("%s: NewWriter differs", info.Name)
		}
		if bytes.Equal(x.Derive(nil, 32), x.Derive([]byte{0}, 32)) {
			t.Errorf("%s ignores its input", info.Name)
		}
	}
	if _, err := NewRegistry().GetXOF("MD5"); err == nil {
		t.Error("MD5 accepted")
	}
}

func TestEnumStrings(t *testing.T) {
	seen := map[string]bool{}
	for _, s := range []string{KindKEM.String(), KindSignature.String(), Active.String(), Retired.String()} {
		if s == "" || seen[s] {
			t.Errorf("name %q empty or used twice", s)
		}
		seen[s] = true
	}
	for _, c := range CompressionAlgos() {
		if got, ok := CompressionByID(c.ID); !ok || got.Name != c.Name {
			t.Errorf("compression %d: %v", c.ID, got)
		}
	}
}

// one per adapter, and per combination of them, whose keys are quick to make
var sizedDSAs = []string{"ML-DSA-65", "SLH-DSA-SHA2-128f", "Falcon-1024", "Hybrid-ML-DSA-65+Ed25519", "Hybrid-ML-DSA-87+Ed448",
	"Hybrid-Falcon-1024+Ed448", "Hpqc-Falcon-padded-512-Ed25519", "Hybrid-Hpqc-Falcon-padded-512+Ed448", "Oqs-ML-DSA-65", "Hybrid-Oqs-ML-DSA-65+Ed25519"}

var sizedKEMs = []string{"ML-KEM-768", "Hybrid-ML-KEM-768+X25519", "Hybrid-ML-KEM-1024+X448", "Hpqc-HQC-128-X25519",
	"Hybrid-Hpqc-HQC-128+X448", "Oqs-ML-KEM-768", "Hybrid-Oqs-ML-KEM-1024+X448"}

// TestSignatureSchemes: what each adapter says about its sizes is true, and
// changed or malformed input is refused without a crash.
func TestSignatureSchemes(t *testing.T) {
	for _, name := range sizedDSAs {
		if !OQSAvailable && bytes.Contains([]byte(name), []byte("Oqs-")) {
			continue
		}
		t.Run(name, func(t *testing.T) {
			d, err := NewRegistry().GetDSA(name)
			if err != nil {
				t.Fatal(err)
			}
			pub, priv, err := d.GenerateKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			if len(pub) != d.PublicKeySize() || len(priv) != d.PrivateKeySize() {
				t.Errorf("sizes %d, %d; says %d, %d", len(pub), len(priv), d.PublicKeySize(), d.PrivateKeySize())
			}
			if d.Name() == "" {
				t.Error("no name")
			}
			msg := []byte("message")
			sig, err := d.Sign(priv, msg)
			if err != nil {
				t.Fatal(err)
			}
			if len(sig) == 0 || len(sig) > d.SignatureSize() {
				t.Errorf("signature of %d octets; says at most %d", len(sig), d.SignatureSize())
			}
			if !d.Verify(pub, msg, sig) {
				t.Fatal("signature does not verify")
			}
			bad := bytes.Clone(sig)
			bad[len(bad)/2] ^= 1
			other, _, err := d.GenerateKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			for what, ok := range map[string]bool{
				"changed message":   d.Verify(pub, []byte("Message"), sig),
				"changed signature": d.Verify(pub, msg, bad),
				"another key":       d.Verify(other, msg, sig),
				"no signature":      d.Verify(pub, msg, nil),
				"short signature":   d.Verify(pub, msg, sig[:len(sig)/2]),
				"no key":            d.Verify(nil, msg, sig),
				"short key":         d.Verify(pub[:len(pub)-1], msg, sig),
			} {
				if ok {
					t.Errorf("%s verified", what)
				}
			}
			for _, k := range [][]byte{nil, priv[:len(priv)-1], append(bytes.Clone(priv), 0)} {
				if _, err := d.Sign(k, msg); err == nil {
					t.Errorf("signed with a private key of %d octets", len(k))
				}
			}
		})
	}
}

func TestKEMSchemes(t *testing.T) {
	for _, name := range sizedKEMs {
		if !OQSAvailable && bytes.Contains([]byte(name), []byte("Oqs-")) {
			continue
		}
		t.Run(name, func(t *testing.T) {
			k, err := NewRegistry().GetKEM(name)
			if err != nil {
				t.Fatal(err)
			}
			pub, priv, err := k.GenerateKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			ct, ss, err := k.Encapsulate(pub)
			if err != nil {
				t.Fatal(err)
			}
			for what, n := range map[string][2]int{
				"public key":    {len(pub), k.PublicKeySize()},
				"private key":   {len(priv), k.PrivateKeySize()},
				"ciphertext":    {len(ct), k.CiphertextSize()},
				"shared secret": {len(ss), k.SharedKeySize()},
			} {
				if n[0] != n[1] {
					t.Errorf("%s: %d octets; says %d", what, n[0], n[1])
				}
			}
			if got, err := k.Decapsulate(ct, priv); err != nil || !bytes.Equal(got, ss) {
				t.Fatalf("decapsulate: %v", err)
			}
			bad := bytes.Clone(ct)
			bad[len(bad)/2] ^= 1
			if got, err := k.Decapsulate(bad, priv); err == nil && bytes.Equal(got, ss) {
				t.Error("a changed ciphertext gave the same secret")
			}
			for _, c := range [][]byte{nil, ct[:len(ct)-1], append(bytes.Clone(ct), 0)} {
				if _, err := k.Decapsulate(c, priv); err == nil {
					t.Errorf("ciphertext of %d octets accepted", len(c))
				}
			}
			for _, p := range [][]byte{nil, pub[:len(pub)-1], append(bytes.Clone(pub), 0)} {
				if _, _, err := k.Encapsulate(p); err == nil {
					t.Errorf("public key of %d octets accepted", len(p))
				}
			}
			for _, p := range [][]byte{nil, priv[:len(priv)-1]} {
				if _, err := k.Decapsulate(ct, p); err == nil {
					t.Errorf("private key of %d octets accepted", len(p))
				}
			}
		})
	}
}

// TestStatefulBadInput: LMS and XMSS refuse what is not a key or not one of
// their parameter sets.
func TestStatefulBadInput(t *testing.T) {
	for _, name := range []string{"LMS_H5", "LMS_H6_W4", "LMS_H5_W3", "XMSS-NONE", "XMSSMT-SHA2_20/3_256"} {
		a, err := NewRegistry().GetStatefulDSA(name)
		if err != nil {
			continue
		}
		if _, _, err := a.GenerateKeyPair(); err == nil {
			t.Errorf("%s: generated a key", name)
		}
	}
	for _, name := range []string{"LMS_H5_W4", "XMSSMT-SHA2_20/4_256"} {
		a, err := NewRegistry().GetStatefulDSA(name)
		if err != nil {
			t.Fatal(err)
		}
		if a.Name() != name {
			t.Errorf("name %q", a.Name())
		}
		for _, key := range [][]byte{nil, make([]byte, 7), make([]byte, 8), bytes.Repeat([]byte{1}, 100)} {
			if _, _, err := a.Sign(key, []byte("m"), ""); err == nil {
				t.Errorf("%s: signed with a bad key of %d octets", name, len(key))
			}
			if _, err := a.ExtractCounter(key); err == nil {
				t.Errorf("%s: counter of a bad key of %d octets", name, len(key))
			}
			if a.Verify(key, []byte("m"), key) {
				t.Errorf("%s: garbage verified", name)
			}
		}
	}
	if _, err := NewRegistry().GetStatefulDSA("ML-DSA-65"); err == nil {
		t.Error("ML-DSA is not stateful")
	}
	if _, err := NewRegistry().GetDSA("Hybrid-ML-DSA-65+P256"); err == nil {
		t.Error("unknown curve accepted")
	}
	if _, err := GetAEAD("AES-256-GCM-SIV"); !errors.Is(err, ErrRetired) {
		t.Errorf("retired AEAD: %v", err)
	}
}

// TestLMSExhausted: a key that has used every one-time key stops signing.
func TestLMSExhausted(t *testing.T) {
	a, err := NewRegistry().GetStatefulDSA("LMS_H5_W8")
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := a.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for i := range 32 {
		sig, next, err := a.Sign(priv, []byte("m"), "")
		if err != nil {
			t.Fatalf("signature %d: %v", i, err)
		}
		if !a.Verify(pub, []byte("m"), sig) || seen[string(sig[:4])] {
			t.Fatalf("signature %d: bad, or its index was used before", i)
		}
		seen[string(sig[:4])] = true
		priv = next
	}
	if _, _, err := a.Sign(priv, []byte("m"), ""); err == nil {
		t.Error("an exhausted key signed")
	}
}

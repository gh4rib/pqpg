package pqkey

import (
	"bytes"
	"io"
	"testing"
	"time"
)

// FuzzPublicKeyV2 feeds arbitrary bytes to Dearmor, Parse, Verify and
// ApplyRevocationCertificate. Nothing may panic, and every key that parses
// must re-encode to exactly its input (one encoding per key).
func FuzzPublicKeyV2(f *testing.F) {
	k, sign := build(f, "ML-DSA-65", "ML-KEM-768")
	rev, err := k.Revoke(ReasonRetired, "seed", t0.Add(time.Hour), sign)
	if err != nil {
		f.Fatal(err)
	}
	enc := k.Encode()
	armored, err := Armor(enc)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(enc)
	f.Add(armored)
	f.Add(k.RevocationCertificate(rev))
	f.Add(enc[:len(enc)/2])
	f.Fuzz(func(t *testing.T, data []byte) {
		raw, err := Dearmor(data)
		if err != nil {
			return
		}
		target := *k
		target.Revocations = nil
		_, _ = target.ApplyRevocationCertificate(raw)
		parsed, err := Parse(raw)
		if err != nil {
			return
		}
		if !bytes.Equal(parsed.Encode(), raw) {
			t.Fatal("a parsed key re-encodes differently")
		}
		if info, err := parsed.Verify(); err == nil {
			_ = info.ValidAt(t0)
		}
	})
}

// FuzzDocumentSignature feeds arbitrary bytes to ParseDocumentSignature and
// the verifier. Nothing may panic, every signature that parses must
// re-encode to its input, and none may verify over the seed document but
// the original.
func FuzzDocumentSignature(f *testing.F) {
	k, sign := build(f, "ML-DSA-65", "ML-KEM-768")
	doc := []byte("fuzzed document")
	ds, err := NewDocumentSigner(k.Primary, t0.Add(time.Hour))
	if err != nil {
		f.Fatal(err)
	}
	ds.Write(doc)
	sig, err := ds.Sign(sign)
	if err != nil {
		f.Fatal(err)
	}
	enc := EncodeDocumentSignature(sig)
	armored, err := ArmorDocumentSignature(sig)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(enc)
	f.Add(armored)
	f.Add(enc[:len(enc)/2])
	f.Fuzz(func(t *testing.T, data []byte) {
		s, err := ParseDocumentSignature(data)
		if err != nil {
			return
		}
		raw, _ := dearmorAs(SignatureArmorType, data)
		if !bytes.Equal(EncodeDocumentSignature(s), raw) {
			t.Fatal("a parsed signature re-encodes differently")
		}
		v, err := NewDocumentVerifier(s, k.Primary, t0.Add(2*time.Hour))
		if err != nil {
			return
		}
		v.Write(doc)
		if v.Verify() == nil && !bytes.Equal(raw, enc) {
			t.Fatal("a changed signature verifies")
		}
	})
}

// FuzzDecrypt feeds arbitrary input to Decrypt and OpenVault. Neither may
// panic, and only the unchanged seed may open: every other input fails.
func FuzzDecrypt(f *testing.F) {
	alice := newParty(f, "ML-DSA-65", "ML-KEM-768")
	content := []byte("fuzzed message")
	var plain, armored, zst bytes.Buffer
	for _, c := range []struct {
		buf   *bytes.Buffer
		comp  string
		armor bool
	}{{&plain, "None", false}, {&armored, "None", true}, {&zst, "Zstd", false}} {
		w, err := Encrypt(c.buf, EncryptParams{
			Recipients: []*Key{alice.key}, AEAD: aeadID(f, "AES-256-GCM"), Compression: compID(f, c.comp),
			Signer: alice.key.Primary, Sign: alice.sign, Created: tMsg, Armor: c.armor,
		})
		if err != nil {
			f.Fatal(err)
		}
		w.Write(content)
		if err := w.Close(); err != nil {
			f.Fatal(err)
		}
	}
	owner := alice.key.Primary.Fingerprint()
	var vault bytes.Buffer
	vw, err := SealVault(&vault, owner, alice.secret, aeadID(f, "AES-256-GCM"), compID(f, "Gzip"), false)
	if err != nil {
		f.Fatal(err)
	}
	vw.Write(content)
	if err := vw.Close(); err != nil {
		f.Fatal(err)
	}
	seeds := [][]byte{plain.Bytes(), armored.Bytes(), zst.Bytes(), vault.Bytes()}
	inner := innerPackets(f, plain.Bytes(), alice)
	seeds = append(seeds, reencrypt(f, nested(f, inner, 1), alice))
	f.Add(reencrypt(f, nested(f, inner, 3), alice))
	for _, s := range seeds {
		f.Add(s)
		f.Add(s[:len(s)/2])
	}
	isSeed := func(b []byte) bool {
		for _, s := range seeds {
			if bytes.Equal(b, s) {
				return true
			}
		}
		return false
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, err := decryptAs(alice, []party{alice}, data)
		if err == nil && !isSeed(data) && !bytes.Equal(bytes.TrimSpace(data), bytes.TrimSpace(armored.Bytes())) {
			t.Fatal("a changed message opened")
		}
		err = OpenVault(bytes.NewReader(data), io.Discard, owner, alice.secret, nil, 1<<20)
		if err == nil && !bytes.Equal(data, vault.Bytes()) {
			t.Fatal("a changed vault opened")
		}
	})
}

// FuzzSecretKeys feeds arbitrary private key files to UnprotectSecretKeys:
// no panic, and only the unchanged seed decrypts.
func FuzzSecretKeys(f *testing.F) {
	saved := newKeyS2K
	newKeyS2K = argonS2K{time: 1, threads: 1, memoryEx: 6}
	defer func() { newKeyS2K = saved }()
	alice := newParty(f, "ML-DSA-65", "ML-KEM-768")
	seed, err := ProtectSecretKeys(alice.key, SecretKeys{Sign: []byte("s"), KEM: alice.secret}, []byte("p"), aeadID(f, "AES-256-GCM"))
	if err != nil {
		f.Fatal(err)
	}
	raw, _ := dearmorAs(SecretArmorType, seed)
	f.Add(seed)
	f.Add(raw)
	f.Fuzz(func(t *testing.T, data []byte) {
		if _, err := UnprotectSecretKeys(data, alice.key, []byte("p")); err == nil &&
			!bytes.Equal(data, seed) && !bytes.Equal(data, raw) && !bytes.Equal(bytes.TrimSpace(data), bytes.TrimSpace(seed)) {
			t.Fatal("a changed private key file decrypted")
		}
	})
}

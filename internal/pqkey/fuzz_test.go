package pqkey

import (
	"bytes"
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

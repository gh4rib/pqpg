package pqkey

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gh4rib/pqpg/internal/crypto"
)

var testDocument = bytes.Repeat([]byte("signed document\n"), 1000)

func signDocument(t testing.TB, k *Key, sign SignFunc, doc []byte, at time.Time) *Signature {
	t.Helper()
	ds, err := NewDocumentSigner(k.Primary, at)
	if err != nil {
		t.Fatal(err)
	}
	ds.Write(doc)
	sig, err := ds.Sign(sign)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func verifyDocument(k *Key, sig *Signature, doc []byte, now time.Time) error {
	v, err := NewDocumentVerifier(sig, k.Primary, now)
	if err != nil {
		return err
	}
	v.Write(doc)
	return v.Verify()
}

func TestDocumentSignatureRoundTrip(t *testing.T) {
	for _, alg := range []string{"ML-DSA-65", "Hybrid-ML-DSA-65+Ed25519", "LMS_H10_W2"} {
		t.Run(alg, func(t *testing.T) {
			k, sign := build(t, alg, "ML-KEM-768")
			at := t0.Add(time.Hour)
			sig := signDocument(t, k, sign, testDocument, at)
			armored, err := ArmorDocumentSignature(sig)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.HasPrefix(armored, []byte("-----BEGIN "+SignatureArmorType+"-----")) {
				t.Fatalf("armor header: %.40q", armored)
			}
			parsed, err := ParseDocumentSignature(armored)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(EncodeDocumentSignature(parsed), EncodeDocumentSignature(sig)) {
				t.Fatal("signature re-encodes differently")
			}
			if !parsed.Created.Equal(at) || parsed.Issuer != k.Primary.Fingerprint() || parsed.Type != SigBinary {
				t.Fatalf("parsed %v %s type %d", parsed.Created, parsed.Issuer, parsed.Type)
			}
			if err := verifyDocument(k, parsed, testDocument, at); err != nil {
				t.Fatalf("verify: %v", err)
			}
			// Streaming in pieces gives the same digest.
			v, _ := NewDocumentVerifier(parsed, k.Primary, at)
			for i := 0; i < len(testDocument); i += 777 {
				v.Write(testDocument[i:min(i+777, len(testDocument))])
			}
			if err := v.Verify(); err != nil {
				t.Fatalf("streamed verify: %v", err)
			}
			if err := v.Verify(); err == nil {
				t.Error("a verifier verified twice")
			}
		})
	}
}

func TestDocumentSignatureRefuses(t *testing.T) {
	k, sign := build(t, "ML-DSA-65", "ML-KEM-768")
	other, _ := build(t, "ML-DSA-65", "ML-KEM-768")
	at := t0.Add(time.Hour)
	sig := signDocument(t, k, sign, testDocument, at)
	enc := EncodeDocumentSignature(sig)

	changed := bytes.Clone(testDocument)
	changed[500] ^= 1
	if err := verifyDocument(k, sig, changed, at); !errors.Is(err, ErrBadDocumentSignature) {
		t.Errorf("changed document: %v", err)
	}
	if err := verifyDocument(k, sig, append(bytes.Clone(testDocument), 0), at); !errors.Is(err, ErrBadDocumentSignature) {
		t.Errorf("extended document: %v", err)
	}
	if err := verifyDocument(other, sig, testDocument, at); err == nil {
		t.Error("another key verified the signature")
	}
	if err := verifyDocument(k, sig, testDocument, at.Add(-MaxClockSkew-time.Second)); err == nil {
		t.Error("a signature from the future verified")
	}
	if err := verifyDocument(k, sig, testDocument, at.Add(-MaxClockSkew)); err != nil {
		t.Errorf("a signature within the clock skew: %v", err)
	}
	if _, err := NewDocumentSigner(k.Primary, t0.Add(-time.Second)); err == nil {
		t.Error("signed before the key was created")
	}

	// Every changed octet of the signature packet is refused: by the
	// parser, by the checks before hashing, or by the signature itself.
	for i := range enc {
		if i > 120 && i < len(enc)-64 && i%97 != 0 {
			continue // the middle of the signature value
		}
		bad := bytes.Clone(enc)
		bad[i] ^= 0x01
		s, err := ParseDocumentSignature(bad)
		if err != nil {
			continue
		}
		if verifyDocument(k, s, testDocument, at.Add(time.Hour)) == nil {
			t.Fatalf("octet %d changed and the signature still verifies", i)
		}
	}

	// A key signature is not a document signature.
	if _, err := ParseDocumentSignature(appendPacket(nil, tagSignature, k.DirectSigs[0].body())); err == nil {
		t.Error("a direct-key signature parsed as a document signature")
	}
	if _, err := ParseDocumentSignature(append(bytes.Clone(enc), enc...)); err == nil {
		t.Error("two signature packets parsed")
	}
	if _, err := ParseDocumentSignature(k.Encode()); err == nil {
		t.Error("a key parsed as a document signature")
	}
	armoredKey, _ := Armor(enc)
	if _, err := ParseDocumentSignature(armoredKey); err == nil {
		t.Error("a signature in key armor parsed")
	}
	// A document signature is not a key signature: Parse refuses it on
	// the primary key.
	withDoc := *k
	withDoc.Revocations = []*Signature{sig}
	if _, err := Parse(withDoc.Encode()); err == nil {
		t.Error("a key carrying a document signature parsed")
	}
}

// TestDocumentSignatureMessage: the key signs a labelled digest, distinct
// from the message of key signatures.
func TestDocumentSignatureMessage(t *testing.T) {
	k, _ := build(t, "ML-DSA-65", "ML-KEM-768")
	var got []byte
	ds, err := NewDocumentSigner(k.Primary, t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ds.Sign(func(m []byte) ([]byte, error) { got = m; return []byte{1}, nil }); err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(got, []byte(documentLabel)) || len(got) != len(documentLabel)+64 || documentLabel == signatureLabel {
		t.Fatalf("signed message %q", got)
	}
	if _, err := ds.Sign(func([]byte) ([]byte, error) { return nil, nil }); err == nil {
		t.Error("a document signer signed twice")
	}
}

func TestDocumentSignatureGolden(t *testing.T) {
	old := randReader
	randReader = fixedReader(0x5A)
	defer func() { randReader = old }()

	k, _ := build(t, "ML-DSA-65", "ML-KEM-768")
	// A fixed primary key, so the issuer fingerprint is fixed.
	k.Primary.Material = bytes.Repeat([]byte{0x11}, len(k.Primary.Material))
	var out strings.Builder
	ds, err := NewDocumentSigner(k.Primary, t0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	ds.Write([]byte("PQPG document signature v3\n"))
	sig, err := ds.Sign(func(m []byte) ([]byte, error) {
		fmt.Fprintf(&out, "message: %s\n", hex.EncodeToString(m))
		return bytes.Repeat([]byte{0x31}, 8), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(&out, "packet: %x\n", EncodeDocumentSignature(sig))

	path := filepath.Join("testdata", "signature-v3.golden")
	if *update {
		if err := os.WriteFile(path, []byte(out.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update)", err)
	}
	if out.String() != string(want) {
		t.Errorf("signature v3 encoding changed; diff against %s:\n%s", path, out.String())
	}
	if _, err := ParseDocumentSignature(EncodeDocumentSignature(sig)); err != nil {
		t.Fatal(err)
	}
}

// craftDocumentSignature signs doc like DocumentSigner, but with the given
// hashed subpackets and creation time, to build signatures DocumentSigner
// refuses to make.
func craftDocumentSignature(t *testing.T, k *Key, sign SignFunc, doc []byte, created time.Time, issuer Fingerprint) *Signature {
	t.Helper()
	ds, err := NewDocumentSigner(k.Primary, k.Primary.Created)
	if err != nil {
		t.Fatal(err)
	}
	ds.sig.hashed = appendSubpackets(nil, sigTemplate{typ: SigBinary}.subpackets(created, issuer))
	if err := ds.sig.decodeHashed(); err != nil {
		t.Fatal(err)
	}
	ds.Write(doc)
	sig, err := ds.Sign(sign)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// TestDocumentVerifierChecks: signatures that verify cryptographically
// but name another issuer or are dated before the key are refused.
func TestDocumentVerifierChecks(t *testing.T) {
	k, sign := build(t, "ML-DSA-65", "ML-KEM-768")
	other, _ := build(t, "ML-DSA-65", "ML-KEM-768")
	at := t0.Add(time.Hour)
	if err := verifyDocument(k, craftDocumentSignature(t, k, sign, testDocument, at, k.Primary.Fingerprint()), testDocument, at); err != nil {
		t.Fatalf("crafted genuine signature: %v", err)
	}
	if err := verifyDocument(k, craftDocumentSignature(t, k, sign, testDocument, at, other.Primary.Fingerprint()), testDocument, at); err == nil {
		t.Error("a signature naming another issuer verified")
	}
	if err := verifyDocument(k, craftDocumentSignature(t, k, sign, testDocument, t0.Add(-time.Hour), k.Primary.Fingerprint()), testDocument, at); err == nil {
		t.Error("a signature dated before the key verified")
	}
}

// TestParseDocumentSignatureRefusesKeySignatures: the parser accepts only
// type 0x00 without key subpackets.
func TestParseDocumentSignatureRefusesKeySignatures(t *testing.T) {
	k, sign := build(t, "ML-DSA-65", "ML-KEM-768")
	sig := signDocument(t, k, sign, testDocument, t0)
	for _, typ := range []byte{0x01, SigPositiveCert, SigDirectKey, SigKeyRevocation} {
		bad := *sig
		bad.Type = typ
		if _, err := ParseDocumentSignature(EncodeDocumentSignature(&bad)); err == nil {
			t.Errorf("signature type 0x%02x parsed as a document signature", typ)
		}
	}
	reason := ReasonRetired
	for name, tmpl := range map[string]sigTemplate{
		"key flags":   {typ: SigBinary, flags: 0x03},
		"lifetime":    {typ: SigBinary, lifetime: 60},
		"reason":      {typ: SigBinary, reason: &reason},
		"preferences": {typ: SigBinary, prefHash: []crypto.HashAlgo{keySigHash}},
	} {
		s, err := newSignature(tmpl, t0, k.Primary, "", nil, sign)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseDocumentSignature(EncodeDocumentSignature(s)); err == nil {
			t.Errorf("document signature with %s parsed", name)
		}
	}
}

// TestMessageSignatureIsNotDetached: a recipient who takes the signature
// out of a message cannot pass it off as a detached signature.
func TestMessageSignatureIsNotDetached(t *testing.T) {
	k, sign := build(t, "ML-DSA-65", "ML-KEM-768")
	d, err := newDocumentSigner(k.Primary, t0.Add(time.Hour), []Fingerprint{k.Primary.Fingerprint()})
	if err != nil {
		t.Fatal(err)
	}
	d.Write(testDocument)
	sig, err := d.Sign(sign)
	if err != nil {
		t.Fatal(err)
	}
	armored, err := ArmorDocumentSignature(sig)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range [][]byte{armored, EncodeDocumentSignature(sig)} {
		if _, err := ParseDocumentSignature(b); !errors.Is(err, ErrMessageSignature) {
			t.Errorf("a message's signature parsed as a detached one: %v", err)
		}
	}
}

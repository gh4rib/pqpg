package crypto

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

// TestCombineKEMKnownAnswer pins the combiner's output for fixed inputs.
// Recompute independently with:
//
//	python3 -c 'import hashlib;print(hashlib.sha3_256(b"PQPG-KEM-Combiner-v1\0"+bytes([0,3])+
//	  (2).to_bytes(4,"big")+b"ss"+(2).to_bytes(4,"big")+b"ct"+(2).to_bytes(4,"big")+b"pk").hexdigest())'
func TestCombineKEMKnownAnswer(t *testing.T) {
	got, err := CombineKEM(3, []byte("ss"), []byte("ct"), []byte("pk"))
	if err != nil {
		t.Fatal(err)
	}
	const want = "fa5d6aba8a74ff82a2a6d92b9e6b142b53f2872be0ba48ccef7744e8bf6049ff"
	if hex.EncodeToString(got) != want {
		t.Fatalf("CombineKEM = %x, want %s", got, want)
	}
}

func TestCombineKEMBindsEveryInput(t *testing.T) {
	base, err := CombineKEM(3, []byte("ab"), []byte("c"), []byte("pk"))
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		alg        PubKeyAlgo
		ss, ct, pk string
	}{
		"algorithm":       {1, "ab", "c", "pk"},
		"shared secret":   {3, "ax", "c", "pk"},
		"ciphertext":      {3, "ab", "x", "pk"},
		"public key":      {3, "ab", "c", "px"},
		"field boundary":  {3, "a", "bc", "pk"},
		"field boundary2": {3, "ab", "cp", "k"},
	} {
		got, err := CombineKEM(tc.alg, []byte(tc.ss), []byte(tc.ct), []byte(tc.pk))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if bytes.Equal(got, base) {
			t.Errorf("%s: changing it does not change the KEK", name)
		}
	}
}

func TestCombineKEMRefuses(t *testing.T) {
	sig, _ := PubKeyByName("ML-DSA-65")
	retired, _ := PubKeyByName("Hybrid-Oqs-eFrodoKEM-640-AES+X25519")
	for name, alg := range map[string]PubKeyAlgo{"unknown": 0xFEFE, "signature": sig.ID, "retired": retired.ID} {
		if _, err := CombineKEM(alg, []byte("s"), []byte("c"), []byte("p")); err == nil {
			t.Errorf("%s algorithm accepted", name)
		}
	}
	if _, err := CombineKEM(3, nil, []byte("c"), []byte("p")); err == nil {
		t.Error("empty shared secret accepted")
	}
}

// TestKEMEncapsulateEveryKEM runs KEMEncapsulate/KEMDecapsulate for every
// usable KEM: the KEKs match, and the size checks reject a ciphertext or
// public key that is one octet short or long.
func TestKEMEncapsulateEveryKEM(t *testing.T) {
	for _, info := range PubKeyAlgos() {
		if info.Kind != KindKEM || info.Status == Retired {
			continue
		}
		if testing.Short() && strings.Contains(strings.ToLower(info.Name), "mceliece") {
			continue
		}
		t.Run(info.Name, func(t *testing.T) {
			skipWithoutOQS(t, info.Name)
			kem, err := NewRegistry().GetKEM(info.Name)
			if err != nil {
				t.Skipf("not available here: %v", err)
			}
			pk, sk, err := kem.GenerateKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			ct, kek, err := KEMEncapsulate(info.ID, pk)
			if err != nil {
				t.Fatal(err)
			}
			if len(kek) != KEKSize {
				t.Fatalf("KEK of %d octets", len(kek))
			}
			got, err := KEMDecapsulate(info.ID, ct, sk, pk)
			if err != nil || !bytes.Equal(got, kek) {
				t.Fatalf("decapsulate: err=%v, equal=%v", err, bytes.Equal(got, kek))
			}
			if _, err := KEMDecapsulate(info.ID, ct[:len(ct)-1], sk, pk); err == nil {
				t.Error("short ciphertext accepted")
			}
			if _, err := KEMDecapsulate(info.ID, append(ct[:len(ct):len(ct)], 0), sk, pk); err == nil {
				t.Error("long ciphertext accepted")
			}
			if _, _, err := KEMEncapsulate(info.ID, pk[:len(pk)-1]); err == nil {
				t.Error("short public key accepted")
			}
		})
	}
}

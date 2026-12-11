//go:build linux && (amd64 || arm64) && !nooqs

package crypto

import (
	"bytes"
	"errors"
	"testing"

	"github.com/gh4rib/pqpg/internal/oqs"
)

// TestOQSLibNames: every mapped name is one liboqs knows, the name is used by
// an active algorithm, and the bare name is not in the registry.
func TestOQSLibNames(t *testing.T) {
	for name, lib := range oqsLibNames {
		if !oqs.IsKEMEnabled(lib) && !oqs.IsSigEnabled(lib) {
			t.Errorf("%s: liboqs has no %s", name, lib)
		}
		found := false
		for _, p := range pubKeyAlgos {
			if oqsBase(p.Name) == lib && p.Status != Retired {
				t.Errorf("%s: active under the name of the old %s", p.Name, lib)
			}
			found = found || oqsBase(p.Name) == name && p.Status == Active
		}
		if !found {
			t.Errorf("%s: no active algorithm", name)
		}
	}
}

// TestLiboqs017Changes: the algorithms liboqs 0.17.0 changed or dropped are
// refused under their old names, and their replacements work.
func TestLiboqs017Changes(t *testing.T) {
	r := NewRegistry()
	for _, n := range []string{"Hybrid-Oqs-HQC-1+X25519", "Hybrid-Oqs-HQC-3+X25519", "Hybrid-Oqs-HQC-5+X448"} {
		if _, err := r.GetKEM(n); !errors.Is(err, ErrRetired) {
			t.Errorf("GetKEM(%s) = %v", n, err)
		}
		p, _ := PubKeyByName(n)
		if _, _, err := KEMEncapsulate(p.ID, make([]byte, 8)); !errors.Is(err, ErrRetired) {
			t.Errorf("KEMEncapsulate(%s) = %v", n, err)
		}
	}
	for _, n := range []string{"Hybrid-Oqs-MAYO-5+Ed448", "Hybrid-Oqs-OV-V-pkc-skc+Ed448", "Hybrid-Oqs-SNOVA_60_10_4+Ed448", "Hybrid-Oqs-mqom2_cat5_gf16_fast_r5+Ed448"} {
		if _, err := r.GetDSA(n); !errors.Is(err, ErrRetired) {
			t.Errorf("GetDSA(%s) = %v", n, err)
		}
	}
	// UOV level 1 "Is" did not change.
	for _, n := range []string{"Hybrid-Oqs-OV-Is+Ed25519", "Hybrid-Oqs-OV-Is-pkc-skc+Ed25519"} {
		if p, ok := PubKeyByName(n); !ok || p.Status != Active {
			t.Errorf("%s is not active", n)
		}
	}

	const first, last = 208, 233 // the IDs added with liboqs 0.17.0
	msg := []byte("liboqs 0.17.0")
	for id := PubKeyAlgo(first); id <= last; id++ {
		p, ok := PubKeyByID(id)
		if !ok {
			t.Fatalf("no algorithm %d", id)
		}
		t.Run(p.Name, func(t *testing.T) {
			if p.Kind == KindKEM {
				kem, err := r.GetKEM(p.Name)
				if err != nil {
					t.Fatal(err)
				}
				if kem.Name() != "Hybrid-"+oqsFull(p.Name) {
					t.Errorf("adapter name %s", kem.Name())
				}
				pk, sk, err := kem.GenerateKeyPair()
				if err != nil {
					t.Fatal(err)
				}
				ct, kek, err := KEMEncapsulate(id, pk)
				if err != nil {
					t.Fatal(err)
				}
				got, err := KEMDecapsulate(id, ct, sk, pk)
				if err != nil || !bytes.Equal(got, kek) {
					t.Fatalf("decapsulation failed: %v", err)
				}
				ct[len(ct)/2] ^= 1
				if got, err := KEMDecapsulate(id, ct, sk, pk); err == nil && bytes.Equal(got, kek) {
					t.Error("a changed ciphertext gives the same key")
				}
				return
			}
			dsa, err := r.GetDSA(p.Name)
			if err != nil {
				t.Fatal(err)
			}
			pk, sk, err := dsa.GenerateKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			if len(pk) != dsa.PublicKeySize() {
				t.Errorf("public key of %d octets, want %d", len(pk), dsa.PublicKeySize())
			}
			sig, err := dsa.Sign(sk, msg)
			if err != nil {
				t.Fatal(err)
			}
			if !dsa.Verify(pk, msg, sig) {
				t.Fatal("signature refused")
			}
			if dsa.Verify(pk, append([]byte("x"), msg...), sig) {
				t.Error("signature of another message accepted")
			}
			for _, i := range []int{0, len(sig) / 2, len(sig) - 1} {
				bad := bytes.Clone(sig)
				bad[i] ^= 1
				if dsa.Verify(pk, msg, bad) {
					t.Errorf("signature with octet %d changed accepted", i)
				}
			}
			if dsa.Verify(pk, msg, sig[:len(sig)/2]) || dsa.Verify(pk, msg, nil) {
				t.Error("short signature accepted")
			}
		})
	}
}

// oqsFull returns X+curve of Hybrid-Oqs-X+curve.
func oqsFull(name string) string {
	const p = "Hybrid-Oqs-"
	if len(name) < len(p) || name[:len(p)] != p {
		return ""
	}
	return name[len(p):]
}

// oqsBase returns X of Hybrid-Oqs-X+curve.
func oqsBase(name string) string {
	b, _, _ := bytes.Cut([]byte(oqsFull(name)), []byte("+"))
	return string(b)
}

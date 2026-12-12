package crypto

import (
	"bytes"
	"errors"
	"testing"
)

// Low-order points: the identity (0) and the point of order 2/4 (1). Both
// make X25519/X448 return an all-zero shared secret.
func lowOrderPoints(size int) [][]byte {
	zero := make([]byte, size)
	one := make([]byte, size)
	one[0] = 1
	return [][]byte{zero, one}
}

func TestHybridKEMRejectsLowOrderPoints(t *testing.T) {
	for _, name := range []string{"Hybrid-ML-KEM-768+X25519", "Hybrid-ML-KEM-1024+X448"} {
		t.Run(name, func(t *testing.T) {
			skipWithoutOQS(t, name)
			kem, err := NewRegistry().GetKEM(name)
			if err != nil {
				t.Fatal(err)
			}
			eccLen, _, _ := kem.(*hybridKEMAdapter).getECCLengths()
			pub, priv, err := kem.GenerateKeyPair()
			if err != nil {
				t.Fatal(err)
			}

			ct, ss, err := kem.Encapsulate(pub)
			if err != nil {
				t.Fatal(err)
			}
			got, err := kem.Decapsulate(ct, priv)
			if err != nil || !bytes.Equal(got, ss) {
				t.Fatalf("round trip: err=%v, secrets equal=%v", err, bytes.Equal(got, ss))
			}

			for _, p := range lowOrderPoints(eccLen) {
				badPub := append(append([]byte(nil), p...), pub[eccLen:]...)
				if _, _, err := kem.Encapsulate(badPub); !errors.Is(err, errLowOrderPoint) {
					t.Errorf("Encapsulate to low-order key: %v, want errLowOrderPoint", err)
				}
				badCT := append(append([]byte(nil), p...), ct[eccLen:]...)
				if _, err := kem.Decapsulate(badCT, priv); !errors.Is(err, errLowOrderPoint) {
					t.Errorf("Decapsulate low-order ciphertext: %v, want errLowOrderPoint", err)
				}
			}
		})
	}
}

func TestHybridDSADomainSeparation(t *testing.T) {
	for _, name := range append([]string{"Hybrid-ML-DSA-65+Ed25519", "Hybrid-ML-DSA-87+Ed448"}, pCurveDSAs...) {
		t.Run(name, func(t *testing.T) {
			skipWithoutOQS(t, name)
			dsa, err := NewRegistry().GetDSA(name)
			if err != nil {
				t.Fatal(err)
			}
			h := dsa.(*hybridDSAAdapter)
			pub, priv, err := dsa.GenerateKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			msg := []byte("a 64-byte digest would go here")

			sig, err := dsa.Sign(priv, msg)
			if err != nil {
				t.Fatal(err)
			}
			if !dsa.Verify(pub, msg, sig) {
				t.Fatal("current signature does not verify")
			}
			if dsa.Verify(pub, []byte("other"), sig) {
				t.Fatal("signature verifies another message")
			}

			// Stripping: the post-quantum half alone must not verify as a
			// plain signature over the message under the same PQ key.
			eccPubLen, _, eccSigLen := h.getECCLengths()
			if h.pqDSA.Verify(pub[eccPubLen:], msg, sig[eccSigLen:]) {
				t.Error("stripped PQ half verifies as a plain signature")
			}

			// Both halves over the bare message, without the bound label:
			// must not verify.
			unbound, err := h.sign(priv, msg)
			if err != nil {
				t.Fatal(err)
			}
			if dsa.Verify(pub, msg, unbound) {
				t.Error("a signature over the unbound message verifies")
			}
		})
	}
}

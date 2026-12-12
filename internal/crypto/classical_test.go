package crypto

import (
	"bytes"
	"crypto/elliptic"
	"math/big"
	"testing"
)

var (
	pCurveKEMs = []string{"Hybrid-ML-KEM-768+ECDH-P-256", "Hybrid-ML-KEM-1024+ECDH-P-384"}
	pCurveDSAs = []string{"Hybrid-ML-DSA-44+ECDSA-P-256", "Hybrid-ML-DSA-65+ECDSA-P-256", "Hybrid-ML-DSA-65+ECDSA-P-384", "Hybrid-ML-DSA-87+ECDSA-P-384", "Hybrid-ML-DSA-87+ECDSA-P-521"}
)

// TestPCurveKEMRefuses: a P-curve point that is not a valid uncompressed
// point on the curve fails, in the public key and in the ciphertext.
func TestPCurveKEMRefuses(t *testing.T) {
	for _, name := range pCurveKEMs {
		t.Run(name, func(t *testing.T) {
			kem, err := NewRegistry().GetKEM(name)
			if err != nil {
				t.Fatal(err)
			}
			h := kem.(*hybridKEMAdapter)
			pubLen, privLen, ctLen := h.getECCLengths()
			pub, priv, err := kem.GenerateKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			if len(pub) != kem.PublicKeySize() || len(priv) != kem.PrivateKeySize() {
				t.Fatal("key sizes")
			}
			ct, ss, err := kem.Encapsulate(pub)
			if err != nil || len(ct) != kem.CiphertextSize() {
				t.Fatal(err)
			}
			if got, err := kem.Decapsulate(ct, priv); err != nil || !bytes.Equal(got, ss) {
				t.Fatal("round trip", err)
			}

			bad := map[string][]byte{
				"infinity":   append([]byte{0}, make([]byte, pubLen-1)...),
				"compressed": append([]byte{2}, pub[1:pubLen]...),
				"off curve":  offCurve(pub[:pubLen]),
				"all zero":   make([]byte, pubLen),
			}
			for what, point := range bad {
				if _, _, err := kem.Encapsulate(append(append([]byte{}, point...), pub[pubLen:]...)); err == nil {
					t.Errorf("public key %s accepted", what)
				}
				if _, err := kem.Decapsulate(append(append([]byte{}, point...), ct[ctLen:]...), priv); err == nil {
					t.Errorf("ciphertext %s accepted", what)
				}
			}
			zeroPriv := append(make([]byte, privLen), priv[privLen:]...)
			if _, err := kem.Decapsulate(ct, zeroPriv); err == nil {
				t.Error("private scalar 0 accepted")
			}
			if _, _, err := kem.Encapsulate(pub[:pubLen-1]); err == nil {
				t.Error("short public key accepted")
			}
		})
	}
}

// offCurve changes the last octet of y, so the point leaves the curve.
func offCurve(point []byte) []byte {
	p := append([]byte{}, point...)
	p[len(p)-1] ^= 1
	return p
}

// TestPCurveSignatures: round trip, the high s of a valid signature is
// refused, and changed or cut signatures fail.
func TestPCurveSignatures(t *testing.T) {
	for _, name := range pCurveDSAs {
		t.Run(name, func(t *testing.T) {
			dsa, err := NewRegistry().GetDSA(name)
			if err != nil {
				t.Fatal(err)
			}
			h := dsa.(*hybridDSAAdapter)
			e := h.ecc.(ecdsaHalf)
			_, _, sigLen := h.getECCLengths()
			pub, priv, err := dsa.GenerateKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			msg := []byte("message")
			sig, err := dsa.Sign(priv, msg)
			if err != nil || len(sig) != dsa.SignatureSize() {
				t.Fatal(err)
			}
			if !dsa.Verify(pub, msg, sig) {
				t.Fatal("does not verify")
			}

			// The same signature with s replaced by n - s is a valid ECDSA
			// signature, and must be refused.
			n := e.curve.Params().N
			s := new(big.Int).SetBytes(sig[e.size:sigLen])
			high := append([]byte{}, sig...)
			new(big.Int).Sub(n, s).FillBytes(high[e.size:sigLen])
			if dsa.Verify(pub, msg, high) {
				t.Error("high s accepted")
			}

			for _, i := range []int{0, e.size, sigLen - 1, sigLen} {
				c := append([]byte{}, sig...)
				c[i] ^= 1
				if dsa.Verify(pub, msg, c) {
					t.Errorf("signature changed at %d verifies", i)
				}
			}
			if dsa.Verify(pub, msg, sig[:sigLen-1]) {
				t.Error("cut signature verifies")
			}
			zero := append(make([]byte, sigLen), sig[sigLen:]...)
			if dsa.Verify(pub, msg, zero) {
				t.Error("r = s = 0 verifies")
			}
			if dsa.Verify(append(offCurve(pub[:1+2*e.size]), pub[1+2*e.size:]...), msg, sig) {
				t.Error("public key off the curve verifies")
			}
		})
	}
}

// TestECDSAHalfLowS: signing many times never gives a high s.
func TestECDSAHalfLowS(t *testing.T) {
	e := classicalSigners["ECDSA-P-256"].(ecdsaHalf)
	_, priv, err := e.generate()
	if err != nil {
		t.Fatal(err)
	}
	half := new(big.Int).Rsh(elliptic.P256().Params().N, 1)
	for i := 0; i < 200; i++ {
		sig, err := e.sign(priv, []byte{byte(i)})
		if err != nil {
			t.Fatal(err)
		}
		if new(big.Int).SetBytes(sig[e.size:]).Cmp(half) > 0 {
			t.Fatal("high s")
		}
	}
}

package crypto

import (
	"bytes"
	"crypto/subtle"
	"testing"
)

// These tests pin down one property every KEM and DSA adapter must have:
// using a private key must not modify the caller's key buffer, so the same
// key can be used again in the same process. liboqs-go's Init keeps a
// reference to the secret key it is given and Clean() cleanses it in place,
// which used to zero the caller's key after one Decapsulate or Sign.

// keyReuseKEMs covers every KEM family the profiles use, in plain, Oqs- and
// Hybrid- form. Large Classic McEliece sets are left out to keep -race fast;
// the smallest set exercises the same adapter path.
var keyReuseKEMs = []string{
	"ML-KEM-768",
	"Hybrid-ML-KEM-1024+X448",
	"Hybrid-FrodoKEM-640-SHAKE+X25519",
	"Hpqc-HQC-128-X25519",
	"Hybrid-Hpqc-sntrup4591761+X448",
	"Oqs-ML-KEM-768",
	"Oqs-HQC-1",
	"Oqs-BIKE-L1",
	"Oqs-FrodoKEM-640-SHAKE",
	"Oqs-eFrodoKEM-640-AES",
	"Oqs-NTRU-HPS-2048-509",
	"Oqs-sntrup761",
	"Oqs-Kyber512",
	"Oqs-Classic-McEliece-348864",
	"Hybrid-Oqs-ML-KEM-1024+X448",
	"Hybrid-Oqs-HQC-5+X448",
	"Hybrid-Oqs-FrodoKEM-976-AES+X448",
	"Hybrid-Oqs-NTRU-HRSS-701+X25519",
}

var keyReuseDSAs = []string{
	"ML-DSA-65",
	"Hybrid-ML-DSA-87+Ed448",
	"Hybrid-Hpqc-Falcon-padded-512+Ed448",
	"Oqs-ML-DSA-44",
	"Oqs-Falcon-padded-512",
	"Oqs-MAYO-1",
	"Oqs-SNOVA_24_5_4",
	"Oqs-OV-Is-pkc",
	"Oqs-cross-rsdp-128-fast",
	"Oqs-mqom2_cat1_gf16_fast_r5",
	"Oqs-SLH_DSA_PURE_SHA2_128F",
	"Hybrid-Oqs-ML-DSA-65+Ed25519",
	"Hybrid-Oqs-MAYO-5+Ed448",
	"Hybrid-Oqs-mqom2_cat5_gf16_fast_r3+Ed448",
}

func TestKEMPrivateKeyReuse(t *testing.T) {
	r := NewRegistry()
	for _, name := range keyReuseKEMs {
		t.Run(name, func(t *testing.T) {
			k, err := r.GetKEM(name)
			if err != nil {
				t.Fatalf("GetKEM: %v", err)
			}
			pub, priv, err := k.GenerateKeyPair()
			if err != nil {
				t.Fatalf("GenerateKeyPair: %v", err)
			}
			orig := bytes.Clone(priv)

			for i := 0; i < 2; i++ {
				ct, ss, err := k.Encapsulate(pub)
				if err != nil {
					t.Fatalf("Encapsulate #%d: %v", i+1, err)
				}
				got, err := k.Decapsulate(ct, priv)
				if err != nil {
					t.Fatalf("Decapsulate #%d: %v", i+1, err)
				}
				if subtle.ConstantTimeCompare(got, ss) != 1 {
					t.Fatalf("Decapsulate #%d: shared secret mismatch", i+1)
				}
				if subtle.ConstantTimeCompare(priv, orig) != 1 {
					t.Fatalf("Decapsulate #%d modified the caller's private key", i+1)
				}
			}
		})
	}
}

func TestDSAPrivateKeyReuse(t *testing.T) {
	r := NewRegistry()
	msg := []byte("pqpg key reuse test")
	for _, name := range keyReuseDSAs {
		t.Run(name, func(t *testing.T) {
			d, err := r.GetDSA(name)
			if err != nil {
				t.Fatalf("GetDSA: %v", err)
			}
			pub, priv, err := d.GenerateKeyPair()
			if err != nil {
				t.Fatalf("GenerateKeyPair: %v", err)
			}
			orig := bytes.Clone(priv)

			for i := 0; i < 2; i++ {
				sig, err := d.Sign(priv, msg)
				if err != nil {
					t.Fatalf("Sign #%d: %v", i+1, err)
				}
				if !d.Verify(pub, msg, sig) {
					t.Fatalf("Sign #%d produced a signature that does not verify", i+1)
				}
				if subtle.ConstantTimeCompare(priv, orig) != 1 {
					t.Fatalf("Sign #%d modified the caller's private key", i+1)
				}
			}
			if d.Verify(pub, append([]byte("x"), msg...), mustSign(t, d, priv, msg)) {
				t.Fatal("signature verified for a different message")
			}
		})
	}
}

// TestRatchetEphemeralKeyReuse mirrors StreamOpen: a ratchet ephemeral key
// receives more than one message before the receiver rotates it, and the
// state holding that key is persisted after each message.
func TestRatchetEphemeralKeyReuse(t *testing.T) {
	for _, suite := range []string{"Hybrid-ML-KEM-768+X25519", "Hybrid-Oqs-ML-KEM-768+X25519", "Hybrid-Oqs-HQC-3+X25519"} {
		t.Run(suite, func(t *testing.T) {
			pub, priv, err := GenerateEphemeralKEM(suite)
			if err != nil {
				t.Fatalf("GenerateEphemeralKEM: %v", err)
			}
			orig := bytes.Clone(priv)
			for i := 0; i < 3; i++ {
				ct, ss, err := EncapsulateEphemeral(suite, pub)
				if err != nil {
					t.Fatalf("EncapsulateEphemeral #%d: %v", i+1, err)
				}
				got, err := DecapsulateEphemeral(suite, ct, priv)
				if err != nil {
					t.Fatalf("DecapsulateEphemeral #%d: %v", i+1, err)
				}
				if subtle.ConstantTimeCompare(got, ss) != 1 {
					t.Fatalf("message #%d: shared secret mismatch", i+1)
				}
				if subtle.ConstantTimeCompare(priv, orig) != 1 {
					t.Fatalf("message #%d: ephemeral private key was modified", i+1)
				}
			}
		})
	}
}

func mustSign(t *testing.T, d DSA, priv, msg []byte) []byte {
	t.Helper()
	sig, err := d.Sign(priv, msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return sig
}

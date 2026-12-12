package crypto

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// hybridVector is a stored key, ciphertext or signature of a hybrid
// algorithm. The vectors were made by the code before the classical halves
// moved into a table (2026-12-12): existing keys must keep working.
type hybridVector struct {
	Name string `json:"name"`
	Pub  string `json:"pub,omitempty"`
	Priv string `json:"priv,omitempty"`
	CT   string `json:"ct,omitempty"`
	SS   string `json:"ss,omitempty"`
	Msg  string `json:"msg,omitempty"`
	Sig  string `json:"sig,omitempty"`
}

// hybridGolden is one file of stored vectors and the algorithms in it.
type hybridGolden struct {
	file       string
	kems, dsas []string
}

var hybridGoldens = []hybridGolden{
	{"testdata/hybrid-vectors.golden.json",
		[]string{"Hybrid-ML-KEM-768+X25519", "Hybrid-ML-KEM-1024+X448"},
		[]string{"Hybrid-ML-DSA-65+Ed25519", "Hybrid-ML-DSA-87+Ed448"}},
	// The NIST P-curve hybrids (2026-12-12). Their ECDH secrets and ECDSA
	// halves were checked once with Python cryptography 51.
	{"testdata/pcurve-vectors.golden.json",
		[]string{"Hybrid-ML-KEM-768+ECDH-P-256", "Hybrid-ML-KEM-1024+ECDH-P-384"},
		[]string{"Hybrid-ML-DSA-44+ECDSA-P-256", "Hybrid-ML-DSA-65+ECDSA-P-256", "Hybrid-ML-DSA-65+ECDSA-P-384", "Hybrid-ML-DSA-87+ECDSA-P-384", "Hybrid-ML-DSA-87+ECDSA-P-521"}},
}

// TestHybridGolden: the stored vectors still decapsulate to the same shared
// secret and still verify. PQPG_WRITE_HYBRID_GOLDEN=1 writes the files that
// do not exist yet; an existing file is never rewritten.
func TestHybridGolden(t *testing.T) {
	for _, g := range hybridGoldens {
		t.Run(filepath.Base(g.file), func(t *testing.T) { checkHybridGolden(t, g) })
	}
}

func checkHybridGolden(t *testing.T, g hybridGolden) {
	path := filepath.FromSlash(g.file)
	if _, err := os.Stat(path); err != nil && os.Getenv("PQPG_WRITE_HYBRID_GOLDEN") == "1" {
		writeHybridGolden(t, path, g)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var vs []hybridVector
	if err := json.Unmarshal(data, &vs); err != nil {
		t.Fatal(err)
	}
	if len(vs) != len(g.kems)+len(g.dsas) {
		t.Fatalf("%d vectors", len(vs))
	}
	r := NewRegistry()
	for _, v := range vs {
		t.Run(v.Name, func(t *testing.T) {
			if v.CT != "" {
				kem, err := r.GetKEM(v.Name)
				if err != nil {
					t.Fatal(err)
				}
				ss, err := kem.Decapsulate(unhex(t, v.CT), unhex(t, v.Priv))
				if err != nil || !bytes.Equal(ss, unhex(t, v.SS)) {
					t.Fatalf("shared secret changed (%v)", err)
				}
				pub := unhex(t, v.Pub)
				if len(pub) != kem.PublicKeySize() || len(unhex(t, v.CT)) != kem.CiphertextSize() {
					t.Fatal("sizes changed")
				}
				return
			}
			dsa, err := r.GetDSA(v.Name)
			if err != nil {
				t.Fatal(err)
			}
			pub, msg, sig := unhex(t, v.Pub), unhex(t, v.Msg), unhex(t, v.Sig)
			if !dsa.Verify(pub, msg, sig) {
				t.Fatal("stored signature no longer verifies")
			}
			if dsa.Verify(pub, append(msg, 0), sig) {
				t.Fatal("verifies another message")
			}
			if len(pub) != dsa.PublicKeySize() || len(sig) != dsa.SignatureSize() {
				t.Fatal("sizes changed")
			}
		})
	}
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func writeHybridGolden(t *testing.T, path string, g hybridGolden) {
	if _, err := os.Stat(path); err == nil {
		t.Fatalf("%s exists; it is never rewritten", path)
	}
	r := NewRegistry()
	var vs []hybridVector
	for _, name := range g.kems {
		kem, err := r.GetKEM(name)
		if err != nil {
			t.Fatal(err)
		}
		pub, priv, err := kem.GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		ct, ss, err := kem.Encapsulate(pub)
		if err != nil {
			t.Fatal(err)
		}
		vs = append(vs, hybridVector{Name: name, Pub: hex.EncodeToString(pub), Priv: hex.EncodeToString(priv), CT: hex.EncodeToString(ct), SS: hex.EncodeToString(ss)})
	}
	for _, name := range g.dsas {
		dsa, err := r.GetDSA(name)
		if err != nil {
			t.Fatal(err)
		}
		pub, priv, err := dsa.GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		msg := []byte("PQPG hybrid signature vector")
		sig, err := dsa.Sign(priv, msg)
		if err != nil {
			t.Fatal(err)
		}
		vs = append(vs, hybridVector{Name: name, Pub: hex.EncodeToString(pub), Msg: hex.EncodeToString(msg), Sig: hex.EncodeToString(sig)})
	}
	data, err := json.MarshalIndent(vs, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

package openpgp_pqc

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func fuzzVector(f *testing.F, name string) []byte {
	f.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "rfc9980", name))
	if err != nil {
		f.Fatal(err)
	}
	return b
}

// FuzzDecryptAndVerify: no input may crash decryption, and nothing may be
// written unless the message decrypts and its signature verifies.
func FuzzDecryptAndVerify(f *testing.F) {
	pub, priv := fuzzVector(f, "a3-public.asc"), fuzzVector(f, "a3-secret.asc")
	f.Add(fuzzVector(f, "a3-message.asc"))
	f.Add([]byte("-----BEGIN PGP MESSAGE-----\n\n-----END PGP MESSAGE-----\n"))
	e := NewEngine()
	f.Fuzz(func(t *testing.T, msg []byte) {
		var out bytes.Buffer
		if err := e.DecryptAndVerify(bytes.NewReader(msg), &out, priv, nil, pub); err != nil && out.Len() != 0 {
			t.Fatalf("failed with %d bytes written: %v", out.Len(), err)
		}
	})
}

func FuzzVerifyCleartext(f *testing.F) {
	pub := fuzzVector(f, "a3-public.asc")
	f.Add([]byte("-----BEGIN PGP SIGNED MESSAGE-----\n\nx\n-----BEGIN PGP SIGNATURE-----\n\n-----END PGP SIGNATURE-----\n"))
	e := NewEngine()
	f.Fuzz(func(t *testing.T, msg []byte) {
		_, _ = e.VerifyCleartext(msg, pub)
	})
}

func FuzzVerifyDetached(f *testing.F) {
	pub := fuzzVector(f, "a3-public.asc")
	f.Add([]byte("Testing\n"), fuzzVector(f, "a3-detached.asc"))
	e := NewEngine()
	f.Fuzz(func(t *testing.T, data, sig []byte) {
		_ = e.VerifyDetached(bytes.NewReader(data), bytes.NewReader(sig), pub)
	})
}

// FuzzPublicKey: key parsing and the post-quantum check must not crash.
func FuzzPublicKey(f *testing.F) {
	for _, v := range []string{"a1-public.asc", "a3-public.asc", "a4-public.asc"} {
		f.Add(fuzzVector(f, v))
	}
	f.Fuzz(func(t *testing.T, key []byte) {
		if k, err := PublicKey(key); err == nil {
			_ = Algorithms(k)
		}
	})
}

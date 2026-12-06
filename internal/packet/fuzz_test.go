package packet

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Fuzz targets for every parser and decrypt path that reads a file someone
// else may have written. Each one checks that arbitrary input never panics
// and never yields output together with an error. Run one with, e.g.
//
//	go test -run '^$' -fuzz FuzzStatelessOpen -fuzztime 60s ./internal/packet/
//
// Without -fuzz, `go test` runs each target once per seed.

func FuzzStatelessOpen(f *testing.F) {
	alice, alicePub := loadTestIdentity(f, "alice")
	bob, bobPub := loadTestIdentity(f, "bob")
	var env bytes.Buffer
	if err := StatelessSeal(bytes.NewReader([]byte("fuzz seed")), &env, alice, bobPub, "Gzip"); err != nil {
		f.Fatal(err)
	}
	f.Add(env.Bytes())
	f.Add(withOuterHeaderNoT(env.Bytes(), `{"v":2,"outer_xof":"SHAKE256","outer_aead":"AES-256-GCM","outer_nonce":"AA==","is_stateless":true}`))
	if b, err := os.ReadFile(filepath.Join("testdata", "legacy-v1", "stateless-alice-to-bob-chacha20-sha3512-zstd-1000.pqc")); err == nil {
		f.Add(b)
	}
	f.Add([]byte(OuterHeaderBoundary + "\n\n"))
	store := newTestStore(f)

	f.Fuzz(func(t *testing.T, data []byte) {
		var out bytes.Buffer
		_, err := StatelessOpen(bytes.NewReader(data), &out, store, bob, alicePub)
		if err != nil && out.Len() != 0 {
			t.Fatalf("error %v with %d bytes of output", err, out.Len())
		}
	})
}

// withOuterHeaderNoT replaces an envelope's outer header with raw JSON.
func withOuterHeaderNoT(env []byte, json string) []byte {
	lines := strings.Split(string(env), "\n")
	for i, l := range lines {
		if l == OuterHeaderBoundary && i+1 < len(lines) {
			lines[i+1] = b64(json)
		}
	}
	return []byte(strings.Join(lines, "\n"))
}

func FuzzVaultOpen(f *testing.F) {
	alice, _ := loadTestIdentity(f, "alice")
	for _, comp := range compressions {
		var v bytes.Buffer
		if err := VaultSeal(bytes.NewReader([]byte("fuzz seed vault")), &v, alice, comp); err != nil {
			f.Fatal(err)
		}
		f.Add(v.Bytes())
	}
	f.Add([]byte(VaultHeaderBoundary + "\n" + b64(`{"v":2,"aead_suite":"AES-256-GCM","nonce":"AA==","compression":"Gzip"}`) + "\n" + VaultPayloadBoundary + "\n" + VaultEndBoundary + "\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		var out bytes.Buffer
		_, err := VaultOpen(bytes.NewReader(data), &out, alice)
		if err != nil && out.Len() != 0 {
			t.Fatalf("error %v with %d bytes of output", err, out.Len())
		}
	})
}

func FuzzSharedVaultUnlock(f *testing.F) {
	var v bytes.Buffer
	shares, err := SharedVaultLock(bytes.NewReader([]byte("fuzz seed shared")), &v, "AES-256-GCM", "SHAKE256", "Zstd", 3, 2)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(v.Bytes(), shares[0], shares[1])
	f.Add(v.Bytes(), shares[0], shares[0])
	f.Add(v.Bytes(), "0.AAAA", "x.y")
	f.Add([]byte(SharedHeaderBoundary+"\n"+b64(`{"aead_suite":"AES-256-GCM","xof_suite":"nope","vss_commitments":["AA=="]}`)+"\n"+SharedPayloadBoundary+"\n"), shares[0], shares[1])

	f.Fuzz(func(t *testing.T, data []byte, s1, s2 string) {
		var out bytes.Buffer
		err := SharedVaultUnlock(bytes.NewReader(data), &out, []string{s1, s2})
		if err != nil && out.Len() != 0 {
			t.Fatalf("error %v with %d bytes of output", err, out.Len())
		}
	})
}

func FuzzVerifyDetached(f *testing.F) {
	alice, alicePub := loadTestIdentity(f, "alice")
	msg := []byte("fuzz seed message")
	sig, err := SignCleartextStream(bytes.NewReader(msg), alice, "SHAKE256")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(sig, msg)
	f.Add(DetachedFooter+"\n"+DetachedHeader, msg)
	f.Add(DetachedHeader, msg)
	f.Add("", msg)

	f.Fuzz(func(t *testing.T, sig string, msg []byte) {
		_ = VerifyCleartextStream(bytes.NewReader(msg), sig, alicePub)
		_ = VerifyStatefulCleartextStream(bytes.NewReader(msg), sig, alicePub)
	})
}

func FuzzExtractFromImage(f *testing.F) {
	carrier := filepath.Join(f.TempDir(), "carrier.png")
	img := image.NewNRGBA(image.Rect(0, 0, 16, 16))
	for i := range img.Pix {
		img.Pix[i] = byte(i)
	}
	img.Set(0, 0, color.NRGBA{1, 2, 3, 255})
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		f.Fatal(err)
	}
	if err := os.WriteFile(carrier, buf.Bytes(), 0600); err != nil {
		f.Fatal(err)
	}
	stego := filepath.Join(f.TempDir(), "stego.png")
	if err := EmbedInImage(bytes.NewReader([]byte("hidden")), carrier, stego, "png"); err != nil {
		f.Fatal(err)
	}
	seed, err := os.ReadFile(stego)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add(buf.Bytes())

	f.Fuzz(func(t *testing.T, data []byte) {
		path := filepath.Join(t.TempDir(), "in.png")
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := ExtractFromImage(path, &out); err != nil && out.Len() != 0 {
			t.Fatalf("error %v with %d bytes of output", err, out.Len())
		}
	})
}

func FuzzExtractFromAudio(f *testing.F) {
	f.Add([]byte("RIFF\x24\x00\x00\x00WAVEfmt \x10\x00\x00\x00\x01\x00\x01\x00\x44\xac\x00\x00\x88\x58\x01\x00\x02\x00\x10\x00data\x00\x00\x00\x00"), ".wav")
	f.Add([]byte("FORM\x00\x00\x00\x00AIFF"), ".aiff")

	f.Fuzz(func(t *testing.T, data []byte, ext string) {
		if ext != ".wav" && ext != ".aiff" {
			ext = ".wav"
		}
		path := filepath.Join(t.TempDir(), "in"+ext)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := ExtractFromAudio(path, &out); err != nil && out.Len() != 0 {
			t.Fatalf("error %v with %d bytes of output", err, out.Len())
		}
	})
}

package packet

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"testing"

	"github.com/gh4rib/pqpg/internal/identity"
)

// Fuzz targets for every parser and decrypt path that reads a file someone
// else may have written. Each one checks that arbitrary input never panics
// and never yields output together with an error. Run one with, e.g.
//
//	go test -run '^$' -fuzz FuzzOpen -fuzztime 60s ./internal/packet/
//
// Without -fuzz, `go test` runs each target once per seed.

func FuzzOpen(f *testing.F) {
	alice, alicePub := loadTestIdentity(f, "alice")
	bob, bobPub := loadTestIdentity(f, "bob")
	for _, comp := range compressions {
		var msg bytes.Buffer
		if err := Seal(bytes.NewReader([]byte("fuzz seed")), &msg, alice, []*identity.Profile{bobPub}, comp); err != nil {
			f.Fatal(err)
		}
		f.Add(msg.Bytes())
	}
	f.Add([]byte("-----BEGIN PQPG MESSAGE-----\n\n"))
	store := newTestStore(f)

	f.Fuzz(func(t *testing.T, data []byte) {
		var out bytes.Buffer
		_, err := Open(bytes.NewReader(data), &out, store, bob, []*identity.Profile{alicePub})
		if err != nil && out.Len() != 0 {
			t.Fatalf("error %v with %d bytes of output", err, out.Len())
		}
	})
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

	f.Fuzz(func(t *testing.T, data []byte) {
		var out bytes.Buffer
		err := VaultOpen(bytes.NewReader(data), &out, alice)
		if err != nil && out.Len() != 0 {
			t.Fatalf("error %v with %d bytes of output", err, out.Len())
		}
	})
}

func FuzzVerifyDetached(f *testing.F) {
	alice, alicePub := loadTestIdentity(f, "alice")
	msg := []byte("fuzz seed message")
	sig, err := SignDetached(bytes.NewReader(msg), alice)
	if err != nil {
		f.Fatal(err)
	}
	f.Add([]byte(sig), msg)
	f.Add([]byte("-----BEGIN PQPG SIGNATURE-----"), msg)
	f.Add([]byte{}, msg)

	f.Fuzz(func(t *testing.T, sig []byte, msg []byte) {
		_, _ = VerifyDetached(bytes.NewReader(msg), sig, alicePub)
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

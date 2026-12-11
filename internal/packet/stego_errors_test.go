package packet

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
)

// zeros is an endless reader.
type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func TestStegoRefusals(t *testing.T) {
	dir := t.TempDir()
	path := func(n string) string { return filepath.Join(dir, n) }
	garbage := path("garbage.png")
	if err := os.WriteFile(garbage, []byte("not an image"), 0o600); err != nil {
		t.Fatal(err)
	}
	boom := errors.New("boom")
	for name, r := range map[string]io.Reader{"empty": strings.NewReader(""), "unreadable": iotest.ErrReader(boom)} {
		if err := EmbedInImage(r, garbage, path("o.png"), "png"); err == nil {
			t.Errorf("%s payload hidden in an image", name)
		}
		if err := EmbedInAudio(r, garbage, path("o.wav"), "wav"); err == nil {
			t.Errorf("%s payload hidden in audio", name)
		}
	}
	if b, err := readPayload(io.LimitReader(zeros{}, 10)); err != nil || len(b) != 10 {
		t.Errorf("readPayload: %d, %v", len(b), err)
	}
	for _, carrier := range []string{garbage, path("missing.png")} {
		if err := EmbedInImage(strings.NewReader("x"), carrier, path("o.png"), "png"); err == nil {
			t.Errorf("hid in %s", carrier)
		}
		if err := ExtractFromImage(carrier, io.Discard); err == nil {
			t.Errorf("extracted from %s", carrier)
		}
		if err := EmbedInAudio(strings.NewReader("x"), carrier, path("o.wav"), "wav"); err == nil {
			t.Errorf("hid in %s as audio", carrier)
		}
		if err := ExtractFromAudio(carrier, io.Discard); err == nil {
			t.Errorf("extracted from %s as audio", carrier)
		}
	}

	// A carrier that does not keep the payload is an error.
	extract := func(s string, err error) func(string, io.Writer) error {
		return func(_ string, w io.Writer) error { _, _ = io.Copy(w, bytes.NewBufferString(s)); return err }
	}
	if err := checkEmbedded("", []byte("data"), extract("data", nil)); err != nil {
		t.Error(err)
	}
	if err := checkEmbedded("", []byte("data"), extract("dAta", nil)); err == nil {
		t.Error("a changed payload passed")
	}
	if err := checkEmbedded("", []byte("data"), extract("data", boom)); !errors.Is(err, boom) {
		t.Errorf("failed extraction: %v", err)
	}
}

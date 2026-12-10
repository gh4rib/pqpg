package packet

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"testing"
)

// TestStegoTransparentCarrier: the payload must survive in pixels that are
// partly or fully transparent.
func TestStegoTransparentCarrier(t *testing.T) {
	payload := bytes.Repeat([]byte("payload "), 100)
	for _, alpha := range []uint8{0, 1, 128, 255} {
		for _, format := range []string{"png", "bmp"} {
			dir := t.TempDir()
			img := image.NewNRGBA(image.Rect(0, 0, 64, 64))
			for i := range 64 * 64 {
				img.SetNRGBA(i%64, i/64, color.NRGBA{uint8(i), uint8(i / 3), uint8(i / 5), alpha})
			}
			var b bytes.Buffer
			if err := png.Encode(&b, img); err != nil {
				t.Fatal(err)
			}
			in, out := filepath.Join(dir, "in.png"), filepath.Join(dir, "out."+format)
			if err := os.WriteFile(in, b.Bytes(), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := EmbedInImage(bytes.NewReader(payload), in, out, format); err != nil {
				t.Fatal(err)
			}
			var got bytes.Buffer
			if err := ExtractFromImage(out, &got); err != nil || !bytes.Equal(got.Bytes(), payload) {
				t.Errorf("%s, alpha %d: payload lost (%v)", format, alpha, err)
			}
		}
	}
}

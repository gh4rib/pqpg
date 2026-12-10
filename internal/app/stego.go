package app

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/gh4rib/pqpg/internal/packet"
)

// IsAudioCarrier reports whether a carrier path names an audio file (WAV
// or AIFF) rather than an image.
func IsAudioCarrier(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".wav", ".aiff", ".aif":
		return true
	}
	return false
}

// checkCarrierFormat reports whether an output format fits a carrier.
func checkCarrierFormat(carrierPath, format string) error {
	audio := IsAudioCarrier(carrierPath)
	if audio && format != "wav" && format != "aiff" || !audio && format != "png" && format != "bmp" {
		return errors.New("output format " + format + " does not fit the carrier")
	}
	return nil
}

// embed hides payload in a copy of carrierPath written to out.
func embed(payload io.Reader, carrierPath, out, format string) error {
	if IsAudioCarrier(carrierPath) {
		return packet.EmbedInAudio(payload, carrierPath, out, format)
	}
	return packet.EmbedInImage(payload, carrierPath, out, format)
}

// HideInCarrier hides the file payloadPath in the least significant bits
// of carrierPath, writing <carrier>_stego.<format> in the current directory.
// format is "png" or "bmp" for an image carrier, "wav" or "aiff" for audio.
// It returns the output's name.
func HideInCarrier(payloadPath, carrierPath, format string) (string, error) {
	if err := checkCarrierFormat(carrierPath, format); err != nil {
		return "", err
	}
	payload, err := os.Open(payloadPath) // #nosec G304 -- a file the user chose to hide
	if err != nil {
		return "", err
	}
	defer payload.Close()

	base := filepath.Base(carrierPath)
	name := strings.TrimSuffix(base, filepath.Ext(base)) + "_stego." + format
	// Reserve a new name, so the embedding never overwrites another file.
	f, out, err := CreateOutputFile(name)
	if err != nil {
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", errors.Join(err, removeLeftover(out))
	}
	defer trackOutput(out)()
	if err := embed(payload, carrierPath, out, format); err != nil {
		return "", errors.Join(err, removeLeftover(out))
	}
	return out, nil
}

// ExtractFromCarrier recovers the payload hidden in carrierPath, writing
// extracted_payload.asc in the current directory, and returns its name.
func ExtractFromCarrier(carrierPath string) (string, error) {
	return writeOutput("extracted_payload.asc", func(w io.Writer) error {
		return ExtractStream(carrierPath, w)
	})
}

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

// HideInCarrier hides the file payloadPath in the least significant bits
// of carrierPath, writing <carrier>_stego.<format> in the current directory.
// format is "png" or "bmp" for an image carrier, "wav" or "aiff" for audio.
// It returns the output's name.
func HideInCarrier(payloadPath, carrierPath, format string) (string, error) {
	audio := IsAudioCarrier(carrierPath)
	switch {
	case audio && format != "wav" && format != "aiff",
		!audio && format != "png" && format != "bmp":
		return "", errors.New("output format " + format + " does not fit the carrier")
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
	if audio {
		err = packet.EmbedInAudio(payload, carrierPath, out, format)
	} else {
		err = packet.EmbedInImage(payload, carrierPath, out, format)
	}
	if err != nil {
		return "", errors.Join(err, removeLeftover(out))
	}
	return out, nil
}

// ExtractFromCarrier recovers the payload hidden in carrierPath, writing
// extracted_payload.asc in the current directory, and returns its name.
func ExtractFromCarrier(carrierPath string) (string, error) {
	return writeOutput("extracted_payload.asc", func(w io.Writer) error {
		if IsAudioCarrier(carrierPath) {
			return packet.ExtractFromAudio(carrierPath, w)
		}
		return packet.ExtractFromImage(carrierPath, w)
	})
}

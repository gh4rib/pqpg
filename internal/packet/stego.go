package packet

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/draw"
	_ "image/gif"  // Register GIF decoder
	_ "image/jpeg" // Register JPEG decoder
	"image/png"
	"io"
	"os"
	"strings"

	"golang.org/x/image/bmp"
	_ "golang.org/x/image/tiff" // Register TIFF decoder
	_ "golang.org/x/image/webp" // Register WEBP decoder
)

// maxStegoPayload bounds the payload read into memory, far above what
// practical carriers hold.
const maxStegoPayload = 256 << 20

// readPayload reads the payload to hide.
func readPayload(payload io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(payload, maxStegoPayload+1))
	switch {
	case err != nil:
		return nil, fmt.Errorf("failed to read payload: %w", err)
	case len(b) == 0:
		return nil, errors.New("payload is empty")
	case len(b) > maxStegoPayload:
		return nil, fmt.Errorf("payload too large: at most %d MiB", maxStegoPayload>>20)
	}
	return b, nil
}

// checkEmbedded extracts the payload from the written carrier at path, so a
// carrier that does not keep it is an error now instead of a loss later.
func checkEmbedded(path string, payload []byte, extract func(string, io.Writer) error) error {
	var got bytes.Buffer
	if err := extract(path, &got); err != nil {
		return fmt.Errorf("the payload cannot be read back from the carrier: %w", err)
	}
	if !bytes.Equal(got.Bytes(), payload) {
		return errors.New("the payload read back from the carrier differs: use another carrier")
	}
	return nil
}

// decodeCarrier decodes a carrier image. A crafted header can claim any
// size, and image.Decode allocates it, so absurd dimensions are refused
// first.
func decodeCarrier(f io.ReadSeeker) (image.Image, error) {
	cfg, _, err := image.DecodeConfig(f)
	if err != nil {
		return nil, fmt.Errorf("unsupported image format or corrupt file: %w", err)
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || int64(cfg.Width)*int64(cfg.Height) > maxCarrierPixels {
		return nil, fmt.Errorf("carrier image is %dx%d; at most %d pixels are supported", cfg.Width, cfg.Height, maxCarrierPixels)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	img, _, err := image.Decode(f)
	if err != nil {
		return nil, fmt.Errorf("unsupported image format or corrupt file: %w", err)
	}
	return img, nil
}

// EmbedInImage hides payload in the least significant bits of a carrier
// image and writes it to outputPath as PNG or BMP, then checks that it can
// be extracted. It does not encrypt: hide only data that is already
// encrypted.
func EmbedInImage(payload io.Reader, carrierPath, outputPath, outputFormat string) error {
	payloadBytes, err := readPayload(payload)
	if err != nil {
		return err
	}
	payloadLen := uint32(len(payloadBytes)) // #nosec G115 -- at most maxStegoPayload

	// 2. Construct the bit stream: [4-Byte Length Header] + [Payload]
	bitStream := new(bytes.Buffer)
	lengthHeader := make([]byte, 4)
	binary.LittleEndian.PutUint32(lengthHeader, payloadLen)
	bitStream.Write(lengthHeader)
	bitStream.Write(payloadBytes)

	data := bitStream.Bytes()
	totalBits := len(data) * 8

	// 3. Load Carrier Image (Auto-detects JPG, PNG, BMP, GIF, TIFF, WEBP)
	carrierFile, err := os.Open(carrierPath) // #nosec G304 -- chosen by the user
	if err != nil {
		return fmt.Errorf("failed to open carrier image: %w", err)
	}
	defer carrierFile.Close()

	img, err := decodeCarrier(carrierFile)
	if err != nil {
		return err
	}

	bounds := img.Bounds()

	// Convert to high-performance NRGBA matrix for direct memory manipulation
	canvas := image.NewNRGBA(bounds)
	draw.Draw(canvas, bounds, img, bounds.Min, draw.Src)

	// 4. Capacity Check (3 bits per pixel: R, G, B)
	maxBits := (bounds.Dx() * bounds.Dy()) * 3
	if totalBits > maxBits {
		return fmt.Errorf("payload too large. Need %d bits, carrier only holds %d bits", totalBits, maxBits)
	}

	// 5. High-Speed LSB Injection
	var bitIndex int
	for i := 0; i < len(canvas.Pix) && bitIndex < totalBits; i += 4 {
		for j := 0; j < 3 && bitIndex < totalBits; j++ {
			byteIdx := bitIndex / 8
			bitInByte := 7 - (bitIndex % 8)
			bit := (data[byteIdx] >> bitInByte) & 1

			canvas.Pix[i+j] = (canvas.Pix[i+j] & 0xFE) | bit
			bitIndex++
		}
	}

	// 6. Save as Lossless Output (PNG or BMP)
	outFile, err := os.Create(outputPath) // #nosec G304 -- chosen by the user
	if err != nil {
		return fmt.Errorf("failed to create stego image: %w", err)
	}
	defer outFile.Close()

	format := strings.ToLower(outputFormat)
	if format == "bmp" {
		// BMP is completely uncompressed. Massive file size, but instant encoding.
		if err := bmp.Encode(outFile, canvas); err != nil {
			return fmt.Errorf("failed to encode BMP: %w", err)
		}
	} else {
		// Default to PNG. Smaller file size, slightly slower encoding due to DEFLATE math.
		encoder := png.Encoder{CompressionLevel: png.BestCompression}
		if err := encoder.Encode(outFile, canvas); err != nil {
			return fmt.Errorf("failed to encode PNG: %w", err)
		}
	}
	if err := outFile.Close(); err != nil {
		return err
	}
	return checkEmbedded(outputPath, payloadBytes, ExtractFromImage)
}

// maxCarrierPixels bounds the size of a carrier image PQPG will decode
// (64 Mpx, about 256 MiB as NRGBA).
const maxCarrierPixels = 1 << 26

// ExtractFromImage recovers a payload hidden in a PNG or BMP carrier. What
// it returns is not authenticated.
func ExtractFromImage(carrierPath string, output io.Writer) error {
	carrierFile, err := os.Open(carrierPath) // #nosec G304 -- chosen by the user
	if err != nil {
		return fmt.Errorf("failed to open stego image: %w", err)
	}
	defer carrierFile.Close()

	img, err := decodeCarrier(carrierFile)
	if err != nil {
		return err
	}

	bounds := img.Bounds()
	canvas := image.NewNRGBA(bounds)
	draw.Draw(canvas, bounds, img, bounds.Min, draw.Src)

	var extractedData []byte
	var currentByte byte
	var bitIndex int
	var payloadLen uint32
	var lengthFound bool

	// High-Speed LSB Extraction
	for i := 0; i < len(canvas.Pix); i += 4 {
		for j := 0; j < 3; j++ {
			bit := canvas.Pix[i+j] & 1
			currentByte = (currentByte << 1) | bit
			bitIndex++

			if bitIndex%8 == 0 {
				extractedData = append(extractedData, currentByte)
				currentByte = 0

				if !lengthFound && len(extractedData) == 4 {
					payloadLen = binary.LittleEndian.Uint32(extractedData)
					lengthFound = true
					extractedData = nil

					maxPossibleBytes := ((bounds.Dx() * bounds.Dy()) * 3) / 8
					if uint64(payloadLen) > uint64(maxPossibleBytes) || payloadLen == 0 { // #nosec G115 -- a size is not negative
						return errors.New("CRITICAL: Stated payload length exceeds image capacity. Carrier is corrupt or empty")
					}
				}

				if lengthFound && uint64(len(extractedData)) == uint64(payloadLen) {
					_, err := output.Write(extractedData)
					return err
				}
			}
		}
	}

	return errors.New("failed to find a complete payload inside the carrier image")
}

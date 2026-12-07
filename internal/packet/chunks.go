package packet

import (
	"compress/gzip"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/klauspost/compress/zstd"
)

// checkCompression returns an error for a compression name that the sealers
// cannot write or decompress cannot read.
func checkCompression(compression string) error {
	switch compression {
	case "Zstd", "Gzip", "None", "":
		return nil
	}
	return fmt.Errorf("unsupported compression %q", compression)
}

// compressReader returns a reader of in compressed with the named codec. The
// caller must Close it; closing it early stops the compressing goroutine.
// An error from in or from the compressor is returned by the reader.
func compressReader(compression string, in io.Reader) (io.ReadCloser, error) {
	if err := checkCompression(compression); err != nil {
		return nil, err
	}
	pr, pw := io.Pipe()
	go func() {
		var err error
		switch compression {
		case "Zstd":
			var zw *zstd.Encoder
			if zw, err = zstd.NewWriter(pw); err == nil {
				_, err = io.Copy(zw, in)
				if cerr := zw.Close(); err == nil {
					err = cerr
				}
			}
		case "Gzip":
			gw := gzip.NewWriter(pw)
			_, err = io.Copy(gw, in)
			if cerr := gw.Close(); err == nil {
				err = cerr
			}
		default:
			_, err = io.Copy(pw, in)
		}
		pw.CloseWithError(err)
	}()
	return pr, nil
}

// chunkADFunc gives the associated data of payload chunk index; final is set
// for the last chunk. A nil chunkADFunc means no associated data.
type chunkADFunc func(index uint64, final bool) []byte

// sealChunks encrypts data as a sequence of base64 lines, one per chunk.
// Every chunk but the last holds exactly ChunkSize bytes of data. The last
// holds the remaining 0..ChunkSize-1 bytes followed by finalPadLen bytes of
// random padding whose last two bytes give its length, so data whose size is
// a multiple of ChunkSize ends with a chunk that is only padding.
//
// Chunk i is sealed under key with nonce buildChunkNonce(baseNonce, i), so
// the caller must use a fresh key or a fresh random baseNonce per payload.
// onCiphertext, if not nil, sees every ciphertext in order. Errors from data,
// from randomness, from sealing and from writing to out are all returned.
func sealChunks(data io.Reader, out io.Writer, aead crypto.AEAD, key, baseNonce []byte, ad chunkADFunc, onCiphertext func([]byte)) error {
	buf := make([]byte, ChunkSize)
	for index := uint64(0); ; index++ {
		n, readErr := io.ReadFull(data, buf)
		if readErr != nil && readErr != io.EOF && readErr != io.ErrUnexpectedEOF {
			return fmt.Errorf("reading input: %w", readErr)
		}
		final := readErr != nil // n < ChunkSize
		plaintext := buf[:n]
		if final {
			padLen := finalPadLen(n)
			pad := make([]byte, padLen)
			if _, err := rand.Read(pad); err != nil {
				return fmt.Errorf("padding: %w", err)
			}
			binary.LittleEndian.PutUint16(pad[padLen-2:], uint16(padLen)) // #nosec G115 -- finalPadLen is 2..4097
			plaintext = append(plaintext, pad...)
		}

		var chunkAD []byte
		if ad != nil {
			chunkAD = ad(index, final)
		}
		ciphertext, err := aead.Seal(key, buildChunkNonce(baseNonce, index), plaintext, chunkAD)
		if err != nil {
			return fmt.Errorf("chunk encryption failed: %w", err)
		}
		if onCiphertext != nil {
			onCiphertext(ciphertext)
		}
		if _, err := fmt.Fprintf(out, "%s\n", base64.StdEncoding.EncodeToString(ciphertext)); err != nil {
			return err
		}
		if final {
			return nil
		}
	}
}

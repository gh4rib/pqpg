package packet

import (
	"bufio"
	"compress/gzip"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/gh4rib/pqpg/internal/spool"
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

// Line length limits for the parsers. A chunk line is a base64 ciphertext of
// at most ChunkSize + 4097 bytes plus an AEAD tag; a header line holds JSON
// with KEM ciphertexts or VSS commitments.
const (
	maxChunkLine  = 2 * ChunkSize
	maxHeaderLine = 1 << 20
)

var errLineTooLong = errors.New("invalid file: line too long")

// readLine reads one line of at most max bytes (newline included). Like
// bufio.Reader.ReadString it returns the data read before an error, so a
// last line without a newline is returned together with io.EOF.
func readLine(r *bufio.Reader, max int) (string, error) {
	var sb strings.Builder
	for {
		frag, err := r.ReadSlice('\n')
		if sb.Len()+len(frag) > max {
			return "", errLineTooLong
		}
		sb.Write(frag)
		if err != bufio.ErrBufferFull {
			return sb.String(), err
		}
	}
}

// skipToLine reads lines until one equal to boundary (ignoring surrounding
// space), so files may carry text before their first marker.
func skipToLine(r *bufio.Reader, boundary string) error {
	for {
		line, err := readLine(r, maxHeaderLine)
		if strings.TrimSpace(line) == boundary {
			return nil
		}
		if err != nil {
			return fmt.Errorf("invalid file: %s not found", boundary)
		}
	}
}

// readBase64Line reads one line and decodes it as standard base64.
func readBase64Line(r *bufio.Reader, max int, what string) ([]byte, error) {
	line, err := readLine(r, max)
	if err != nil && err != io.EOF {
		return nil, fmt.Errorf("invalid file: reading %s: %w", what, err)
	}
	b, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(line))
	if derr != nil || len(b) == 0 {
		return nil, fmt.Errorf("invalid file: corrupt %s encoding", what)
	}
	return b, nil
}

// expectLine reads one line and checks that it is boundary.
func expectLine(r *bufio.Reader, boundary string) error {
	line, _ := readLine(r, maxHeaderLine)
	if strings.TrimSpace(line) != boundary {
		return fmt.Errorf("invalid file structure: expected %s", boundary)
	}
	return nil
}

// openChunks reads the base64 chunk lines that sealChunks wrote, up to the
// line endBoundary, and decrypts them in order. It writes every chunk's
// plaintext to w except the last one, which it passes to finish (nil if
// there were no chunks); finish returns the bytes to write in its place,
// normally the chunk without its padding. ad and onCiphertext are as for
// sealChunks.
//
// w receives plaintext as soon as each chunk authenticates, before the end
// of the payload is reached: it must be a spool, not the caller's output.
func openChunks(r *bufio.Reader, endBoundary string, aead crypto.AEAD, key, baseNonce []byte, ad chunkADFunc, onCiphertext func([]byte), finish func(last []byte) ([]byte, error), w io.Writer) error {
	var pending []byte
	var index uint64
	open := func(final bool) ([]byte, error) {
		var chunkAD []byte
		if ad != nil {
			chunkAD = ad(index, final)
		}
		pt, err := aead.Open(key, buildChunkNonce(baseNonce, index), pending, chunkAD)
		if err != nil {
			return nil, fmt.Errorf("CRITICAL: payload chunk %d failed authentication (wrong key, or the file was changed or truncated)", index)
		}
		index++
		return pt, nil
	}

	for {
		line, err := readLine(r, maxChunkLine)
		line = strings.TrimSpace(line)
		if line == endBoundary {
			var last []byte
			if pending != nil {
				if last, err = open(true); err != nil {
					return err
				}
			}
			data, err := finish(last)
			if err != nil {
				return err
			}
			_, err = w.Write(data)
			return err
		}
		if err == errLineTooLong {
			return err
		}
		if line == "" && err == nil {
			continue
		}
		if err != nil {
			return errors.New("invalid file: payload ends without its end marker")
		}

		ciphertext, err := base64.StdEncoding.DecodeString(line)
		if err != nil {
			return fmt.Errorf("invalid file: corrupt ciphertext encoding in chunk %d", index)
		}
		if onCiphertext != nil {
			onCiphertext(ciphertext)
		}
		if pending != nil {
			pt, err := open(false)
			if err != nil {
				return err
			}
			if _, err := w.Write(pt); err != nil {
				return err
			}
		}
		pending = ciphertext
	}
}

// stripPadding is the usual finish function for openChunks.
func stripPadding(last []byte) ([]byte, error) {
	data, ok := stripFinalPadding(last)
	if !ok {
		return nil, errors.New("corrupt file: invalid final padding")
	}
	return data, nil
}

// release decompresses the verified payload held in src and writes it to out.
// The decompressed data goes to a second spool first, so out receives nothing
// when the compressed stream is corrupt. commit, if not nil, runs after
// decompression succeeds and before anything is written to out; an error from
// it stops the release.
func release(compression string, src *spool.File, out io.Writer, commit func() error) error {
	r, err := src.Reader()
	if err != nil {
		return err
	}
	plain := r
	if compression != "None" && compression != "" {
		dst, err := spool.New()
		if err != nil {
			return err
		}
		defer dst.Close()
		if err := decompress(compression, r, dst); err != nil {
			return fmt.Errorf("decompression failed: %w", err)
		}
		if plain, err = dst.Reader(); err != nil {
			return err
		}
	} else if err := checkCompression(compression); err != nil {
		return err
	}
	if commit != nil {
		if err := commit(); err != nil {
			return err
		}
	}
	_, err = io.Copy(out, plain)
	return err
}

// streamAD returns the chunk associated data of the formats that authenticate
// their header and end (vault v3, shared vault v2):
//
//	label || len(header) (8 bytes, big endian) || header || index (8 bytes) || final (1 byte)
//
// header is the exact JSON header as it appears (base64-decoded) in the file,
// so changing any header field makes every chunk fail. The final flag makes a
// file whose last chunks were cut off fail too: its new last chunk was sealed
// as not final.
func streamAD(label string, header []byte) chunkADFunc {
	return func(index uint64, final bool) []byte {
		ad := make([]byte, 0, len(label)+len(header)+17)
		ad = append(ad, label...)
		ad = binary.BigEndian.AppendUint64(ad, uint64(len(header)))
		ad = append(ad, header...)
		ad = binary.BigEndian.AppendUint64(ad, index)
		if final {
			return append(ad, 1)
		}
		return append(ad, 0)
	}
}

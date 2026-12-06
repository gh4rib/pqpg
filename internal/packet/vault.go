package packet

import (
	"bufio"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/gh4rib/pqpg/internal/identity"
	"github.com/klauspost/compress/zstd"
	"golang.org/x/crypto/hkdf"
)

// VaultMetadata is the cleartext header of a personal vault file.
//
// Version 2 (VaultVersion) always ends the payload with a chunk that carries
// the padding. Version 1 files have no "v" field and omit that chunk when the
// (compressed) data is an exact multiple of ChunkSize; see VaultOpen.
type VaultMetadata struct {
	Version     int    `json:"v,omitempty"`
	AEADSuite   string `json:"aead_suite"`
	Compression string `json:"compression"`
	XOFSuite    string `json:"xof_suite"`
	Nonce       []byte `json:"nonce"`
	Salt        []byte `json:"salt"`
}

// VaultVersion is the vault format VaultSeal writes.
const VaultVersion = 2

// finalPadLen returns the padding the sealer appends after n bytes of final
// data: enough to reach a multiple of 4096, and at least 2 bytes so it can
// hold its own length.
func finalPadLen(n int) int {
	p := 4096 - (n % 4096)
	if p < 2 {
		p += 4096
	}
	return p
}

// stripFinalPadding removes the padding from the last decrypted chunk. It
// returns false when the trailing length field is not one the sealer could
// have written for this chunk.
func stripFinalPadding(chunk []byte) ([]byte, bool) {
	if len(chunk) < 2 {
		return nil, false
	}
	p := int(binary.LittleEndian.Uint16(chunk[len(chunk)-2:]))
	if p < 2 || p > len(chunk) || finalPadLen(len(chunk)-p) != p {
		return nil, false
	}
	return chunk[:len(chunk)-p], true
}

// VaultInfo describes a vault that VaultOpen opened.
type VaultInfo struct {
	// Version is the vault format version.
	Version int
	// RecoveredEnd is set for a version 1 vault whose data was an exact
	// multiple of ChunkSize. PQPG before version 2 cut a few bytes off the
	// end of such vaults when opening them; VaultOpen now returns the whole
	// last chunk.
	RecoveredEnd bool
	// AmbiguousEnd is set for a version 1 vault whose last chunk is exactly
	// ChunkSize long and ends in bytes that look like valid padding. The
	// padding is removed, but if the data was an exact multiple of ChunkSize
	// those bytes were data (about 1 in 16 such vaults).
	AmbiguousEnd bool
}

// deriveVaultKey uses HKDF to guarantee that even fixed-length hashes (like SHA3-512)
// can safely expand to output the massive 160-byte keys required by Threefish-1024.
func deriveVaultKey(privKey, salt []byte, requiredLen int) []byte {
	// We use SHA-512 as the underlying extraction hash for HKDF to guarantee
	// sufficient entropy pool depth for massive post-quantum ciphers.
	kdf := hkdf.New(sha512.New, privKey, salt, []byte(VaultKeyExpansionVersion))
	vaultKey := make([]byte, requiredLen)
	_, _ = io.ReadFull(kdf, vaultKey)
	return vaultKey
}

func VaultSeal(in io.Reader, out io.Writer, myKr *identity.Keyring, compression string) error {
	registry := crypto.NewRegistry()
	aead, err := registry.GetAEAD(myKr.Profile.AEADSuite)
	if err != nil {
		return err
	}

	salt := make([]byte, SaltSize)
	_, _ = io.ReadFull(rand.Reader, salt)

	// DYNAMIC HKDF KEY EXPANSION
	vaultKey := deriveVaultKey(myKr.KEMPrivKey, salt, aead.KeySize())
	defer crypto.Wipe(vaultKey) // HYGIENE

	baseNonce := make([]byte, aead.NonceSize())
	_, _ = io.ReadFull(rand.Reader, baseNonce)

	metadata := VaultMetadata{
		Version:     VaultVersion,
		AEADSuite:   myKr.Profile.AEADSuite,
		XOFSuite:    myKr.Profile.XOFSuite,
		Compression: compression,
		Nonce:       baseNonce,
		Salt:        salt,
	}

	metaBytes, _ := json.Marshal(metadata)
	fmt.Fprintf(out, "%s\n%s\n%s\n", VaultHeaderBoundary, base64.StdEncoding.EncodeToString(metaBytes), VaultPayloadBoundary)

	compReader, compWriter := io.Pipe()
	defer compReader.Close()

	go func() {
		var pipeErr error
		defer func() { compWriter.CloseWithError(pipeErr) }()
		switch compression {
		case "Zstd":
			zw, _ := zstd.NewWriter(compWriter)
			_, pipeErr = io.Copy(zw, in)
			zw.Close()
		case "Gzip":
			gw := gzip.NewWriter(compWriter)
			_, pipeErr = io.Copy(gw, in)
			gw.Close()
		default:
			_, pipeErr = io.Copy(compWriter, in)
		}
	}()

	// Every chunk but the last is ChunkSize bytes of data. The last chunk
	// holds the remaining 0..ChunkSize-1 bytes followed by the padding, so a
	// payload whose size is a multiple of ChunkSize ends with a chunk that
	// is only padding.
	buf := make([]byte, ChunkSize)
	var chunkIndex uint64
	for {
		n, readErr := io.ReadFull(compReader, buf)
		if readErr != nil && readErr != io.EOF && readErr != io.ErrUnexpectedEOF {
			return readErr
		}
		final := readErr != nil // io.EOF or io.ErrUnexpectedEOF: n < ChunkSize
		plaintext := buf[:n]
		if final {
			padLen := finalPadLen(n)
			padBuf := make([]byte, padLen)
			if _, err := io.ReadFull(rand.Reader, padBuf); err != nil {
				return fmt.Errorf("padding: %w", err)
			}
			binary.LittleEndian.PutUint16(padBuf[padLen-2:], uint16(padLen)) // #nosec G115 -- finalPadLen is 2..4097
			plaintext = append(plaintext, padBuf...)
		}

		ciphertext, errSeal := aead.Seal(vaultKey, buildChunkNonce(baseNonce, chunkIndex), plaintext, nil)
		if errSeal != nil {
			return fmt.Errorf("chunk encryption failed: %w", errSeal)
		}
		fmt.Fprintf(out, "%s\n", base64.StdEncoding.EncodeToString(ciphertext))
		chunkIndex++
		if final {
			break
		}
	}

	fmt.Fprintf(out, "%s\n", VaultEndBoundary)
	return nil
}

// VaultOpen decrypts a personal vault sealed with myKr and writes the data to
// out. Output is written only after every chunk has authenticated.
func VaultOpen(in io.Reader, out io.Writer, myKr *identity.Keyring) (info VaultInfo, err error) {
	registry := crypto.NewRegistry()
	reader := bufio.NewReader(in)

	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return info, errors.New("invalid vault file")
		}
		if strings.TrimSpace(line) == VaultHeaderBoundary {
			break
		}
	}

	metaB64, _ := reader.ReadString('\n')
	metaBytes, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(metaB64))
	var metadata VaultMetadata
	if err := json.Unmarshal(metaBytes, &metadata); err != nil {
		return info, err
	}

	switch metadata.Version {
	case 0:
		info.Version = 1
	case VaultVersion:
		info.Version = VaultVersion
	default:
		return info, fmt.Errorf("unsupported vault version %d", metadata.Version)
	}

	payloadBoundary, _ := reader.ReadString('\n')
	if strings.TrimSpace(payloadBoundary) != VaultPayloadBoundary {
		return info, errors.New("invalid vault structure")
	}

	aead, err := registry.GetAEAD(metadata.AEADSuite)
	if err != nil {
		return info, err
	}

	// DYNAMIC HKDF KEY EXPANSION
	vaultKey := deriveVaultKey(myKr.KEMPrivKey, metadata.Salt, aead.KeySize())
	defer crypto.Wipe(vaultKey) // HYGIENE

	tempFile, err := os.CreateTemp("", "pqpg-vault-buffer-*")
	if err != nil {
		return info, fmt.Errorf("failed to allocate secure buffer: %v", err)
	}

	tempFileName := tempFile.Name()
	defer func() {
		tempFile.Close()
		os.Remove(tempFileName)
	}()

	decReader, decWriter := io.Pipe()
	defer decReader.Close()

	go func() {
		var loopErr error
		defer func() { decWriter.CloseWithError(loopErr) }()

		var chunkIndex uint64 = 0
		var prevPlaintext []byte

		for {
			line, err := reader.ReadString('\n')
			line = strings.TrimSpace(line)

			if line == VaultEndBoundary {
				data, ok := stripFinalPadding(prevPlaintext)
				switch {
				case info.Version == 1 && len(prevPlaintext) == ChunkSize && !ok:
					// Version 1 wrote no padding chunk after a full
					// last chunk: it is all data.
					data = prevPlaintext
					info.RecoveredEnd = true
				case info.Version == 1 && len(prevPlaintext) == ChunkSize:
					info.AmbiguousEnd = true
				case info.Version == 1 && prevPlaintext == nil:
					// A version 1 vault of empty data has no chunks.
					data = nil
				case !ok:
					loopErr = errors.New("corrupt vault: invalid final padding")
					return
				}
				decWriter.Write(data)
				break
			}
			if line == "" && err == nil {
				continue
			}
			if err != nil {
				loopErr = errors.New("unexpected EOF")
				return
			}

			ciphertext, _ := base64.StdEncoding.DecodeString(line)
			chunkNonce := buildChunkNonce(metadata.Nonce, chunkIndex)

			plaintext, err := aead.Open(vaultKey, chunkNonce, ciphertext, nil)
			if err != nil {
				loopErr = errors.New("CRITICAL: Decryption failed. Vault key invalid or chunk tampered")
				return
			}

			if prevPlaintext != nil {
				decWriter.Write(prevPlaintext)
			}
			prevPlaintext = plaintext
			chunkIndex++
		}
	}()

	var extractErr error
	switch metadata.Compression {
	case "Zstd":
		zr, _ := zstd.NewReader(decReader)
		defer zr.Close()
		_, extractErr = io.Copy(tempFile, zr)
	case "Gzip":
		gr, _ := gzip.NewReader(decReader)
		defer gr.Close()
		_, extractErr = io.Copy(tempFile, gr)
	default:
		_, extractErr = io.Copy(tempFile, decReader)
	}

	if extractErr != nil {
		return info, fmt.Errorf("extraction aborted: %v", extractErr)
	}

	_, err = tempFile.Seek(0, 0)
	if err != nil {
		return info, err
	}
	_, errOut := io.Copy(out, tempFile)
	return info, errOut
}

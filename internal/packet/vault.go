package packet

import (
	"bufio"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/gh4rib/pqpg/internal/identity"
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

// deriveVaultKey expands the identity's KEM private key and the vault's salt
// into a requiredLen-byte vault key with HKDF-SHA-512 (so even 160-byte
// Threefish-1024 keys come out of one derivation).
func deriveVaultKey(privKey, salt []byte, requiredLen int) ([]byte, error) {
	kdf := hkdf.New(sha512.New, privKey, salt, []byte(VaultKeyExpansionVersion))
	vaultKey := make([]byte, requiredLen)
	if _, err := io.ReadFull(kdf, vaultKey); err != nil {
		return nil, fmt.Errorf("vault key derivation: %w", err)
	}
	return vaultKey, nil
}

// VaultSeal encrypts in for myKr alone: the key is derived from myKr's KEM
// private key and a random salt, so only the same identity can open it.
func VaultSeal(in io.Reader, out io.Writer, myKr *identity.Keyring, compression string) error {
	registry := crypto.NewRegistry()
	aead, err := registry.GetAEAD(myKr.Profile.AEADSuite)
	if err != nil {
		return err
	}

	salt := make([]byte, SaltSize)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	vaultKey, err := deriveVaultKey(myKr.KEMPrivKey, salt, aead.KeySize())
	if err != nil {
		return err
	}
	defer crypto.Wipe(vaultKey) // HYGIENE

	baseNonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(baseNonce); err != nil {
		return err
	}

	compressed, err := compressReader(compression, in)
	if err != nil {
		return err
	}
	defer compressed.Close()

	metadata := VaultMetadata{
		Version:     VaultVersion,
		AEADSuite:   myKr.Profile.AEADSuite,
		XOFSuite:    myKr.Profile.XOFSuite,
		Compression: compression,
		Nonce:       baseNonce,
		Salt:        salt,
	}
	metaBytes, err := json.Marshal(metadata)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(out, "%s\n%s\n%s\n", VaultHeaderBoundary, base64.StdEncoding.EncodeToString(metaBytes), VaultPayloadBoundary); err != nil {
		return err
	}

	if err := sealChunks(compressed, out, aead, vaultKey, baseNonce, nil, nil); err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "%s\n", VaultEndBoundary)
	return err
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
	vaultKey, err := deriveVaultKey(myKr.KEMPrivKey, metadata.Salt, aead.KeySize())
	if err != nil {
		return info, err
	}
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

			ciphertext, err := base64.StdEncoding.DecodeString(line)
			if err != nil {
				loopErr = errors.New("corrupt ciphertext encoding")
				return
			}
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

	extractErr := decompress(metadata.Compression, decReader, tempFile)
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

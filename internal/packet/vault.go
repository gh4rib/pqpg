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

	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/gh4rib/pqpg/internal/identity"
	"github.com/gh4rib/pqpg/internal/spool"
	"golang.org/x/crypto/hkdf"
)

// VaultMetadata is the cleartext header of a personal vault file.
//
// Version 3 (VaultVersion) authenticates the header and the end of the
// payload: every chunk's associated data is streamAD(domainVaultChunkV3,
// header). Versions 1 and 2 use no associated data, so their header can be
// changed and their last chunks cut off unnoticed whenever what is left still
// ends in valid-looking padding. Version 2 always ends the payload with a
// chunk that carries the padding. Version 1 files have no "v" field and omit
// that chunk when the (compressed) data is an exact multiple of ChunkSize;
// see VaultOpen.
type VaultMetadata struct {
	Version     int    `json:"v,omitempty"`
	AEADSuite   string `json:"aead_suite"`
	Compression string `json:"compression"`
	XOFSuite    string `json:"xof_suite"`
	Nonce       []byte `json:"nonce"`
	Salt        []byte `json:"salt"`
}

// VaultVersion is the vault format VaultSeal writes.
const VaultVersion = 3

// domainVaultChunkV3 labels the chunk associated data of vault version 3.
const domainVaultChunkV3 = "PQPG-Vault-v3-Chunk"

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

	if err := sealChunks(compressed, out, aead, vaultKey, baseNonce, streamAD(domainVaultChunkV3, metaBytes), nil); err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "%s\n", VaultEndBoundary)
	return err
}

// VaultOpen decrypts a personal vault sealed with myKr and writes the data to
// out. The vault must name myKr's own AEAD and XOF suites. Output is written
// only after every chunk has authenticated and the data has decompressed;
// until then it is held in an encrypted spool.
func VaultOpen(in io.Reader, out io.Writer, myKr *identity.Keyring) (info VaultInfo, err error) {
	registry := crypto.NewRegistry()
	reader := bufio.NewReader(in)

	if err := skipToLine(reader, VaultHeaderBoundary); err != nil {
		return info, err
	}
	metaBytes, err := readBase64Line(reader, maxHeaderLine, "vault header")
	if err != nil {
		return info, err
	}
	var metadata VaultMetadata
	if err := json.Unmarshal(metaBytes, &metadata); err != nil {
		return info, fmt.Errorf("invalid vault header: %w", err)
	}

	var ad chunkADFunc
	switch metadata.Version {
	case 0:
		info.Version = 1
	case 2:
		info.Version = 2
	case VaultVersion:
		info.Version = VaultVersion
		ad = streamAD(domainVaultChunkV3, metaBytes)
	default:
		return info, fmt.Errorf("unsupported vault version %d", metadata.Version)
	}

	// VaultSeal uses the identity's own suites; a vault naming others was
	// not sealed by this identity, or its header was changed.
	if metadata.AEADSuite != myKr.Profile.AEADSuite || metadata.XOFSuite != myKr.Profile.XOFSuite {
		return info, fmt.Errorf("vault uses %s / %s, but your profile uses %s / %s",
			metadata.AEADSuite, metadata.XOFSuite, myKr.Profile.AEADSuite, myKr.Profile.XOFSuite)
	}
	if err := checkCompression(metadata.Compression); err != nil {
		return info, err
	}

	if err := expectLine(reader, VaultPayloadBoundary); err != nil {
		return info, err
	}

	aead, err := registry.GetAEAD(metadata.AEADSuite)
	if err != nil {
		return info, err
	}
	vaultKey, err := deriveVaultKey(myKr.KEMPrivKey, metadata.Salt, aead.KeySize())
	if err != nil {
		return info, err
	}
	defer crypto.Wipe(vaultKey) // HYGIENE

	finish := func(last []byte) ([]byte, error) {
		data, ok := stripFinalPadding(last)
		switch {
		case info.Version == 1 && len(last) == ChunkSize && !ok:
			// Version 1 wrote no padding chunk after a full last
			// chunk: it is all data.
			info.RecoveredEnd = true
			return last, nil
		case info.Version == 1 && len(last) == ChunkSize:
			info.AmbiguousEnd = true
		case info.Version == 1 && last == nil:
			// A version 1 vault of empty data has no chunks.
			return nil, nil
		case !ok:
			return nil, errors.New("corrupt vault: invalid final padding")
		}
		return data, nil
	}

	payload, err := spool.New()
	if err != nil {
		return info, err
	}
	defer payload.Close()
	if err := openChunks(reader, VaultEndBoundary, aead, vaultKey, metadata.Nonce, ad, nil, finish, payload); err != nil {
		return VaultInfo{Version: info.Version}, err
	}
	if err := release(metadata.Compression, payload, out, nil); err != nil {
		return info, err
	}
	return info, nil
}

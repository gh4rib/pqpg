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

// VaultMetadata is the cleartext header of a personal vault file. The vault
// authenticates the header and the end of the payload: every chunk's
// associated data is streamAD(domainVaultChunk, header), and the payload
// always ends with a chunk that carries the padding. Version must be
// VaultVersion: PQPG opens no other vault format.
type VaultMetadata struct {
	Version     int    `json:"v,omitempty"`
	AEADSuite   string `json:"aead_suite"`
	Compression string `json:"compression"`
	XOFSuite    string `json:"xof_suite"`
	Nonce       []byte `json:"nonce"`
	Salt        []byte `json:"salt"`
}

// VaultVersion is the only vault format VaultSeal writes and VaultOpen
// opens.
const VaultVersion = 3

// domainVaultChunk labels the chunk associated data of the vault format.
const domainVaultChunk = "PQPG-Vault-v3-Chunk"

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
	if err := checkUsable(&myKr.Profile, "your"); err != nil {
		return err
	}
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

	if err := sealChunks(compressed, out, aead, vaultKey, baseNonce, streamAD(domainVaultChunk, metaBytes), nil); err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "%s\n", VaultEndBoundary)
	return err
}

// VaultOpen decrypts a personal vault sealed with myKr and writes the data to
// out. The vault must name myKr's own AEAD and XOF suites. Output is written
// only after every chunk has authenticated and the data has decompressed;
// until then it is held in an encrypted spool.
func VaultOpen(in io.Reader, out io.Writer, myKr *identity.Keyring) error {
	registry := crypto.NewRegistry()
	reader := bufio.NewReader(in)

	if err := skipToLine(reader, VaultHeaderBoundary); err != nil {
		return err
	}
	metaBytes, err := readBase64Line(reader, maxHeaderLine, "vault header")
	if err != nil {
		return err
	}
	var metadata VaultMetadata
	if err := json.Unmarshal(metaBytes, &metadata); err != nil {
		return fmt.Errorf("invalid vault header: %w", err)
	}

	if metadata.Version != VaultVersion {
		return fmt.Errorf("unsupported vault (version %d): PQPG opens only version %d", metadata.Version, VaultVersion)
	}

	// VaultSeal uses the identity's own suites; a vault naming others was
	// not sealed by this identity, or its header was changed.
	if metadata.AEADSuite != myKr.Profile.AEADSuite || metadata.XOFSuite != myKr.Profile.XOFSuite {
		return fmt.Errorf("vault uses %s / %s, but your profile uses %s / %s",
			metadata.AEADSuite, metadata.XOFSuite, myKr.Profile.AEADSuite, myKr.Profile.XOFSuite)
	}
	if err := checkCompression(metadata.Compression); err != nil {
		return err
	}

	if err := expectLine(reader, VaultPayloadBoundary); err != nil {
		return err
	}

	aead, err := registry.GetAEAD(metadata.AEADSuite)
	if err != nil {
		return err
	}
	vaultKey, err := deriveVaultKey(myKr.KEMPrivKey, metadata.Salt, aead.KeySize())
	if err != nil {
		return err
	}
	defer crypto.Wipe(vaultKey) // HYGIENE

	finish := func(last []byte) ([]byte, error) {
		data, ok := stripFinalPadding(last)
		if !ok {
			return nil, errors.New("corrupt vault: invalid final padding")
		}
		return data, nil
	}

	payload, err := spool.New()
	if err != nil {
		return err
	}
	defer payload.Close()
	if err := openChunks(reader, VaultEndBoundary, aead, vaultKey, metadata.Nonce, streamAD(domainVaultChunk, metaBytes), nil, finish, payload); err != nil {
		return err
	}
	return release(metadata.Compression, payload, out, nil)
}

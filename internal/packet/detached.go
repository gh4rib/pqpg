package packet

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/gh4rib/pqpg/internal/identity"
)

// DetachedSignature is the JSON inside an armored detached signature.
// Stateless signatures carry Version DetachedVersion, the only version
// VerifyCleartextStream accepts. Stateful (LMS/XMSS) signatures carry no
// version.
type DetachedSignature struct {
	Version    int    `json:"v,omitempty"`
	SenderName string `json:"sender_name"`
	Timestamp  int64  `json:"timestamp"`
	DSASuite   string `json:"dsa_suite"`
	HashSuite  string `json:"hash_suite"`
	Signature  []byte `json:"signature"`
}

// DetachedVersion is the only detached signature format SignCleartextStream
// writes and VerifyCleartextStream accepts.
const DetachedVersion = 2

// SignCleartextStream hashes in with hashSuite (domain separated) and signs
// the 64-byte digest with senderKr's stateless DSA. It returns an armored
// detached signature naming the sender, the suites and DetachedVersion. A
// revoked or expired key does not sign.
func SignCleartextStream(in io.Reader, senderKr *identity.Keyring, hashSuite string) (string, error) {
	if err := checkUsable(&senderKr.Profile, "your"); err != nil {
		return "", err
	}
	registry := crypto.NewRegistry()

	hasher, err := registry.GetXOF(hashSuite)
	if err != nil {
		return "", err
	}

	// DOMAIN SEPARATION
	hasher.Write([]byte("PQPG-Detached-Signature-v1"))

	// io.Copy automatically handles the streaming chunk loop with a 32KB buffer
	if _, err := io.Copy(hasher.NewWriter(), in); err != nil {
		return "", fmt.Errorf("file hashing interrupted: %w", err)
	}

	// 64-byte digest standardizes the DSA signing block
	digest := hasher.Derive(nil, XOFDeriveSize)

	dsa, err := registry.GetDSA(senderKr.Profile.DSASuite)
	if err != nil {
		return "", fmt.Errorf("your identity has no stateless signature scheme: %w", err)
	}
	sigBytes, err := dsa.Sign(senderKr.DSAPrivKey, digest)
	if err != nil {
		return "", fmt.Errorf("post-quantum signing failed: %w", err)
	}

	sigStruct := DetachedSignature{
		Version:    DetachedVersion,
		SenderName: senderKr.Profile.Name,
		Timestamp:  time.Now().Unix(),
		DSASuite:   senderKr.Profile.DSASuite,
		HashSuite:  hashSuite,
		Signature:  sigBytes,
	}

	rawJSON, err := json.MarshalIndent(sigStruct, "", "  ")
	if err != nil {
		return "", err
	}
	return armorDetached(rawJSON), nil
}

// parseDetachedArmor decodes an armored detached signature (stateless or
// stateful) and checks that it names the sender profile's DSA suite: a
// signature is only ever verified with the scheme of the key it claims.
func parseDetachedArmor(armoredSig string, senderProf *identity.Profile) (DetachedSignature, error) {
	var sigStruct DetachedSignature
	start := strings.Index(armoredSig, DetachedHeader)
	if start < 0 {
		return sigStruct, errors.New("invalid or missing detached signature armor headers")
	}
	start += len(DetachedHeader)
	end := strings.Index(armoredSig[start:], DetachedFooter)
	if end < 0 {
		return sigStruct, errors.New("invalid or missing detached signature armor headers")
	}
	b64Payload := strings.NewReplacer("\n", "", "\r", "").Replace(armoredSig[start : start+end])

	rawJSON, err := base64.StdEncoding.DecodeString(b64Payload)
	if err != nil {
		return sigStruct, fmt.Errorf("base64 decoding failed: %w", err)
	}
	if err := json.Unmarshal(rawJSON, &sigStruct); err != nil {
		return sigStruct, fmt.Errorf("signature json unmarshal failed: %w", err)
	}
	if sigStruct.DSASuite != senderProf.DSASuite {
		return sigStruct, fmt.Errorf("signature names suite %q, but the sender's profile uses %q", sigStruct.DSASuite, senderProf.DSASuite)
	}
	return sigStruct, nil
}

// VerifyCleartextStream checks in against an armored detached signature by
// senderProf. The signature must be version DetachedVersion and name
// senderProf's DSA suite, and the key must have been valid at the
// signature's timestamp. Version 2 does not sign the timestamp, so a hard
// revocation voids every signature, while a soft one or the expiry can be
// dodged by a signer who edits it.
func VerifyCleartextStream(in io.Reader, armoredSig string, senderProf *identity.Profile) error {
	registry := crypto.NewRegistry()

	sigStruct, err := parseDetachedArmor(armoredSig, senderProf)
	if err != nil {
		return err
	}
	if sigStruct.Version != DetachedVersion {
		return fmt.Errorf("unsupported detached signature (version %d): PQPG accepts only version %d", sigStruct.Version, DetachedVersion)
	}

	hasher, err := registry.GetXOF(sigStruct.HashSuite)
	if err != nil {
		return err
	}

	// DOMAIN SEPARATION
	hasher.Write([]byte("PQPG-Detached-Signature-v1"))

	// Stream the raw file through the designated hash engine
	if _, err := io.Copy(hasher.NewWriter(), in); err != nil {
		return fmt.Errorf("file hashing interrupted: %w", err)
	}
	digest := hasher.Derive(nil, XOFDeriveSize)

	dsa, err := registry.GetDSA(sigStruct.DSASuite)
	if err != nil {
		return err
	}

	if !dsa.Verify(senderProf.DSAPubKey, digest, sigStruct.Signature) {
		return errors.New("CRITICAL: FILE TAMPERED OR CORRUPTED. SIGNATURE INVALID")
	}
	// Detached signature v2 does not sign its timestamp; a hard revocation
	// voids it whatever the timestamp says.
	if err := checkSignedAt(senderProf, sigStruct.Timestamp); err != nil {
		return err
	}

	return nil
}

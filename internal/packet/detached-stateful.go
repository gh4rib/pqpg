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

// StatefulSignOptions configures SignStatefulDetached; see
// identity.SignOptions.
type StatefulSignOptions = identity.SignOptions

// SignStatefulDetached signs the stream in with the stateful (LMS/XMSS)
// identity in privDir and returns the armored detached signature. The
// signature itself is made by identity.Sign, which follows
// reserve-then-sign: the advanced key and the anti-rollback canaries are on
// disk before the signature exists outside it. A revoked or expired key
// does not sign.
func SignStatefulDetached(in io.Reader, privDir, passphrase string, opts StatefulSignOptions) (string, error) {
	prof, err := identity.LoadProfile(privDir)
	if err != nil {
		return "", err
	}
	if info, _ := crypto.PubKeyByName(prof.DSASuite); !info.Stateful {
		return "", fmt.Errorf("identity does not use a stateful signature scheme (%s)", prof.DSASuite)
	}
	hashSuite := prof.XOFSuite
	hasher, err := crypto.NewRegistry().GetXOF(hashSuite)
	if err != nil {
		return "", err
	}
	hasher.Write([]byte(DomainStatefulDetached))
	if _, err := io.Copy(hasher.NewWriter(), in); err != nil {
		return "", fmt.Errorf("file hashing interrupted: %w", err)
	}
	digest := hasher.Derive(nil, XOFDeriveSize)

	now := time.Now()
	if opts.Now.IsZero() {
		opts.Now = now
	}
	sigBytes, signer, err := identity.Sign(privDir, passphrase, opts, digest)
	if err != nil {
		return "", err
	}
	if signer.Fingerprint != prof.Fingerprint {
		return "", errors.New("the private key changed while signing")
	}

	sigStruct := DetachedSignature{
		SenderName: signer.Name,
		Timestamp:  opts.Now.Unix(),
		DSASuite:   signer.DSASuite,
		HashSuite:  hashSuite,
		Signature:  sigBytes,
	}
	rawJSON, err := json.MarshalIndent(sigStruct, "", "  ")
	if err != nil {
		return "", err
	}
	return armorDetached(rawJSON), nil
}

// armorDetached wraps a detached signature's JSON in its armor.
func armorDetached(rawJSON []byte) string {
	b64Str := base64.StdEncoding.EncodeToString(rawJSON)
	var sb strings.Builder
	sb.WriteString(DetachedHeader + "\n")
	for i := 0; i < len(b64Str); i += 64 {
		sb.WriteString(b64Str[i:min(i+64, len(b64Str))] + "\n")
	}
	sb.WriteString(DetachedFooter + "\n")
	return sb.String()
}

// VerifyStatefulCleartextStream checks a raw file against a stateful
// signature by senderProf. The key must have been valid at the signature's
// timestamp, which is not signed: a hard revocation voids every signature.
func VerifyStatefulCleartextStream(in io.Reader, armoredSig string, senderProf *identity.Profile) error {
	registry := crypto.NewRegistry()

	sigStruct, err := parseDetachedArmor(armoredSig, senderProf)
	if err != nil {
		return err
	}

	hasher, err := registry.GetXOF(sigStruct.HashSuite)
	if err != nil {
		return err
	}

	hasher.Write([]byte(DomainStatefulDetached))

	if _, err := io.Copy(hasher.NewWriter(), in); err != nil {
		return fmt.Errorf("file hashing interrupted: %w", err)
	}
	digest := hasher.Derive(nil, XOFDeriveSize)

	statefulDSA, err := registry.GetStatefulDSA(sigStruct.DSASuite)
	if err != nil {
		return err
	}

	if !statefulDSA.Verify(senderProf.DSAPubKey, digest, sigStruct.Signature) {
		return errors.New("CRITICAL: FILE TAMPERED OR CORRUPTED. SIGNATURE INVALID")
	}
	// The timestamp is not signed; a hard revocation voids the signature
	// whatever it says.
	if err := checkSignedAt(senderProf, sigStruct.Timestamp); err != nil {
		return err
	}

	return nil
}

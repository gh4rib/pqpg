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

// StatefulSignOptions configures SignStatefulDetached.
type StatefulSignOptions struct {
	// StateDir holds the second anti-rollback canary, outside the key
	// folder (see identity.DefaultStateDir). Empty means only the canary in
	// the key folder is used.
	StateDir string

	// AcceptMissingCanary lets a key that has already signed sign again
	// when no canary records it (identity.ErrCanaryMissing), taking the
	// key's current counter as the new baseline. Set it only after the user
	// confirms that this is the newest copy of the key.
	AcceptMissingCanary bool
}

// SignStatefulDetached signs the stream in with the stateful (LMS/XMSS)
// identity in privDir and returns the armored detached signature.
//
// It follows reserve-then-sign: under an exclusive lock on the identity it
// loads the key from privDir, checks its counter against the anti-rollback
// canaries, signs, writes the advanced key back to privDir and commits the
// new counter to the canaries, each durably (fsync), and only then returns
// the signature. If any step fails the signature is discarded; the one-time
// index it used is never released, so it is safe that a later signature
// skips it.
func SignStatefulDetached(in io.Reader, privDir, passphrase string, opts StatefulSignOptions) (string, error) {
	unlock, err := identity.LockIdentity(privDir)
	if err != nil {
		return "", err
	}
	defer unlock()

	kr, err := identity.LoadKeyring(privDir, passphrase)
	if err != nil {
		return "", err
	}
	defer crypto.Wipe(kr.KEMPrivKey)
	defer crypto.Wipe(kr.DSAPrivKey)

	registry := crypto.NewRegistry()
	sdsa, err := registry.GetStatefulDSA(kr.Profile.DSASuite)
	if err != nil {
		return "", fmt.Errorf("identity does not use a stateful signature scheme: %w", err)
	}
	hashSuite := kr.Profile.XOFSuite
	hasher, err := registry.GetXOF(hashSuite)
	if err != nil {
		return "", err
	}

	counter, err := sdsa.ExtractCounter(kr.DSAPrivKey)
	if err != nil {
		return "", fmt.Errorf("read the key's signature counter: %w", err)
	}
	canaries := identity.CanaryPaths(privDir, opts.StateDir, kr.Profile.Fingerprint)
	err = identity.CheckCounter(kr.Profile.Fingerprint, counter, passphrase, canaries)
	if errors.Is(err, identity.ErrCanaryMissing) && opts.AcceptMissingCanary {
		err = nil
	}
	if err != nil {
		return "", err
	}

	hasher.Write([]byte(DomainStatefulDetached))
	if _, err := io.Copy(hasher.NewWriter(), in); err != nil {
		return "", fmt.Errorf("file hashing interrupted: %w", err)
	}
	digest := hasher.Derive(nil, XOFDeriveSize)

	sigBytes, newPriv, err := sdsa.Sign(kr.DSAPrivKey, digest, privDir)
	if err != nil {
		return "", fmt.Errorf("stateful signing failed (key exhausted?): %w", err)
	}
	newCounter, err := sdsa.ExtractCounter(newPriv)
	if err != nil {
		crypto.Wipe(newPriv)
		return "", fmt.Errorf("read the advanced counter: %w", err)
	}
	if newCounter <= counter {
		crypto.Wipe(newPriv)
		return "", fmt.Errorf("stateful key did not advance (counter %d -> %d); signature discarded", counter, newCounter)
	}

	// Reserve: the advanced key, then the canary, must be on disk before
	// the signature leaves this function.
	crypto.Wipe(kr.DSAPrivKey)
	kr.DSAPrivKey = newPriv
	if err := identity.SaveKeyring(privDir, kr, passphrase); err != nil {
		return "", fmt.Errorf("signature discarded: %w", err)
	}
	if err := identity.CommitCounter(kr.Profile.Fingerprint, newCounter, passphrase, canaries); err != nil {
		return "", fmt.Errorf("signature discarded: %w", err)
	}

	// Release.
	sigStruct := DetachedSignature{
		SenderName: kr.Profile.Name,
		Timestamp:  time.Now().Unix(),
		DSASuite:   kr.Profile.DSASuite,
		HashSuite:  hashSuite,
		Signature:  sigBytes,
	}
	rawJSON, err := json.MarshalIndent(sigStruct, "", "  ")
	if err != nil {
		return "", err
	}
	b64Str := base64.StdEncoding.EncodeToString(rawJSON)

	var sb strings.Builder
	sb.WriteString(DetachedHeader + "\n")
	for i := 0; i < len(b64Str); i += 64 {
		end := min(i+64, len(b64Str))
		sb.WriteString(b64Str[i:end] + "\n")
	}
	sb.WriteString(DetachedFooter + "\n")
	return sb.String(), nil
}

// VerifyStatefulCleartextStream checks a raw file against a stateful signature.
func VerifyStatefulCleartextStream(in io.Reader, armoredSig string, senderProf *identity.Profile) error {
	registry := crypto.NewRegistry()

	start := strings.Index(armoredSig, DetachedHeader) + len(DetachedHeader)
	end := strings.Index(armoredSig, DetachedFooter)
	b64Payload := strings.ReplaceAll(armoredSig[start:end], "\n", "")
	b64Payload = strings.ReplaceAll(b64Payload, "\r", "")

	rawJSON, err := base64.StdEncoding.DecodeString(b64Payload)
	if err != nil {
		return fmt.Errorf("base64 decoding failed: %w", err)
	}

	var sigStruct DetachedSignature
	if err := json.Unmarshal(rawJSON, &sigStruct); err != nil {
		return fmt.Errorf("signature json unmarshal failed: %w", err)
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

	return nil
}

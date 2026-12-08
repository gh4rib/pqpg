package packet

import (
	"bufio"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/gh4rib/pqpg/internal/identity"
	"github.com/gh4rib/pqpg/internal/spool"
)

// StatelessSeal encrypts in to receiverProf and signs it with myKr, writing a
// sealed-sender envelope to out. The payload key comes from a fresh KEM
// encapsulation to the receiver's public key; the sender's name and signature
// suite travel only inside the encrypted inner header. The signature covers
// the outer header, the inner header and every payload chunk, so nothing can
// be removed, reordered or changed without failing verification. Neither key
// may be revoked or expired.
func StatelessSeal(in io.Reader, out io.Writer, myKr *identity.Keyring, receiverProf *identity.Profile, compression string) error {
	return statelessSeal(in, out, myKr, receiverProf, compression, false)
}

// statelessSeal is StatelessSeal; with precompressed set, in is taken to be
// already compressed with the named codec (tests use it to build bombs).
func statelessSeal(in io.Reader, out io.Writer, myKr *identity.Keyring, receiverProf *identity.Profile, compression string, precompressed bool) error {
	registry := crypto.NewRegistry()
	if err := checkCompression(compression); err != nil {
		return err
	}
	if err := checkUsable(&myKr.Profile, "your"); err != nil {
		return err
	}
	if err := checkUsable(receiverProf, "the recipient's"); err != nil {
		return err
	}

	dsa, err := registry.GetDSA(myKr.Profile.DSASuite)
	if err != nil {
		return fmt.Errorf("your identity cannot sign envelopes (stateful LMS/XMSS keys are for detached signatures only): %w", err)
	}

	msgID := make([]byte, MsgIDSize)
	if _, err := rand.Read(msgID); err != nil {
		return err
	}

	kem, err := registry.GetKEM(receiverProf.KEMSuite)
	if err != nil {
		return err
	}
	ct, ss, err := kem.Encapsulate(receiverProf.KEMPubKey)
	if err != nil {
		return err
	}
	defer crypto.Wipe(ss) // HYGIENE

	messageKey, err := deriveMessageKey(receiverProf.XOFSuite, ss, ct, receiverProf.KEMPubKey)
	if err != nil {
		return err
	}
	defer crypto.Wipe(messageKey) // HYGIENE

	aead, err := registry.GetAEAD(receiverProf.AEADSuite)
	if err != nil {
		return err
	}

	headerKey, payloadKey, err := deriveEnvelopeKeys(receiverProf.XOFSuite, messageKey, aead.KeySize())
	if err != nil {
		return err
	}
	defer crypto.Wipe(headerKey)
	defer crypto.Wipe(payloadKey)

	outerNonce := make([]byte, aead.NonceSize())
	innerNonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(outerNonce); err != nil {
		return err
	}
	if _, err := rand.Read(innerNonce); err != nil {
		return err
	}

	keyHint, err := deriveKeyHint(receiverProf.KEMPubKey, receiverProf.XOFSuite)
	if err != nil {
		return err
	}

	outer := OuterMetadata{
		Version:        EnvelopeVersion,
		MessageID:      msgID,
		KEMCiphertext:  ct,
		TargetKeyHint:  keyHint,
		OuterAEADSuite: receiverProf.AEADSuite,
		OuterXOFSuite:  receiverProf.XOFSuite,
		OuterNonce:     outerNonce,
		IsStateless:    true,
	}
	outerBytes, err := json.Marshal(outer)
	if err != nil {
		return err
	}

	inner := InnerMetadata{
		SenderName:  myKr.Profile.Name,
		Timestamp:   time.Now().Unix(),
		DSASuite:    myKr.Profile.DSASuite,
		Compression: compression,
		InnerNonce:  innerNonce,
	}
	innerJSON, err := json.Marshal(inner)
	if err != nil {
		return err
	}
	innerPadded, err := padInnerHeader(innerJSON)
	if err != nil {
		return err
	}
	innerCiphertext, err := aead.Seal(headerKey, outerNonce, innerPadded, outerBytes)
	if err != nil {
		return fmt.Errorf("failed to seal inner envelope: %w", err)
	}

	if _, err := fmt.Fprintf(out, "%s\n%s\n%s\n%s\n%s\n", OuterHeaderBoundary, base64.StdEncoding.EncodeToString(outerBytes),
		InnerHeaderBoundary, base64.StdEncoding.EncodeToString(innerCiphertext), PayloadBoundary); err != nil {
		return err
	}

	fiatShamirXOF, err := registry.GetXOF(outer.OuterXOFSuite)
	if err != nil {
		return err
	}
	fiatShamirXOF.Write([]byte(domainSignature))
	fiatShamirXOF.Write(outerBytes)
	fiatShamirXOF.Write(innerCiphertext)

	codec := compression
	if precompressed {
		codec = "None"
	}
	compressed, err := compressReader(codec, in)
	if err != nil {
		return err
	}
	defer compressed.Close()
	onCT := func(c []byte) { fiatShamirXOF.Write(c) }
	if err := sealChunks(compressed, out, aead, payloadKey, innerNonce, nil, onCT); err != nil {
		return err
	}

	digest := fiatShamirXOF.Derive(nil, XOFDeriveSize)
	sig, err := dsa.Sign(myKr.DSAPrivKey, digest)
	if err != nil {
		return err
	}

	_, err = fmt.Fprintf(out, "%s\n%s\n%s\n", SignatureBoundary, base64.StdEncoding.EncodeToString(sig), EndBoundary)
	return err
}

// StatelessOpen decrypts and verifies an envelope from senderProf to
// receiverKr and writes the plaintext to out.
//
// The envelope must use receiverKr's own AEAD and XOF suites and the sender
// profile's DSA suite, and the sender's key must have been valid at the
// signed timestamp (not expired, no revocation voiding it). Decrypted data is held in an encrypted spool (see
// spool) until the sender's signature over the whole envelope verifies; only
// then is it decompressed, so an unauthenticated envelope cannot make
// StatelessOpen inflate a decompression bomb. The message ID is checked
// against sessionStore's replay cache first and recorded only after the
// signature verifies, immediately before out receives anything: a forged or
// damaged copy of an envelope cannot block the real one. Nothing is written
// to out unless StatelessOpen returns nil, except when writing to out itself
// fails; callers must still discard out on any error.
func StatelessOpen(in io.Reader, out io.Writer, sessionStore *identity.SessionStore, receiverKr *identity.Keyring, senderProf *identity.Profile) error {
	registry := crypto.NewRegistry()
	reader := bufio.NewReader(in)

	if err := skipToLine(reader, OuterHeaderBoundary); err != nil {
		return err
	}
	outerBytes, err := readBase64Line(reader, maxHeaderLine, "outer header")
	if err != nil {
		return err
	}
	var outer OuterMetadata
	if err := json.Unmarshal(outerBytes, &outer); err != nil {
		return fmt.Errorf("invalid outer header: %w", err)
	}

	if outer.Version != EnvelopeVersion || !outer.IsStateless {
		return fmt.Errorf("unsupported envelope (version %d): PQPG opens only version %d", outer.Version, EnvelopeVersion)
	}

	// The sender encrypts with the receiver's profile suites, so an envelope
	// naming others was not made for this identity (or was altered).
	if outer.OuterAEADSuite != receiverKr.Profile.AEADSuite || outer.OuterXOFSuite != receiverKr.Profile.XOFSuite {
		return fmt.Errorf("envelope uses %s / %s, but your profile uses %s / %s",
			outer.OuterAEADSuite, outer.OuterXOFSuite, receiverKr.Profile.AEADSuite, receiverKr.Profile.XOFSuite)
	}

	if err := sessionStore.CheckMessage(outer.MessageID); err != nil {
		return err
	}

	expectedHint, err := deriveKeyHint(receiverKr.Profile.KEMPubKey, outer.OuterXOFSuite)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(outer.TargetKeyHint, expectedHint) != 1 {
		return errors.New("CRITICAL: Envelope targets an unknown or expired public key. Are you trying to open a file sent to someone else?")
	}

	if err := expectLine(reader, InnerHeaderBoundary); err != nil {
		return err
	}
	innerCiphertext, err := readBase64Line(reader, maxHeaderLine, "inner header")
	if err != nil {
		return err
	}

	kem, err := registry.GetKEM(receiverKr.Profile.KEMSuite)
	if err != nil {
		return err
	}
	ss, err := kem.Decapsulate(outer.KEMCiphertext, receiverKr.KEMPrivKey)
	if err != nil {
		return errors.New("decapsulation failed: possible tampering")
	}
	defer crypto.Wipe(ss)

	messageKey, err := deriveMessageKey(outer.OuterXOFSuite, ss, outer.KEMCiphertext, receiverKr.Profile.KEMPubKey)
	if err != nil {
		return err
	}
	defer crypto.Wipe(messageKey)

	aead, err := registry.GetAEAD(outer.OuterAEADSuite)
	if err != nil {
		return err
	}
	headerKey, payloadKey, err := deriveEnvelopeKeys(outer.OuterXOFSuite, messageKey, aead.KeySize())
	if err != nil {
		return err
	}
	defer crypto.Wipe(headerKey)
	defer crypto.Wipe(payloadKey)

	innerPadded, err := aead.Open(headerKey, outer.OuterNonce, innerCiphertext, outerBytes)
	if err != nil {
		return errors.New("CRITICAL: Sealed Sender Authentication Failed. Envelope tampered")
	}
	innerJSON, err := unpadInnerHeader(innerPadded)
	if err != nil {
		return err
	}
	var inner InnerMetadata
	if err := json.Unmarshal(innerJSON, &inner); err != nil {
		return err
	}

	if inner.SenderName != senderProf.Name {
		return fmt.Errorf("CRITICAL: Identity mismatch. Envelope sealed by '%s', but evaluated against '%s'", inner.SenderName, senderProf.Name)
	}
	// The signature is checked with the sender's own profile suite; an
	// envelope naming another one is refused rather than verified with it.
	if inner.DSASuite != senderProf.DSASuite {
		return fmt.Errorf("envelope names signature suite %q, but the sender's profile uses %q", inner.DSASuite, senderProf.DSASuite)
	}
	if err := checkCompression(inner.Compression); err != nil {
		return err
	}
	dsa, err := registry.GetDSA(senderProf.DSASuite)
	if err != nil {
		return fmt.Errorf("the sender's profile cannot sign envelopes: %w", err)
	}

	if err := expectLine(reader, PayloadBoundary); err != nil {
		return err
	}

	fiatShamirXOF, err := registry.GetXOF(outer.OuterXOFSuite)
	if err != nil {
		return err
	}
	fiatShamirXOF.Write([]byte(domainSignature))
	fiatShamirXOF.Write(outerBytes)
	fiatShamirXOF.Write(innerCiphertext)

	payload, err := spool.New()
	if err != nil {
		return err
	}
	defer payload.Close()

	onCT := func(c []byte) { fiatShamirXOF.Write(c) }
	if err := openChunks(reader, SignatureBoundary, aead, payloadKey, inner.InnerNonce, nil, onCT, stripPadding, payload); err != nil {
		return err
	}

	signature, err := readBase64Line(reader, maxHeaderLine, "signature")
	if err != nil {
		return err
	}
	digest := fiatShamirXOF.Derive(nil, XOFDeriveSize)
	if !dsa.Verify(senderProf.DSAPubKey, digest, signature) {
		return errors.New("CRITICAL ALARM: FIAT-SHAMIR BINDING TAMPERED")
	}
	// The timestamp is in the signed inner header.
	if err := checkSignedAt(senderProf, inner.Timestamp); err != nil {
		return err
	}

	// Verified. Decompress, record the message ID, then release.
	record := func() error { return sessionStore.RecordMessage(outer.MessageID) }
	return release(inner.Compression, payload, out, record)
}

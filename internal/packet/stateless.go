package packet

import (
	"bufio"
	"compress/gzip"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/gh4rib/pqpg/internal/identity"
	"github.com/klauspost/compress/zstd"
)

func StatelessSeal(in io.Reader, out io.Writer, myKr *identity.Keyring, receiverProf *identity.Profile, compression string) error {
	registry := crypto.NewRegistry()

	msgID := make([]byte, MsgIDSize)
	_, _ = io.ReadFull(rand.Reader, msgID)

	kem, err := registry.GetKEM(receiverProf.KEMSuite)
	if err != nil {
		return err
	}
	ct, ss, err := kem.Encapsulate(receiverProf.KEMPubKey)
	if err != nil {
		return err
	}
	defer crypto.Wipe(ss) // HYGIENE

	dsa, err := registry.GetDSA(myKr.Profile.DSASuite)
	if err != nil {
		return fmt.Errorf("your identity cannot sign envelopes (stateful LMS/XMSS keys are for detached signatures only): %w", err)
	}

	xof, err := registry.GetXOF(receiverProf.XOFSuite)
	if err != nil {
		return err
	}
	xof.Write([]byte("PQPG-Stateless-MasterKey"))
	xof.Write(ss)
	messageKey := xof.Derive(nil, XOFDeriveSize)
	defer crypto.Wipe(messageKey) // HYGIENE

	aead, err := registry.GetAEAD(receiverProf.AEADSuite)
	if err != nil {
		return err
	}

	headerKey, payloadKey, err := deriveEnvelopeKeys(EnvelopeVersion, receiverProf.XOFSuite, messageKey, aead.KeySize())
	if err != nil {
		return err
	}
	defer crypto.Wipe(headerKey)
	defer crypto.Wipe(payloadKey)

	outerNonce := make([]byte, aead.NonceSize())
	innerNonce := make([]byte, aead.NonceSize())
	_, _ = io.ReadFull(rand.Reader, outerNonce)
	_, _ = io.ReadFull(rand.Reader, innerNonce)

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
	outerBytes, _ := json.Marshal(outer)
	fmt.Fprintf(out, "%s\n%s\n", OuterHeaderBoundary, base64.StdEncoding.EncodeToString(outerBytes))

	inner := InnerMetadata{
		SenderName:  myKr.Profile.Name,
		Timestamp:   time.Now().Unix(),
		DSASuite:    myKr.Profile.DSASuite,
		Compression: compression,
		InnerNonce:  innerNonce,
	}
	innerJSON, _ := json.Marshal(inner)
	innerPadded, err := padInnerHeader(innerJSON)
	if err != nil {
		return err
	}

	innerCiphertext, err := aead.Seal(headerKey, outerNonce, innerPadded, outerBytes)
	if err != nil {
		return fmt.Errorf("failed to seal inner envelope: %w", err)
	}

	fmt.Fprintf(out, "%s\n%s\n%s\n", InnerHeaderBoundary, base64.StdEncoding.EncodeToString(innerCiphertext), PayloadBoundary)

	fiatShamirXOF, err := registry.GetXOF(outer.OuterXOFSuite)
	if err != nil {
		return err
	}
	fiatShamirXOF.Write([]byte("PQPG-v1-FiatShamir-"))
	fiatShamirXOF.Write(outerBytes)
	fiatShamirXOF.Write(innerCiphertext)

	compReader, compWriter := io.Pipe()
	defer compReader.Close()

	go func() {
		var err error
		defer func() { compWriter.CloseWithError(err) }()
		switch compression {
		case "Zstd":
			zw, _ := zstd.NewWriter(compWriter)
			_, err = io.Copy(zw, in)
			zw.Close()
		case "Gzip":
			gw := gzip.NewWriter(compWriter)
			_, err = io.Copy(gw, in)
			gw.Close()
		default:
			_, err = io.Copy(compWriter, in)
		}
	}()

	buf := make([]byte, ChunkSize)
	var chunkIndex uint64 = 0

	for {
		n, readErr := io.ReadFull(compReader, buf)
		if n > 0 {
			if readErr == io.EOF || readErr == io.ErrUnexpectedEOF {
				padLen := 4096 - (n % 4096)
				if padLen < 2 {
					padLen += 4096
				}

				padBuf := make([]byte, padLen)
				_, _ = io.ReadFull(rand.Reader, padBuf)
				binary.LittleEndian.PutUint16(padBuf[padLen-2:], uint16(padLen))

				finalPlaintext := append(buf[:n], padBuf...)
				chunkNonce := buildChunkNonce(innerNonce, chunkIndex)

				ciphertext, err := aead.Seal(payloadKey, chunkNonce, finalPlaintext, nil)
				if err != nil {
					return fmt.Errorf("chunk encryption failed: %w", err)
				}

				fiatShamirXOF.Write(ciphertext)
				fmt.Fprintf(out, "%s\n", base64.StdEncoding.EncodeToString(ciphertext))
				chunkIndex++
				break
			} else {
				chunkNonce := buildChunkNonce(innerNonce, chunkIndex)
				ciphertext, err := aead.Seal(payloadKey, chunkNonce, buf[:n], nil)
				if err != nil {
					return fmt.Errorf("chunk encryption failed: %w", err)
				}

				fiatShamirXOF.Write(ciphertext)
				fmt.Fprintf(out, "%s\n", base64.StdEncoding.EncodeToString(ciphertext))
				chunkIndex++
			}
		}
		if readErr == io.EOF {
			padLen := 4096
			padBuf := make([]byte, padLen)
			_, _ = io.ReadFull(rand.Reader, padBuf)
			binary.LittleEndian.PutUint16(padBuf[padLen-2:], uint16(padLen))

			chunkNonce := buildChunkNonce(innerNonce, chunkIndex)
			ciphertext, err := aead.Seal(payloadKey, chunkNonce, padBuf, nil)
			if err != nil {
				return fmt.Errorf("chunk encryption failed: %w", err)
			}

			fiatShamirXOF.Write(ciphertext)
			fmt.Fprintf(out, "%s\n", base64.StdEncoding.EncodeToString(ciphertext))
			chunkIndex++
			break
		}
		if readErr != nil && readErr != io.ErrUnexpectedEOF {
			return fmt.Errorf("compression stream interrupted: %v", readErr)
		}
	}

	digest := fiatShamirXOF.Derive(nil, 64)
	sig, err := dsa.Sign(myKr.DSAPrivKey, digest)
	if err != nil {
		return err
	}

	fmt.Fprintf(out, "%s\n%s\n%s\n", SignatureBoundary, base64.StdEncoding.EncodeToString(sig), EndBoundary)
	return nil
}

// OpenInfo describes an envelope that StatelessOpen opened.
type OpenInfo struct {
	// Version is the envelope format version. Version 1 envelopes used a
	// constant payload key (see deriveEnvelopeKeys): their contents must be
	// treated as exposed to anyone who saw the file.
	Version int
}

// StatelessOpen decrypts and verifies an envelope from senderProf to
// receiverKr and writes the plaintext to out. Nothing is written to out
// unless the inner header authenticates and the sender's signature over the
// whole envelope verifies. The message ID is recorded in sessionStore's
// replay cache, and an envelope whose ID is already there is rejected.
func StatelessOpen(in io.Reader, out io.Writer, sessionStore *identity.SessionStore, receiverKr *identity.Keyring, senderProf *identity.Profile) (info OpenInfo, err error) {
	registry := crypto.NewRegistry()
	reader := bufio.NewReader(in)

	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return info, errors.New("invalid file: missing outer boundary")
		}
		if strings.TrimSpace(line) == OuterHeaderBoundary {
			break
		}
	}

	outerB64, _ := reader.ReadString('\n')
	outerBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(outerB64))
	if err != nil {
		return info, errors.New("corrupt outer base64 encoding")
	}

	var outer OuterMetadata
	if err := json.Unmarshal(outerBytes, &outer); err != nil {
		return info, err
	}

	// Version 1 envelopes have no "v" field. Version 1 Double Ratchet
	// envelopes (is_stateless false) are no longer supported.
	version := outer.Version
	if version == 0 {
		version = 1
		if !outer.IsStateless {
			return info, errors.New("unsupported envelope: this is a Double Ratchet message, and Double Ratchet support was removed")
		}
	}
	if version != 1 && version != EnvelopeVersion {
		return info, fmt.Errorf("unsupported envelope version %d", version)
	}
	info.Version = version

	// The outer header is not authenticated yet: check the suite names it
	// carries before using them, so an unknown name is an error, not a crash.
	if _, err := registry.GetXOF(outer.OuterXOFSuite); err != nil {
		return info, fmt.Errorf("envelope names an unsupported XOF: %w", err)
	}
	if _, err := registry.GetAEAD(outer.OuterAEADSuite); err != nil {
		return info, fmt.Errorf("envelope names an unsupported AEAD: %w", err)
	}

	if err := sessionStore.CheckAndCacheMessage(outer.MessageID); err != nil {
		return info, err
	}

	expectedHint, err := deriveKeyHint(receiverKr.Profile.KEMPubKey, outer.OuterXOFSuite)
	if err != nil {
		return info, err
	}

	if subtle.ConstantTimeCompare(outer.TargetKeyHint, expectedHint) != 1 {
		return info, errors.New("CRITICAL: Envelope targets an unknown or expired public key. Are you trying to open a file sent to someone else?")
	}

	innerBoundary, _ := reader.ReadString('\n')
	if strings.TrimSpace(innerBoundary) != InnerHeaderBoundary {
		return info, errors.New("invalid file structure: expected inner metadata boundary")
	}

	innerCipherB64, _ := reader.ReadString('\n')
	innerCiphertext, err := base64.StdEncoding.DecodeString(strings.TrimSpace(innerCipherB64))
	if err != nil {
		return info, errors.New("corrupt inner base64 encoding")
	}

	kem, err := registry.GetKEM(receiverKr.Profile.KEMSuite)
	if err != nil {
		return info, err
	}
	ss, err := kem.Decapsulate(outer.KEMCiphertext, receiverKr.KEMPrivKey)
	if err != nil {
		return info, errors.New("decapsulation failed: possible tampering")
	}
	defer crypto.Wipe(ss)

	xof, err := registry.GetXOF(outer.OuterXOFSuite)
	if err != nil {
		return info, err
	}
	xof.Write([]byte("PQPG-Stateless-MasterKey"))
	xof.Write(ss)
	messageKey := xof.Derive(nil, XOFDeriveSize)
	defer crypto.Wipe(messageKey)

	aead, err := registry.GetAEAD(outer.OuterAEADSuite)
	if err != nil {
		return info, err
	}

	headerKey, payloadKey, err := deriveEnvelopeKeys(version, outer.OuterXOFSuite, messageKey, aead.KeySize())
	if err != nil {
		return info, err
	}
	defer crypto.Wipe(headerKey)
	defer crypto.Wipe(payloadKey)

	innerPadded, err := aead.Open(headerKey, outer.OuterNonce, innerCiphertext, outerBytes)
	if err != nil {
		return info, errors.New("CRITICAL: Sealed Sender Authentication Failed. Envelope tampered")
	}

	innerJSON, err := unpadInnerHeader(innerPadded)
	if err != nil {
		return info, err
	}

	var inner InnerMetadata
	if err := json.Unmarshal(innerJSON, &inner); err != nil {
		return info, err
	}

	if inner.SenderName != senderProf.Name {
		return info, fmt.Errorf("CRITICAL: Identity mismatch. Envelope sealed by '%s', but evaluated against '%s'", inner.SenderName, senderProf.Name)
	}
	// The signature is checked with the sender's own profile suite; an
	// envelope naming another one is refused rather than verified with it.
	if inner.DSASuite != senderProf.DSASuite {
		return info, fmt.Errorf("envelope names signature suite %q, but the sender's profile uses %q", inner.DSASuite, senderProf.DSASuite)
	}
	dsa, err := registry.GetDSA(senderProf.DSASuite)
	if err != nil {
		return info, fmt.Errorf("the sender's profile cannot sign envelopes: %w", err)
	}

	payloadBoundary, _ := reader.ReadString('\n')
	if strings.TrimSpace(payloadBoundary) != PayloadBoundary {
		return info, errors.New("invalid file structure: expected payload boundary")
	}

	fiatShamirXOF, err := registry.GetXOF(outer.OuterXOFSuite)
	if err != nil {
		return info, err
	}
	fiatShamirXOF.Write([]byte("PQPG-v1-FiatShamir-"))
	fiatShamirXOF.Write(outerBytes)
	fiatShamirXOF.Write(innerCiphertext)

	tempFile, err := os.CreateTemp("", "pqpg-secure-buffer-*")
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

			if line == SignatureBoundary {
				data, ok := stripFinalPadding(prevPlaintext)
				if !ok {
					loopErr = errors.New("corrupt padding structure")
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
				loopErr = errors.New("corrupt ciphertext")
				return
			}

			fiatShamirXOF.Write(ciphertext)
			chunkNonce := buildChunkNonce(inner.InnerNonce, chunkIndex)
			plaintext, err := aead.Open(payloadKey, chunkNonce, ciphertext, nil)
			if err != nil {
				loopErr = fmt.Errorf("CRITICAL: Payload chunk %d tampered", chunkIndex)
				return
			}

			if prevPlaintext != nil {
				decWriter.Write(prevPlaintext)
			}
			prevPlaintext = plaintext
			chunkIndex++
		}

		sigB64, _ := reader.ReadString('\n')
		signature, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(sigB64))

		digest := fiatShamirXOF.Derive(nil, XOFDeriveSize)
		if !dsa.Verify(senderProf.DSAPubKey, digest, signature) {
			loopErr = errors.New("CRITICAL ALARM: FIAT-SHAMIR BINDING TAMPERED")
			return
		}
	}()

	extractErr := decompress(inner.Compression, decReader, tempFile)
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

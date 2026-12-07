package packet

import (
	"compress/gzip"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/klauspost/compress/zstd"
)

// OuterMetadata is the cleartext outer header of a sealed-sender envelope.
// Its exact serialized bytes are the associated data of the inner header, so
// any change to it makes the inner header fail to open.
//
// Version 2 (EnvelopeVersion) is the current format. Version 1 envelopes have
// no "v" field; see deriveEnvelopeKeys for how they differ.
type OuterMetadata struct {
	Version        int    `json:"v,omitempty"`
	MessageID      []byte `json:"message_id"`
	KEMCiphertext  []byte `json:"ratchet_encap"` // JSON name kept from version 1
	OuterAEADSuite string `json:"outer_aead"`
	OuterXOFSuite  string `json:"outer_xof"`
	OuterNonce     []byte `json:"outer_nonce"`
	IsStateless    bool   `json:"is_stateless"`
	TargetKeyHint  []byte `json:"target_key_hint"`
}

// EnvelopeVersion is the envelope format StatelessSeal writes.
const EnvelopeVersion = 2

// Key-derivation labels for the envelope header and payload keys.
const (
	domainEnvelopeKeysV1 = "PQPG-SealedSender-Keys"
	domainEnvelopeKeysV2 = "PQPG-SealedSender-Keys-v2"
)

// deriveEnvelopeKeys derives the inner-header key and the payload key of an
// envelope from its message key.
//
// Version 2 squeezes 2*keySize bytes from one XOF call over the label and
// messageKey and splits them, so both keys depend on the secret.
//
// Version 1 called Derive twice on the same XOF instance. Derive resets the
// instance, so the second call hashed nothing and the version 1 payload key
// is the same public constant (the XOF of the empty string) for every
// envelope. That derivation is kept here only so existing version 1 files can
// still be opened; their payloads were not confidential in transit.
func deriveEnvelopeKeys(version int, xofSuite string, messageKey []byte, keySize int) (headerKey, payloadKey []byte, err error) {
	xof, err := crypto.NewRegistry().GetXOF(xofSuite)
	if err != nil {
		return nil, nil, err
	}
	switch version {
	case EnvelopeVersion:
		xof.Write([]byte(domainEnvelopeKeysV2))
		xof.Write(messageKey)
		both := xof.Derive(nil, 2*keySize)
		headerKey = append([]byte(nil), both[:keySize]...)
		payloadKey = append([]byte(nil), both[keySize:]...)
		crypto.Wipe(both)
		return headerKey, payloadKey, nil
	case 1:
		xof.Write([]byte(domainEnvelopeKeysV1))
		xof.Write(messageKey)
		headerKey = xof.Derive(nil, keySize)
		payloadKey = xof.Derive(nil, keySize) // the reset instance: a constant
		return headerKey, payloadKey, nil
	default:
		return nil, nil, fmt.Errorf("unsupported envelope version %d", version)
	}
}

// InnerMetadata is the encrypted inner header: it names the sender and the
// payload parameters, and is padded to InnerHeaderSize.
type InnerMetadata struct {
	SenderName  string `json:"sender_name"`
	Timestamp   int64  `json:"timestamp"`
	DSASuite    string `json:"dsa_suite"`
	Compression string `json:"compression"`
	InnerNonce  []byte `json:"inner_nonce"`
}

// buildChunkNonce derives the nonce of payload chunk counter from baseNonce by
// XORing the counter into its first 8 bytes, so every chunk of one payload
// uses a distinct nonce under the same key.
func buildChunkNonce(baseNonce []byte, counter uint64) []byte {
	nonce := make([]byte, len(baseNonce))
	copy(nonce, baseNonce)

	// XOR the chunk counter into the Most Significant Bytes (Front of array).
	// This ensures it never collides with the internal CTR incrementer (Back of array).
	for i := 0; i < 8 && i < len(nonce); i++ {
		nonce[i] ^= byte(counter >> (8 * (7 - i)))
	}
	return nonce
}

func padInnerHeader(data []byte) ([]byte, error) {
	if len(data) > InnerHeaderSize-2 {
		return nil, errors.New("CRITICAL: Inner metadata exceeds padding capacity")
	}
	padded := make([]byte, InnerHeaderSize)
	copy(padded, data)
	if _, err := rand.Read(padded[len(data) : InnerHeaderSize-2]); err != nil {
		return nil, err
	}
	binary.LittleEndian.PutUint16(padded[InnerHeaderSize-2:], uint16(len(data)))
	return padded, nil
}

func unpadInnerHeader(data []byte) ([]byte, error) {
	if len(data) != InnerHeaderSize {
		return nil, errors.New("CRITICAL: Inner header block is not exactly 1024 bytes")
	}
	trueLen := int(binary.LittleEndian.Uint16(data[InnerHeaderSize-2:]))
	if trueLen > InnerHeaderSize-2 {
		return nil, errors.New("CRITICAL: Inner header length marker corrupted")
	}
	return data[:trueLen], nil
}

// deriveKeyHint returns a 32-byte tag that tells a receiver which of its KEM
// public keys an envelope targets without revealing the key itself.
func deriveKeyHint(pubKey []byte, xofSuite string) ([]byte, error) {
	xof, err := crypto.NewRegistry().GetXOF(xofSuite)
	if err != nil {
		return nil, err
	}
	xof.Write([]byte("PQPG-Key-Hint-v1"))
	xof.Write(pubKey)
	return xof.Derive(nil, 32), nil
}

// decompress copies r to w, undoing the named compression ("Zstd", "Gzip",
// or "None"/"" for none). Every error is returned; an unknown name is an
// error. r is usually the read end of the decryption pipe, so when
// decryption fails the reader's error surfaces here.
func decompress(compression string, r io.Reader, w io.Writer) error {
	switch compression {
	case "Zstd":
		zr, err := zstd.NewReader(r)
		if err != nil {
			return err
		}
		defer zr.Close()
		_, err = io.Copy(w, zr)
		return err
	case "Gzip":
		gr, err := gzip.NewReader(r)
		if err != nil {
			return err
		}
		defer gr.Close()
		_, err = io.Copy(w, gr)
		return err
	case "None", "":
		_, err := io.Copy(w, r)
		return err
	default:
		return fmt.Errorf("unsupported compression %q", compression)
	}
}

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

// stripFinalPadding removes the padding from the last decrypted chunk of an
// envelope, vault or shared vault. It returns false when the trailing length
// field is not one the sealer could have written for this chunk.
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

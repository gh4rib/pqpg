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
// any change to it makes the inner header fail to open. Version must be
// EnvelopeVersion: PQPG opens no other envelope format.
type OuterMetadata struct {
	Version        int    `json:"v,omitempty"`
	MessageID      []byte `json:"message_id"`
	KEMCiphertext  []byte `json:"ratchet_encap"` // the JSON name is part of the v3 format
	OuterAEADSuite string `json:"outer_aead"`
	OuterXOFSuite  string `json:"outer_xof"`
	OuterNonce     []byte `json:"outer_nonce"`
	IsStateless    bool   `json:"is_stateless"`
	TargetKeyHint  []byte `json:"target_key_hint"`
}

// EnvelopeVersion is the only envelope format StatelessSeal writes and
// StatelessOpen opens.
const EnvelopeVersion = 3

// Domain-separation labels of the envelope format.
const (
	domainMessageKey   = "PQPG-Stateless-MasterKey-v3"
	domainEnvelopeKeys = "PQPG-SealedSender-Keys-v3"
	domainSignature    = "PQPG-Envelope-v3-Signature"
)

// writeLenPrefixed absorbs len(b) as 8 big-endian bytes, then b, so that a
// sequence of fields has exactly one encoding.
func writeLenPrefixed(xof crypto.XOF, b []byte) {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(b)))
	xof.Write(n[:])
	xof.Write(b)
}

// deriveMessageKey derives an envelope's 64-byte message key from the KEM
// shared secret, the KEM ciphertext and the receiver's KEM public key (each
// length-prefixed, after a label), so the key is bound to the exact
// encapsulation and recipient: with the hybrid KEM, whose own combiner hashes
// both shared secrets and both ciphertexts, the envelope key covers
// everything rule 7 of CLAUDE.md lists.
func deriveMessageKey(xofSuite string, ss, kemCiphertext, receiverPub []byte) ([]byte, error) {
	xof, err := crypto.NewRegistry().GetXOF(xofSuite)
	if err != nil {
		return nil, err
	}
	xof.Write([]byte(domainMessageKey))
	writeLenPrefixed(xof, ss)
	writeLenPrefixed(xof, kemCiphertext)
	writeLenPrefixed(xof, receiverPub)
	return xof.Derive(nil, XOFDeriveSize), nil
}

// deriveEnvelopeKeys derives the inner-header key and the payload key of an
// envelope from its message key: one XOF call over a label and messageKey
// squeezes 2*keySize bytes, which are split.
func deriveEnvelopeKeys(xofSuite string, messageKey []byte, keySize int) (headerKey, payloadKey []byte, err error) {
	xof, err := crypto.NewRegistry().GetXOF(xofSuite)
	if err != nil {
		return nil, nil, err
	}
	xof.Write([]byte(domainEnvelopeKeys))
	xof.Write(messageKey)
	both := xof.Derive(nil, 2*keySize)
	headerKey = append([]byte(nil), both[:keySize]...)
	payloadKey = append([]byte(nil), both[keySize:]...)
	crypto.Wipe(both)
	return headerKey, payloadKey, nil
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

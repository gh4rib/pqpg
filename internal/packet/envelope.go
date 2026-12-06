package packet

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"

	"github.com/gh4rib/pqpg/internal/crypto"
)

// OuterMetadata is the cleartext outer header of a sealed-sender envelope.
// Its exact serialized bytes are the associated data of the inner header, so
// any change to it makes the inner header fail to open.
type OuterMetadata struct {
	MessageID          []byte `json:"message_id"`
	KEMCiphertext      []byte `json:"ratchet_encap"` // JSON name kept for wire compatibility
	TargetPubKey       []byte `json:"target_pub_key"`
	SenderEphemeralPub []byte `json:"ephemeral_pub"`
	MessageNumber      uint32 `json:"msg_num"`
	OuterAEADSuite     string `json:"outer_aead"`
	OuterXOFSuite      string `json:"outer_xof"`
	OuterNonce         []byte `json:"outer_nonce"`
	IsStateless        bool   `json:"is_stateless"`
	TargetKeyHint      []byte `json:"target_key_hint"`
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
	_, _ = io.ReadFull(rand.Reader, padded[len(data):InnerHeaderSize-2])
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
func deriveKeyHint(pubKey []byte, xofSuite string) []byte {
	registry := crypto.NewRegistry()
	xof, _ := registry.GetXOF(xofSuite)
	xof.Write([]byte("PQPG-Key-Hint-v1"))
	xof.Write(pubKey)
	return xof.Derive(nil, 32)
}

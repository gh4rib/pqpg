package pqkey

import (
	"crypto/hkdf"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/gh4rib/pqpg/internal/crypto"
)

// Encrypted data packet: the layout of RFC 9580's version 2 Symmetrically
// Encrypted and Integrity Protected Data packet (section 5.13.2) with
// Version, a 1-octet PQPG AEAD ID (one ID names the whole construction) and
// HKDF over SHA3-512:
//
//	Version || AEAD ID || chunk size octet || salt (32)
//	chunk 0 || chunk 1 || ... || final tag
//
// The message key and IV come from HKDF-SHA3-512(ikm = session key, salt,
// info = packet tag octet || Version || AEAD ID || chunk size octet). Every
// chunk has that same 4-octet info as associated data; the final tag
// authenticates an empty plaintext with the info and the total plaintext
// length, so truncation at a chunk boundary fails.
//
// Deviation from RFC 9580: the 8-octet chunk index is the first 8 octets
// of the nonce and the IV the rest, not the other way round. PQPG's EtM
// constructions run CTR mode with the nonce as the counter block, which
// increments from its last octets; with the index there, consecutive chunks
// would share keystream.

// SessionKeySize is the size of every session key.
const SessionKeySize = 32

const (
	tagPKESK      = 1
	tagVaultKey   = 3 // the symmetric-key ESK tag: the vault's key packet
	tagOnePass    = 4
	tagCompressed = 8
	tagEncrypted  = 18
	tagLiteral    = 11
	tagPadding    = 21

	encryptedSaltSize = 32
	// chunkOctet is the chunk size octet PQPG writes: 2^(10+6) = 64 KiB.
	chunkOctet = 10
	// maxChunkOctet is the largest RFC 9580 allows (4 MiB chunks).
	maxChunkOctet = 16
)

// ErrDecrypt is returned when an encrypted data packet fails to
// authenticate.
var ErrDecrypt = errors.New("decryption failed: wrong key, or the message was changed or truncated")

type aeadState struct {
	aead     crypto.AEAD
	key, iv  []byte
	info     []byte
	chunk    int
	overhead int
}

func newAEADState(id crypto.AEADAlgo, chunk byte, sessionKey, salt []byte) (*aeadState, error) {
	info, ok := crypto.AEADByID(id)
	if !ok || info.Status == crypto.Retired {
		return nil, malformed("unknown AEAD %d", id)
	}
	if chunk > maxChunkOctet {
		return nil, malformed("chunk size octet %d", chunk)
	}
	if len(sessionKey) != SessionKeySize || len(salt) != encryptedSaltSize {
		return nil, errors.New("bad session key or salt size")
	}
	aead, err := crypto.NewRegistry().GetAEAD(info.Name)
	if err != nil {
		return nil, err
	}
	if aead.NonceSize() < 8+4 {
		return nil, fmt.Errorf("%s: nonce too short for chunked encryption", info.Name)
	}
	hdr := []byte{0xC0 | tagEncrypted, Version, byte(id), chunk}
	n := aead.KeySize() + aead.NonceSize() - 8
	okm, err := hkdf.Key(sha3.New512, sessionKey, salt, string(hdr), n)
	if err != nil {
		return nil, err
	}
	// The tag size: an empty plaintext under a throwaway all-zero key.
	tag, err := aead.Seal(make([]byte, aead.KeySize()), make([]byte, aead.NonceSize()), nil, nil)
	if err != nil {
		return nil, err
	}
	return &aeadState{
		aead: aead, key: okm[:aead.KeySize()], iv: okm[aead.KeySize():], info: hdr,
		chunk: 1 << (chunk + 6), overhead: len(tag),
	}, nil
}

func (s *aeadState) nonce(index uint64) []byte {
	n := binary.BigEndian.AppendUint64(make([]byte, 0, 8+len(s.iv)), index)
	return append(n, s.iv...)
}

func (s *aeadState) finalAD(total uint64) []byte {
	return binary.BigEndian.AppendUint64(append([]byte(nil), s.info...), total)
}

func (s *aeadState) wipe() { crypto.Wipe(s.key); crypto.Wipe(s.iv) }

// EncryptedWriter encrypts a stream into an encrypted data packet.
type EncryptedWriter struct {
	pw    *packetWriter
	st    *aeadState
	buf   []byte
	index uint64
	total uint64
	err   error
}

// NewEncryptedWriter writes the header of an encrypted data packet to w and
// returns a writer that encrypts everything written to it with sessionKey
// (SessionKeySize octets, fresh for every message) and aead. Close writes
// the last chunk and the final tag; it does not close w.
func NewEncryptedWriter(w io.Writer, aead crypto.AEADAlgo, sessionKey []byte) (*EncryptedWriter, error) {
	salt := make([]byte, encryptedSaltSize)
	if _, err := io.ReadFull(randReader, salt); err != nil {
		return nil, err
	}
	st, err := newAEADState(aead, chunkOctet, sessionKey, salt)
	if err != nil {
		return nil, err
	}
	pw := newPacketWriter(w, tagEncrypted)
	if _, err := pw.Write(append([]byte{Version, byte(aead), chunkOctet}, salt...)); err != nil {
		st.wipe()
		return nil, err
	}
	return &EncryptedWriter{pw: pw, st: st, buf: make([]byte, 0, st.chunk)}, nil
}

func (e *EncryptedWriter) seal(plain, ad []byte) error {
	ct, err := e.st.aead.Seal(e.st.key, e.st.nonce(e.index), plain, ad)
	if err != nil {
		return err
	}
	e.index++
	_, err = e.pw.Write(ct)
	return err
}

// Write encrypts p.
func (e *EncryptedWriter) Write(p []byte) (int, error) {
	if e.err != nil {
		return 0, e.err
	}
	n := len(p)
	for len(p) > 0 {
		take := min(len(p), e.st.chunk-len(e.buf))
		e.buf = append(e.buf, p[:take]...)
		p = p[take:]
		if len(e.buf) == e.st.chunk {
			if e.err = e.seal(e.buf, e.st.info); e.err != nil {
				return 0, e.err
			}
			e.total += uint64(len(e.buf))
			e.buf = e.buf[:0]
		}
	}
	return n, nil
}

// Close encrypts the last chunk and writes the final tag.
func (e *EncryptedWriter) Close() error {
	if e.err != nil {
		return e.err
	}
	defer e.st.wipe()
	e.err = errors.New("encrypted writer closed")
	if len(e.buf) > 0 {
		if err := e.seal(e.buf, e.st.info); err != nil {
			return err
		}
		e.total += uint64(len(e.buf))
		crypto.Wipe(e.buf)
	}
	if err := e.seal(nil, e.st.finalAD(e.total)); err != nil {
		return err
	}
	return e.pw.Close()
}

// EncryptedHeader is the cleartext header of an encrypted data packet.
type EncryptedHeader struct {
	AEAD  crypto.AEADAlgo
	chunk byte
	Salt  []byte
}

// readEncryptedHeader reads the header from the packet body.
func readEncryptedHeader(body io.Reader) (*EncryptedHeader, error) {
	var hdr [3 + encryptedSaltSize]byte
	if _, err := io.ReadFull(body, hdr[:]); err != nil {
		return nil, malformed("truncated encrypted data header")
	}
	if hdr[0] != Version {
		return nil, malformed("encrypted data version %d", hdr[0])
	}
	if hdr[2] > maxChunkOctet {
		return nil, malformed("chunk size octet %d", hdr[2])
	}
	return &EncryptedHeader{AEAD: crypto.AEADAlgo(hdr[1]), chunk: hdr[2], Salt: append([]byte(nil), hdr[3:]...)}, nil
}

// EncryptedReader decrypts an encrypted data packet. Read returns plaintext
// chunk by chunk as each authenticates, and an error (ErrDecrypt) at the
// end if the final tag does not: plaintext is not trustworthy until Read
// has returned io.EOF, so callers must hold it (in a spool) until then.
type EncryptedReader struct {
	body    io.Reader
	st      *aeadState
	pending []byte
	out     []byte
	index   uint64
	total   uint64
	done    bool
	err     error
}

func newEncryptedReader(body io.Reader, hdr *EncryptedHeader, sessionKey []byte) (*EncryptedReader, error) {
	st, err := newAEADState(hdr.AEAD, hdr.chunk, sessionKey, hdr.Salt)
	if err != nil {
		return nil, err
	}
	return &EncryptedReader{body: body, st: st, pending: make([]byte, 0, st.chunk+2*st.overhead)}, nil
}

func (d *EncryptedReader) open(ct, ad []byte) ([]byte, error) {
	pt, err := d.st.aead.Open(d.st.key, d.st.nonce(d.index), ct, ad)
	if err != nil {
		return nil, ErrDecrypt
	}
	d.index++
	return pt, nil
}

// fill decrypts the next chunk into d.out, or checks the final tag.
func (d *EncryptedReader) fill() error {
	full := d.st.chunk + 2*d.st.overhead
	n, err := io.ReadFull(d.body, d.pending[len(d.pending):full])
	d.pending = d.pending[:len(d.pending)+n]
	switch {
	case err == nil:
		// A full chunk with at least a tag's worth after it: not the last.
		cut := d.st.chunk + d.st.overhead
		pt, err := d.open(d.pending[:cut], d.st.info)
		if err != nil {
			return err
		}
		d.total += uint64(len(pt))
		d.out = pt
		d.pending = append(d.pending[:0], d.pending[cut:]...)
		return nil
	case err == io.EOF || err == io.ErrUnexpectedEOF:
		if len(d.pending) < d.st.overhead {
			return ErrDecrypt
		}
		last := d.pending[:len(d.pending)-d.st.overhead]
		final := d.pending[len(d.pending)-d.st.overhead:]
		if len(last) > 0 {
			if len(last) <= d.st.overhead {
				return ErrDecrypt
			}
			pt, err := d.open(last, d.st.info)
			if err != nil {
				return err
			}
			d.total += uint64(len(pt))
			d.out = pt
		}
		if _, err := d.open(final, d.st.finalAD(d.total)); err != nil {
			return err
		}
		d.done = true
		return nil
	default:
		return err
	}
}

// Read returns authenticated plaintext.
func (d *EncryptedReader) Read(p []byte) (int, error) {
	for len(d.out) == 0 {
		if d.err != nil {
			return 0, d.err
		}
		if d.done {
			d.st.wipe()
			d.err = io.EOF
			return 0, io.EOF
		}
		if err := d.fill(); err != nil {
			d.st.wipe()
			d.err = err
			return 0, err
		}
	}
	n := copy(p, d.out)
	d.out = d.out[n:]
	return n, nil
}

// Close wipes the message key; reading after Close fails.
func (d *EncryptedReader) Close() error {
	d.st.wipe()
	if d.err == nil {
		d.err = errors.New("encrypted reader closed")
	}
	return nil
}

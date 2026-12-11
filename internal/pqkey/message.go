package pqkey

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/klauspost/compress/zstd"
)

// Message format v4 (RFC 9580 section 10.3, with PQPG's packets):
//
//	message = PKESK+ encrypted-data
//	vault   = vault-key encrypted-data
//
// The encrypted data of a message holds a signed message, a one-pass
// signature, the literal data (compressed or not) and the signature:
//
//	one-pass-signature (literal | compressed(literal)) signature
//
// and that of a vault the literal data alone. The signature is a document
// signature (see DocumentSigner) over the literal data's content, with the
// intended recipients' fingerprints among its hashed subpackets, so a
// recipient cannot re-encrypt a signed message to someone else. Sender and
// signature are inside the encryption; only the recipients' subkey
// fingerprints are visible.

// MessageArmorType is the armor label of messages and vaults.
const MessageArmorType = "PQPG MESSAGE"

// MaxMessageSize is the default limit on the decompressed size of a message
// or vault (as in internal/openpgp-pqc): decompression happens before the
// signature can be checked, so the limit bounds what an unauthenticated
// sender can make the receiver write.
const MaxMessageSize int64 = 8 << 30

// maxPKESKs bounds the recipients of one message.
const maxPKESKs = 64

// ErrNotForYou is returned when no PKESK of a message is for the
// recipient's key.
var ErrNotForYou = errors.New("the message is not encrypted to your key")

// ErrTooLarge is returned when a message decompresses to more than the
// limit.
var ErrTooLarge = errors.New("the message is larger than the size limit")

// literalHeader is the header of every literal data packet PQPG writes:
// binary format, no file name, no date (RFC 9580 section 5.9).
var literalHeader = []byte{'b', 0, 0, 0, 0, 0}

func compressionName(id crypto.CompressionAlgo) (string, error) {
	info, ok := crypto.CompressionByID(id)
	if !ok || info.Status == crypto.Retired {
		return "", malformed("unknown compression %d", id)
	}
	return info.Name, nil
}

// literalWriter writes the literal data packet, compressed or not. Close
// closes the packets, not the underlying writer.
type literalWriter struct {
	lit   *packetWriter
	comp  io.WriteCloser
	cpkt  *packetWriter
	extra io.Writer // also receives the data (the signature hash)
}

func newLiteralWriter(w io.Writer, compression crypto.CompressionAlgo, extra io.Writer) (*literalWriter, error) {
	name, err := compressionName(compression)
	if err != nil {
		return nil, err
	}
	l := &literalWriter{extra: extra}
	inner := w
	if name != "None" {
		l.cpkt = newPacketWriter(w, tagCompressed)
		if _, err := l.cpkt.Write([]byte{byte(compression)}); err != nil {
			return nil, err
		}
		switch name {
		case "Zstd":
			zw, err := zstd.NewWriter(l.cpkt)
			if err != nil {
				return nil, err
			}
			l.comp = zw
		case "Gzip":
			l.comp = gzip.NewWriter(l.cpkt)
		default:
			return nil, fmt.Errorf("compression %s is not supported", name)
		}
		inner = l.comp
	}
	l.lit = newPacketWriter(inner, tagLiteral)
	if _, err := l.lit.Write(literalHeader); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *literalWriter) Write(p []byte) (int, error) {
	if l.extra != nil {
		l.extra.Write(p) // #nosec G104 -- a hash, never fails
	}
	return l.lit.Write(p)
}

func (l *literalWriter) Close() error {
	if err := l.lit.Close(); err != nil {
		return err
	}
	if l.comp != nil {
		if err := l.comp.Close(); err != nil {
			return err
		}
		return l.cpkt.Close()
	}
	return nil
}

// armorWriter wraps w in a PQPG MESSAGE armor when armored is set.
func armorWriter(w io.Writer, armored bool) (io.Writer, func() error, error) {
	if !armored {
		return w, func() error { return nil }, nil
	}
	aw, err := armor.Encode(w, MessageArmorType, nil)
	if err != nil {
		return nil, nil, err
	}
	return aw, func() error {
		if err := aw.Close(); err != nil {
			return err
		}
		_, err := w.Write([]byte{'\n'})
		return err
	}, nil
}

// EncryptParams describes a message to write.
type EncryptParams struct {
	// Recipients are the recipients' verified keys; the caller checks that
	// they are usable. The message is encrypted to each one's subkey and
	// names each primary key as an intended recipient.
	Recipients  []*Key
	AEAD        crypto.AEADAlgo
	Compression crypto.CompressionAlgo
	// Signer is the sender's primary key and Sign its signer; Created is
	// the signature time (zero: now).
	Signer  PublicKey
	Sign    SignFunc
	Created time.Time
	Armor   bool
}

// MessageWriter encrypts and signs a message; Close finishes it.
type MessageWriter struct {
	enc    *EncryptedWriter
	lit    *literalWriter
	signer *DocumentSigner
	sign   SignFunc
	finish func() error
	closed bool
}

// Encrypt starts a signed message to p.Recipients on w. Data written to the
// returned writer is signed and encrypted; Close signs and finishes the
// message but does not close w.
func Encrypt(w io.Writer, p EncryptParams) (*MessageWriter, error) {
	if len(p.Recipients) == 0 || len(p.Recipients) > maxPKESKs {
		return nil, fmt.Errorf("a message needs 1 to %d recipients", maxPKESKs)
	}
	if p.Sign == nil {
		return nil, errors.New("a message must be signed")
	}
	created := p.Created
	if created.IsZero() {
		created = time.Now()
	}
	var intended []Fingerprint
	for _, k := range p.Recipients {
		intended = append(intended, k.Primary.Fingerprint())
	}
	signer, err := newDocumentSigner(p.Signer, created, intended)
	if err != nil {
		return nil, err
	}
	sessionKey := make([]byte, SessionKeySize)
	if _, err := rand.Read(sessionKey); err != nil {
		return nil, err
	}
	defer crypto.Wipe(sessionKey)

	out, finish, err := armorWriter(w, p.Armor)
	if err != nil {
		return nil, err
	}
	for _, k := range p.Recipients {
		pk, err := NewPKESK(k.Subkey, sessionKey)
		if err != nil {
			return nil, fmt.Errorf("encrypt to %s: %w", k.Primary.Fingerprint(), err)
		}
		if _, err := out.Write(appendPacket(nil, tagPKESK, pk.body())); err != nil {
			return nil, err
		}
	}
	enc, err := NewEncryptedWriter(out, p.AEAD, sessionKey)
	if err != nil {
		return nil, err
	}
	if _, err := enc.Write(appendPacket(nil, tagOnePass, signer.onePass())); err != nil {
		return nil, err
	}
	lit, err := newLiteralWriter(enc, p.Compression, signer)
	if err != nil {
		return nil, err
	}
	return &MessageWriter{enc: enc, lit: lit, signer: signer, sign: p.Sign, finish: finish}, nil
}

// Write signs and encrypts message data.
func (m *MessageWriter) Write(b []byte) (int, error) {
	if m.closed {
		return 0, errors.New("message writer closed")
	}
	return m.lit.Write(b)
}

// Close signs the data and finishes the message. The signer is called here.
func (m *MessageWriter) Close() error {
	if m.closed {
		return errors.New("message writer closed")
	}
	m.closed = true
	if err := m.lit.Close(); err != nil {
		return err
	}
	sig, err := m.signer.Sign(m.sign)
	if err != nil {
		return fmt.Errorf("sign the message: %w", err)
	}
	if _, err := m.enc.Write(appendPacket(nil, tagSignature, sig.body())); err != nil {
		return err
	}
	if err := m.enc.Close(); err != nil {
		return err
	}
	return m.finish()
}

// onePass returns the body of the one-pass signature packet announcing the
// signature (RFC 9580 section 5.4, version 6 layout with Version and a
// 2-octet algorithm ID): it carries the salt, so the reader can hash the
// data in one pass.
func (d *DocumentSigner) onePass() []byte {
	b := []byte{Version, d.sig.Type}
	b = binary.BigEndian.AppendUint16(b, uint16(d.sig.Algorithm))
	b = append(b, byte(d.sig.Hash), byte(len(d.sig.salt))) // #nosec G115 -- saltSize
	b = append(b, d.sig.salt...)
	fp := d.primary.Fingerprint()
	b = append(b, fp[:]...)
	return append(b, 1) // not nested: the last one-pass signature
}

type onePass struct {
	typ    byte
	alg    crypto.PubKeyAlgo
	hash   crypto.HashAlgo
	salt   []byte
	issuer Fingerprint
}

func parseOnePass(b []byte) (*onePass, error) {
	r := reader{b: b}
	if v := r.byte(); v != Version {
		return nil, malformed("one-pass signature version %d", v)
	}
	o := &onePass{typ: r.byte(), alg: crypto.PubKeyAlgo(r.uint16()), hash: crypto.HashAlgo(r.byte())}
	o.salt = r.bytes(int(r.byte()))
	copy(o.issuer[:], r.bytes(len(o.issuer)))
	last := r.byte()
	if r.err != nil || len(r.b) != 0 || last != 1 {
		return nil, malformed("bad one-pass signature packet")
	}
	if o.typ != SigBinary || o.hash != keySigHash || len(o.salt) != saltSize {
		return nil, malformed("unsupported one-pass signature")
	}
	return o, nil
}

// openInput returns a reader of the binary message in r, removing a PQPG
// MESSAGE armor if there is one.
func openInput(r io.Reader) (*bufio.Reader, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	for {
		c, err := br.Peek(1)
		if err != nil {
			return nil, malformed("empty message")
		}
		if c[0] != ' ' && c[0] != '\t' && c[0] != '\r' && c[0] != '\n' {
			break
		}
		if _, err := br.ReadByte(); err != nil {
			return nil, err
		}
	}
	head, _ := br.Peek(11)
	if !bytes.Equal(head, []byte("-----BEGIN ")) {
		if len(head) > 0 && head[0]&0xC0 != 0xC0 {
			return nil, malformed("not a PQPG message")
		}
		return br, nil
	}
	block, err := armor.Decode(br)
	if err != nil {
		return nil, malformed("armor: %v", err)
	}
	if block.Type != MessageArmorType {
		return nil, malformed("armor type %q, want %q", block.Type, MessageArmorType)
	}
	return bufio.NewReaderSize(block.Body, 64<<10), nil
}

// limitWriter fails once more than n octets were written.
type limitWriter struct {
	w io.Writer
	n int64
}

func (l *limitWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > l.n {
		return 0, ErrTooLarge
	}
	l.n -= int64(len(p))
	return l.w.Write(p)
}

// readLiteral reads the literal data (compressed or not) from r and writes
// its content to w, at most limit octets. Data may be compressed once only
// (compressed): each layer holds a decompressor in memory, and this runs
// before the signature is checked.
func readLiteral(r *bufio.Reader, w io.Writer, limit int64, compressed bool) error {
	tag, body, err := readHeader(r)
	if err != nil {
		if errors.Is(err, ErrDecrypt) {
			return err
		}
		return malformed("missing literal data")
	}
	if tag == tagCompressed {
		if !compressed {
			return malformed("compressed data inside compressed data")
		}
		var id [1]byte
		if _, err := io.ReadFull(body, id[:]); err != nil {
			return malformed("truncated compressed data")
		}
		name, err := compressionName(crypto.CompressionAlgo(id[0]))
		if err != nil {
			return err
		}
		var dr io.Reader
		switch name {
		case "Zstd":
			zr, err := zstd.NewReader(body, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(64<<20))
			if err != nil {
				return err
			}
			defer zr.Close()
			dr = zr
		case "Gzip":
			gr, err := gzip.NewReader(body)
			if err != nil {
				return malformed("compressed data: %v", err)
			}
			defer gr.Close()
			dr = gr
		default:
			return malformed("compressed data packet with %s", name)
		}
		inner := bufio.NewReader(dr)
		if err := readLiteral(inner, w, limit, false); err != nil {
			return err
		}
		if _, _, err := readHeader(inner); err != io.EOF {
			return malformed("data after the literal data in the compressed packet")
		}
		return drain(body)
	}
	if tag != tagLiteral {
		return malformed("expected literal data, found packet %d", tag)
	}
	var hdr [6]byte
	if _, err := io.ReadFull(body, hdr[:]); err != nil || !bytes.Equal(hdr[:], literalHeader) {
		return malformed("unsupported literal data header")
	}
	if _, err := io.Copy(&limitWriter{w: w, n: limit}, body); err != nil {
		return err
	}
	return nil
}

// DecryptParams describes how to open a message.
type DecryptParams struct {
	// Key is the recipient's verified key and Secret its subkey's private
	// key.
	Key    *Key
	Secret []byte
	// AEADs, if not empty, are the AEADs the recipient accepts (its signed
	// preferences); a message using another is refused.
	AEADs []crypto.AEADAlgo
	// CheckID, if set, is called with the message ID (the encrypted data's
	// salt) before anything is decrypted; an error stops decryption.
	CheckID func(id []byte) error
	// Signer returns the verified primary key with the given fingerprint;
	// an error (an unknown signer) stops decryption.
	Signer func(Fingerprint) (PublicKey, error)
	// Now is the time signatures are checked against (zero: now). MaxSize
	// limits the content (zero: MaxMessageSize).
	Now     time.Time
	MaxSize int64
}

// MessageInfo describes a verified message.
type MessageInfo struct {
	ID        []byte // the encrypted data's salt
	Signature *Signature
}

// Decrypt opens a message from r, armored or binary, and writes its content
// to w. The content reaches w before the signature is checked: w must be a
// spool the caller discards unless Decrypt returns nil. On success the
// signature by p.Signer(info.Signature.Issuer) verified over the content,
// names p.Key as an intended recipient and is dated no later than
// MaxClockSkew after p.Now; the caller must still check the signer's key at
// info.Signature.Created (Info.ValidAt).
func Decrypt(r io.Reader, w io.Writer, p DecryptParams) (*MessageInfo, error) {
	br, err := openInput(r)
	if err != nil {
		return nil, err
	}
	mine := p.Key.Subkey.Fingerprint()
	var pkesk *PKESK
	var body io.Reader
	for n := 0; ; n++ {
		tag, b, err := readHeader(br)
		if err != nil {
			return nil, malformed("message ends before its encrypted data")
		}
		if tag == tagEncrypted {
			body = b
			break
		}
		if tag != tagPKESK || n >= maxPKESKs {
			return nil, malformed("unexpected packet %d before the encrypted data", tag)
		}
		raw, err := io.ReadAll(b)
		if err != nil {
			return nil, err
		}
		pk, err := parsePKESK(raw)
		if err != nil {
			return nil, err
		}
		if pk.Recipient == mine && pkesk == nil {
			pkesk = pk
		}
	}
	if pkesk == nil {
		return nil, ErrNotForYou
	}
	hdr, err := readEncryptedHeader(body)
	if err != nil {
		return nil, err
	}
	if err := allowedAEAD(hdr.AEAD, p.AEADs); err != nil {
		return nil, err
	}
	if p.CheckID != nil {
		if err := p.CheckID(hdr.Salt); err != nil {
			return nil, err
		}
	}
	sessionKey, err := pkesk.Decrypt(p.Key.Subkey, p.Secret)
	if err != nil {
		return nil, err
	}
	defer crypto.Wipe(sessionKey)
	er, err := newEncryptedReader(body, hdr, sessionKey)
	if err != nil {
		return nil, err
	}
	defer er.Close()
	inner := bufio.NewReaderSize(er, 64<<10)

	tag, raw, err := readSmallPacket(inner)
	if err == io.EOF {
		return nil, malformed("empty encrypted data")
	}
	if err != nil {
		return nil, err
	}
	if tag != tagOnePass {
		return nil, malformed("the message is not signed")
	}
	ops, err := parseOnePass(raw)
	if err != nil {
		return nil, err
	}
	signer, err := p.Signer(ops.issuer)
	if err != nil {
		return nil, err
	}
	h := sha3.New512()
	h.Write(ops.salt) // #nosec G104 -- hash.Hash.Write never returns an error
	if err := readLiteral(inner, io.MultiWriter(w, h), maxSize(p.MaxSize), true); err != nil {
		return nil, err
	}
	tag, raw, err = readSmallPacket(inner)
	if err == io.EOF {
		return nil, malformed("the message ends without its signature")
	}
	if err != nil {
		return nil, err
	}
	if tag != tagSignature {
		return nil, malformed("expected the signature, found packet %d", tag)
	}
	sig, err := parseSignature(raw)
	if err != nil {
		return nil, err
	}
	if sig.Type != ops.typ || sig.Algorithm != ops.alg || sig.Issuer != ops.issuer || !bytes.Equal(sig.salt, ops.salt) {
		return nil, malformed("the signature does not match its one-pass signature")
	}
	if err := endOfPackets(inner); err != nil {
		return nil, err
	}
	if err := endOfPackets(br); err != nil {
		return nil, err
	}
	now := p.Now
	if now.IsZero() {
		now = time.Now()
	}
	if err := checkDocumentSignature(sig, signer, now); err != nil {
		return nil, err
	}
	v := &DocumentVerifier{sig: sig, h: h, primary: signer}
	if err := v.Verify(); err != nil {
		return nil, err
	}
	want := p.Key.Primary.Fingerprint()
	found := false
	for _, fp := range sig.Recipients {
		found = found || fp == want
	}
	if !found {
		return nil, errors.New("the signature does not name you as a recipient: the message was re-encrypted by someone else")
	}
	return &MessageInfo{ID: hdr.Salt, Signature: sig}, nil
}

// allowedAEAD refuses an AEAD outside a non-empty list.
func allowedAEAD(id crypto.AEADAlgo, list []crypto.AEADAlgo) error {
	if len(list) == 0 {
		return nil
	}
	for _, a := range list {
		if a == id {
			return nil
		}
	}
	name := fmt.Sprintf("AEAD %d", id)
	if info, ok := crypto.AEADByID(id); ok {
		name = info.Name
	}
	return fmt.Errorf("the message uses %s, which your key does not accept", name)
}

func maxSize(n int64) int64 {
	if n <= 0 {
		return MaxMessageSize
	}
	return n
}

// endOfPackets checks that r holds no further packet; for the encrypted
// data this is also where its final tag is checked.
func endOfPackets(r *bufio.Reader) error {
	_, _, err := readHeader(r)
	switch {
	case err == io.EOF:
		return nil
	case err == nil:
		return malformed("unexpected packet after the end of the message")
	default:
		return err
	}
}

// SealVault writes a vault: the content written to the returned writer,
// encrypted under a session key only owner can unwrap with secret (see
// VaultKey). Close finishes the vault but does not close w.
func SealVault(w io.Writer, owner Fingerprint, secret []byte, aead crypto.AEADAlgo, compression crypto.CompressionAlgo, armored bool) (io.WriteCloser, error) {
	sessionKey := make([]byte, SessionKeySize)
	if _, err := rand.Read(sessionKey); err != nil {
		return nil, err
	}
	defer crypto.Wipe(sessionKey)
	vk, err := NewVaultKey(owner, secret, sessionKey)
	if err != nil {
		return nil, err
	}
	out, finish, err := armorWriter(w, armored)
	if err != nil {
		return nil, err
	}
	if _, err := out.Write(appendPacket(nil, tagVaultKey, vk.body())); err != nil {
		return nil, err
	}
	enc, err := NewEncryptedWriter(out, aead, sessionKey)
	if err != nil {
		return nil, err
	}
	lit, err := newLiteralWriter(enc, compression, nil)
	if err != nil {
		return nil, err
	}
	return &vaultWriter{enc: enc, lit: lit, finish: finish}, nil
}

type vaultWriter struct {
	enc    *EncryptedWriter
	lit    *literalWriter
	finish func() error
	closed bool
}

func (v *vaultWriter) Write(b []byte) (int, error) {
	if v.closed {
		return 0, errors.New("vault writer closed")
	}
	return v.lit.Write(b)
}

func (v *vaultWriter) Close() error {
	if v.closed {
		return errors.New("vault writer closed")
	}
	v.closed = true
	if err := v.lit.Close(); err != nil {
		return err
	}
	if err := v.enc.Close(); err != nil {
		return err
	}
	return v.finish()
}

// OpenVault decrypts a vault of owner from r into w. As with Decrypt, w
// receives content before the end is authenticated and must be discarded
// unless OpenVault returns nil.
func OpenVault(r io.Reader, w io.Writer, owner Fingerprint, secret []byte, aeads []crypto.AEADAlgo, limit int64) error {
	br, err := openInput(r)
	if err != nil {
		return err
	}
	tag, raw, err := readSmallPacket(br)
	if err != nil {
		return err
	}
	if tag != tagVaultKey {
		return malformed("not a vault (packet %d)", tag)
	}
	vk, err := parseVaultKey(raw)
	if err != nil {
		return err
	}
	tag, body, err := readHeader(br)
	if err != nil || tag != tagEncrypted {
		return malformed("vault without encrypted data")
	}
	hdr, err := readEncryptedHeader(body)
	if err != nil {
		return err
	}
	if err := allowedAEAD(hdr.AEAD, aeads); err != nil {
		return err
	}
	sessionKey, err := vk.Decrypt(owner, secret)
	if err != nil {
		return err
	}
	defer crypto.Wipe(sessionKey)
	er, err := newEncryptedReader(body, hdr, sessionKey)
	if err != nil {
		return err
	}
	defer er.Close()
	inner := bufio.NewReaderSize(er, 64<<10)
	if err := readLiteral(inner, w, maxSize(limit), true); err != nil {
		return err
	}
	if err := endOfPackets(inner); err != nil {
		return err
	}
	return endOfPackets(br)
}

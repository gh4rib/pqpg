package pqkey

import (
	"bufio"
	"errors"
	"fmt"
	"io"
)

// Streaming packets (RFC 9580 section 4.2.1.4): the data packets of a message
// (encrypted data, compressed data, literal data) can be of any size, so they
// are written as a run of partial body lengths ending with a definite one.

// partialSize is the size of every partial body PQPG writes (2^16 octets,
// length octet 224+16).
const (
	partialPower = 16
	partialSize  = 1 << partialPower
)

// minFirstPartial is the smallest first partial body RFC 9580 allows.
const minFirstPartial = 512

// streamingTag reports whether packets with tag may use partial lengths.
func streamingTag(tag byte) bool {
	return tag == tagCompressed || tag == tagLiteral || tag == tagEncrypted
}

// packetWriter writes one streaming packet.
type packetWriter struct {
	w       io.Writer
	tag     byte
	buf     []byte
	started bool
	closed  bool
}

// newPacketWriter starts a streaming packet with tag on w. Close writes the
// last (definite-length) part; it does not close w.
func newPacketWriter(w io.Writer, tag byte) *packetWriter {
	return &packetWriter{w: w, tag: tag, buf: make([]byte, 0, partialSize+1)}
}

func (p *packetWriter) header() []byte {
	if p.started {
		return nil
	}
	p.started = true
	return []byte{0xC0 | p.tag}
}

func (p *packetWriter) Write(b []byte) (int, error) {
	if p.closed {
		return 0, errors.New("write to a closed packet")
	}
	n := len(b)
	for len(b) > 0 {
		take := min(len(b), partialSize+1-len(p.buf))
		p.buf = append(p.buf, b[:take]...)
		b = b[take:]
		// Keep at least one octet back, so Close always has a final part.
		if len(p.buf) > partialSize {
			out := append(p.header(), 224+partialPower)
			out = append(out, p.buf[:partialSize]...)
			if _, err := p.w.Write(out); err != nil {
				return 0, err
			}
			p.buf = append(p.buf[:0], p.buf[partialSize:]...)
		}
	}
	return n, nil
}

// Close writes the final part.
func (p *packetWriter) Close() error {
	if p.closed {
		return nil
	}
	p.closed = true
	out := appendLength(p.header(), len(p.buf))
	_, err := p.w.Write(append(out, p.buf...))
	return err
}

// readHeader reads a packet header from r. At the end of the input it
// returns io.EOF. Partial lengths are accepted only for streaming tags.
func readHeader(r *bufio.Reader) (tag byte, body io.Reader, err error) {
	c, err := r.ReadByte()
	if err != nil {
		return 0, nil, err // io.EOF: no more packets
	}
	if c&0xC0 != 0xC0 {
		return 0, nil, malformed("not a new-format packet header (0x%02x)", c)
	}
	tag = c & 0x3F
	b := &bodyReader{r: r, streaming: streamingTag(tag), first: true}
	if err := b.next(); err != nil {
		return 0, nil, err
	}
	return tag, b, nil
}

// readSmallPacket reads a whole non-streaming packet body of at most
// maxPacketLen octets.
func readSmallPacket(r *bufio.Reader) (tag byte, body []byte, err error) {
	tag, br, err := readHeader(r)
	if err != nil {
		return 0, nil, err
	}
	if streamingTag(tag) {
		return 0, nil, malformed("unexpected data packet (tag %d)", tag)
	}
	body, err = io.ReadAll(br)
	if err != nil {
		return 0, nil, err
	}
	return tag, body, nil
}

// bodyReader reads a packet body made of partial parts.
type bodyReader struct {
	r         *bufio.Reader
	left      int  // octets left in the current part
	partial   bool // the current part is not the last
	streaming bool
	first     bool
}

// next reads the length of the next part.
func (b *bodyReader) next() error {
	c, err := b.r.ReadByte()
	if err != nil {
		if errors.Is(err, ErrDecrypt) {
			return err
		}
		return malformed("truncated packet length")
	}
	if c >= 224 && c < 255 {
		if !b.streaming {
			return malformed("partial body lengths are not allowed here")
		}
		n := 1 << (c & 0x1F)
		if b.first && n < minFirstPartial {
			return malformed("first partial body of %d octets", n)
		}
		b.left, b.partial, b.first = n, true, false
		return nil
	}
	var hdr [5]byte
	hdr[0] = c
	need := 0
	switch {
	case c >= 192 && c < 224:
		need = 1
	case c == 255:
		need = 4
	}
	if _, err := io.ReadFull(b.r, hdr[1:1+need]); err != nil {
		if errors.Is(err, ErrDecrypt) {
			return err
		}
		return malformed("truncated packet length")
	}
	n, _, err := readLength(hdr[:1+need])
	if err != nil {
		return err
	}
	b.left, b.partial, b.first = n, false, false
	return nil
}

func (b *bodyReader) Read(p []byte) (int, error) {
	for b.left == 0 {
		if !b.partial {
			return 0, io.EOF
		}
		if err := b.next(); err != nil {
			return 0, err
		}
	}
	if len(p) > b.left {
		p = p[:b.left]
	}
	n, err := b.r.Read(p)
	b.left -= n
	if err == io.EOF {
		if b.left > 0 || b.partial {
			return n, malformed("packet body truncated")
		}
		err = nil
	}
	return n, err
}

// drain reads the rest of a packet body, so the next header can be read.
func drain(body io.Reader) error {
	_, err := io.Copy(io.Discard, body)
	if err != nil {
		return fmt.Errorf("packet body: %w", err)
	}
	return nil
}

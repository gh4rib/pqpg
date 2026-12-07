package packet

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/gh4rib/pqpg/internal/crypto"
)

// spoolRecord is the plaintext size of one encrypted spool record.
const spoolRecord = 64 * 1024

// spool holds data that may not be released yet (decrypted output whose
// signature or last chunk has not been checked) in a temporary file.
//
// Everything written to the file is encrypted with AES-256-GCM under a random
// key that exists only in this process's memory, so no plaintext reaches the
// disk and the file is useless once the process exits. Records are numbered
// by their nonce and the reader checks their count, so a record that was
// removed, reordered or changed on disk is an error.
type spool struct {
	f       *os.File
	name    string
	aead    cipher.AEAD
	buf     []byte
	records uint64
	reading bool
}

func newSpool() (*spool, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	crypto.Wipe(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	f, err := os.CreateTemp("", "pqpg-spool-*")
	if err != nil {
		return nil, fmt.Errorf("failed to allocate buffer file: %w", err)
	}
	s := &spool{f: f, name: f.Name(), aead: aead, buf: make([]byte, 0, spoolRecord)}
	// Where the OS allows it, unlink the file now so it disappears even if
	// PQPG is killed. Elsewhere Close removes it.
	if os.Remove(s.name) == nil {
		s.name = ""
	}
	return s, nil
}

func (s *spool) nonce(i uint64) []byte {
	n := make([]byte, s.aead.NonceSize())
	binary.BigEndian.PutUint64(n[len(n)-8:], i)
	return n
}

// Write buffers p, encrypting and writing out every full record.
func (s *spool) Write(p []byte) (int, error) {
	if s.reading {
		return 0, errors.New("spool: write after read")
	}
	written := 0
	for len(p) > 0 {
		n := copy(s.buf[len(s.buf):cap(s.buf)], p)
		s.buf = s.buf[:len(s.buf)+n]
		p = p[n:]
		written += n
		if len(s.buf) == cap(s.buf) {
			if err := s.flush(); err != nil {
				return written, err
			}
		}
	}
	return written, nil
}

func (s *spool) flush() error {
	ct := s.aead.Seal(nil, s.nonce(s.records), s.buf, nil)
	crypto.Wipe(s.buf)
	s.buf = s.buf[:0]
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(ct))) // #nosec G115 -- at most spoolRecord + 16
	if _, err := s.f.Write(hdr[:]); err != nil {
		return err
	}
	if _, err := s.f.Write(ct); err != nil {
		return err
	}
	s.records++
	return nil
}

// Reader ends writing and returns a reader of everything written. It may be
// called once.
func (s *spool) Reader() (io.Reader, error) {
	if s.reading {
		return nil, errors.New("spool: Reader called twice")
	}
	if len(s.buf) > 0 {
		if err := s.flush(); err != nil {
			return nil, err
		}
	}
	s.reading = true
	if _, err := s.f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	return &spoolReader{s: s}, nil
}

// Close deletes the file and drops the key.
func (s *spool) Close() error {
	crypto.Wipe(s.buf[:cap(s.buf)])
	err := s.f.Close()
	if s.name != "" {
		if rerr := os.Remove(s.name); err == nil {
			err = rerr
		}
	}
	s.aead = nil
	return err
}

type spoolReader struct {
	s       *spool
	next    uint64
	plain   []byte
	pending []byte
}

func (r *spoolReader) Read(p []byte) (int, error) {
	for len(r.pending) == 0 {
		crypto.Wipe(r.plain)
		r.plain = nil
		if r.next == r.s.records {
			return 0, io.EOF
		}
		var hdr [4]byte
		if _, err := io.ReadFull(r.s.f, hdr[:]); err != nil {
			return 0, fmt.Errorf("buffer file damaged: %w", err)
		}
		n := binary.BigEndian.Uint32(hdr[:])
		if int64(n) > int64(spoolRecord+r.s.aead.Overhead()) {
			return 0, errors.New("buffer file damaged: record too long")
		}
		ct := make([]byte, n)
		if _, err := io.ReadFull(r.s.f, ct); err != nil {
			return 0, fmt.Errorf("buffer file damaged: %w", err)
		}
		pt, err := r.s.aead.Open(ct[:0], r.s.nonce(r.next), ct, nil)
		if err != nil {
			return 0, errors.New("buffer file damaged: record failed authentication")
		}
		r.next++
		r.plain, r.pending = pt, pt
	}
	n := copy(p, r.pending)
	r.pending = r.pending[n:]
	return n, nil
}

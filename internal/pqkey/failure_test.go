package pqkey

import (
	"errors"
	"io"
	"testing"

	"github.com/gh4rib/pqpg/internal/crypto"
)

// shortWriter fails once n octets were written.
type shortWriter struct{ n int }

var errFull = errors.New("disk full")

func (w *shortWriter) Write(p []byte) (int, error) {
	if len(p) > w.n {
		n := w.n
		w.n = 0
		return n, errFull
	}
	w.n -= len(p)
	return len(p), nil
}

// countWriter counts octets.
type countWriter struct{ n int }

func (w *countWriter) Write(p []byte) (int, error) { w.n += len(p); return len(p), nil }

// writeAll writes data to what start returns and closes it.
func writeAll(w io.Writer, data []byte, start func(io.Writer) (io.WriteCloser, error)) error {
	m, err := start(w)
	if err != nil {
		return err
	}
	if _, err := m.Write(data); err != nil {
		_ = m.Close()
		return err
	}
	return m.Close()
}

// TestFullDisk: wherever the output fills up, sealing a message or a vault
// is an error.
func TestFullDisk(t *testing.T) {
	alice := newParty(t, "ML-DSA-65", "ML-KEM-768")
	data := randomBytes(t, 200<<10)
	for _, armored := range []bool{false, true} {
		for _, comp := range []string{"None", "Zstd", "Gzip"} {
			for name, start := range map[string]func(io.Writer) (io.WriteCloser, error){
				"message": func(w io.Writer) (io.WriteCloser, error) {
					return Encrypt(w, EncryptParams{
						Recipients: []*Key{alice.key}, AEAD: aeadID(t, "AES-256-GCM"), Compression: compID(t, comp),
						Signer: alice.key.Primary, Sign: alice.sign, Created: tMsg, Armor: armored,
					})
				},
				"vault": func(w io.Writer) (io.WriteCloser, error) {
					return SealVault(w, alice.key.Primary.Fingerprint(), alice.secret, aeadID(t, "AES-256-GCM"), compID(t, comp), armored)
				},
			} {
				var total countWriter
				if err := writeAll(&total, data, start); err != nil {
					t.Fatal(err)
				}
				for _, n := range []int{0, 1, 100, 2000, total.n / 2, total.n * 9 / 10, total.n - 8000} {
					if err := writeAll(&shortWriter{n: n}, data, start); !errors.Is(err, errFull) {
						t.Errorf("%s (%s, armor %v): full after %d of %d octets: %v", name, comp, armored, n, total.n, err)
					}
				}
			}
		}
	}
}

// TestWriterMisuse: a closed writer takes nothing more, and a signer that
// fails makes no message.
func TestWriterMisuse(t *testing.T) {
	alice := newParty(t, "ML-DSA-65", "ML-KEM-768")
	params := EncryptParams{
		Recipients: []*Key{alice.key}, AEAD: aeadID(t, "AES-256-GCM"), Compression: compID(t, "None"),
		Signer: alice.key.Primary, Sign: alice.sign, Created: tMsg,
	}
	closed := func(name string, w io.WriteCloser, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte("x")); err == nil {
			t.Errorf("%s: wrote after Close", name)
		}
		if err := w.Close(); err == nil {
			t.Errorf("%s: closed twice", name)
		}
	}
	m, err := Encrypt(io.Discard, params)
	closed("message", m, err)
	v, err := SealVault(io.Discard, alice.key.Primary.Fingerprint(), alice.secret, params.AEAD, params.Compression, false)
	closed("vault", v, err)

	boom := errors.New("no")
	bad := params
	bad.Sign = func([]byte) ([]byte, error) { return nil, boom }
	if err := writeAll(io.Discard, nil, func(w io.Writer) (io.WriteCloser, error) { return Encrypt(w, bad) }); !errors.Is(err, boom) {
		t.Errorf("failing signer: %v", err)
	}
	for name, change := range map[string]func(*EncryptParams){
		"no recipients":       func(p *EncryptParams) { p.Recipients = nil },
		"unknown AEAD":        func(p *EncryptParams) { p.AEAD = 250 },
		"retired AEAD":        func(p *EncryptParams) { a, _ := crypto.AEADByName("AES-256-GCM-SIV"); p.AEAD = a.ID },
		"unknown compression": func(p *EncryptParams) { p.Compression = 250 },
		"dated before key":    func(p *EncryptParams) { p.Created = t0.AddDate(-1, 0, 0) },
	} {
		p := params
		change(&p)
		if err := writeAll(io.Discard, nil, func(w io.Writer) (io.WriteCloser, error) { return Encrypt(w, p) }); err == nil {
			t.Errorf("%s: sealed", name)
		}
	}
	if err := writeAll(io.Discard, nil, func(w io.Writer) (io.WriteCloser, error) {
		return SealVault(w, alice.key.Primary.Fingerprint(), alice.secret, 250, params.Compression, false)
	}); err == nil {
		t.Error("vault sealed with an unknown AEAD")
	}
}

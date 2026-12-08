package app

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gh4rib/pqpg/internal/identity"
	"github.com/gh4rib/pqpg/internal/packet"
)

// Compression codecs for envelopes and vaults.
const (
	CompressNone = "None"
	CompressZstd = "Zstd"
	CompressGzip = "Gzip"
)

// ErrStatefulSender is returned when an LMS or XMSS identity tries to sign
// an envelope or vault: stateful keys only make stateful detached
// signatures, which keep their one-time index safe.
var ErrStatefulSender = errors.New("stateful (LMS/XMSS) identities cannot sign envelopes; use the stateful signing menu")

// Send encrypts the file inputPath to recipient and signs it, writing
// stateless_<name>.asc in the current directory. It returns the output's
// name.
func (s *Session) Send(recipient *identity.Profile, inputPath, compression string) (string, error) {
	if s.Stateful() {
		return "", ErrStatefulSender
	}
	in, err := os.Open(inputPath) // #nosec G304 -- a file the user chose to send
	if err != nil {
		return "", err
	}
	defer in.Close()
	return writeOutput("stateless_"+filepath.Base(inputPath)+".asc", func(w io.Writer) error {
		return packet.StatelessSeal(in, w, s.Keyring, recipient, compression)
	})
}

// Received describes an opened envelope.
type Received struct {
	Output string // the decrypted file
}

// ReceivedName is the output name for an envelope file:
// inbox_stateless_<name> with ".asc" and "stateless_" removed.
func ReceivedName(envelopePath string) string {
	name := strings.TrimPrefix(strings.TrimSuffix(filepath.Base(envelopePath), ".asc"), "stateless_")
	if name == "" {
		name = fmt.Sprintf("payload_%s.bin", time.Now().Format("150405"))
	}
	return "inbox_stateless_" + name
}

// Receive verifies and decrypts an envelope from sender. Nothing is written
// unless the signature verifies, and a replayed envelope is refused. On
// success the replay cache is saved to the private folder; if that fails the
// output is kept and a *StateNotSavedError is returned with the result.
func (s *Session) Receive(sender *identity.Profile, envelopePath string) (Received, error) {
	in, err := os.Open(envelopePath) // #nosec G304 -- a file the user chose to open
	if err != nil {
		return Received{}, err
	}
	defer in.Close()
	store, err := s.openStore()
	if err != nil {
		return Received{}, err
	}
	out, err := writeOutput(ReceivedName(envelopePath), func(w io.Writer) error {
		return packet.StatelessOpen(in, w, store, s.Keyring, sender)
	})
	if cerr := store.Close(); err == nil && cerr != nil {
		err = errors.Join(cerr, removeLeftover(out))
	}
	if err != nil {
		return Received{}, err
	}
	r := Received{Output: out}
	if err := s.commit(); err != nil {
		return r, &StateNotSavedError{Err: err}
	}
	return r, nil
}

// LockVault encrypts the file inputPath to the identity itself, writing
// inputPath + ".pq_vault". It returns the output's name.
func (s *Session) LockVault(inputPath, compression string) (string, error) {
	in, err := os.Open(inputPath) // #nosec G304 -- a file the user chose to lock
	if err != nil {
		return "", err
	}
	defer in.Close()
	return writeOutput(inputPath+".pq_vault", func(w io.Writer) error {
		return packet.VaultSeal(in, w, s.Keyring, compression)
	})
}

// UnlockVault verifies and decrypts a personal vault, writing it without
// its ".pq_vault" extension. Nothing is written unless it verifies.
func (s *Session) UnlockVault(vaultPath string) (string, error) {
	in, err := os.Open(vaultPath) // #nosec G304 -- a file the user chose to open
	if err != nil {
		return "", err
	}
	defer in.Close()
	return writeOutput(strings.TrimSuffix(vaultPath, ".pq_vault"), func(w io.Writer) error {
		return packet.VaultOpen(in, w, s.Keyring)
	})
}

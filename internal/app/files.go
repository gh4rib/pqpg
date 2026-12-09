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

// Compression codecs for messages and vaults.
const (
	CompressNone = "None"
	CompressZstd = "Zstd"
	CompressGzip = "Gzip"
)

// ErrStatefulSender is returned when an LMS or XMSS identity tries to sign
// a message: stateful keys only make stateful detached signatures, which
// keep their one-time index safe.
var ErrStatefulSender = packet.ErrStatefulSigner

// Send encrypts the file inputPath to the recipients and signs it, writing
// stateless_<name>.asc (a PQPG MESSAGE) in the current directory. It returns
// the output's name.
func (s *Session) Send(recipients []*identity.Profile, inputPath, compression string) (string, error) {
	if s.Stateful() {
		return "", ErrStatefulSender
	}
	in, err := os.Open(inputPath) // #nosec G304 -- a file the user chose to send
	if err != nil {
		return "", err
	}
	defer in.Close()
	return writeOutput("stateless_"+filepath.Base(inputPath)+".asc", func(w io.Writer) error {
		return packet.Seal(in, w, s.Keyring, recipients, compression)
	})
}

// Received describes an opened message.
type Received struct {
	Output string            // the decrypted file
	Signer *identity.Profile // who signed it: a contact, or this identity
	At     time.Time         // when it was signed
}

// ReceivedName is the output name for a message file:
// inbox_stateless_<name> with ".asc" and "stateless_" removed.
func ReceivedName(envelopePath string) string {
	name := strings.TrimPrefix(strings.TrimSuffix(filepath.Base(envelopePath), ".asc"), "stateless_")
	if name == "" {
		name = fmt.Sprintf("payload_%s.bin", time.Now().Format("150405"))
	}
	return "inbox_stateless_" + name
}

// Receive verifies and decrypts a message. Its signer must be in the
// address book (or be this identity). Nothing is written unless the
// signature verifies, and a replayed message is refused. On success the
// replay cache is saved to the private folder; if that fails the output is
// kept and a *StateNotSavedError is returned with the result.
func (s *Session) Receive(envelopePath string) (Received, error) {
	in, err := os.Open(envelopePath) // #nosec G304 -- a file the user chose to open
	if err != nil {
		return Received{}, err
	}
	defer in.Close()
	store, err := s.openStore()
	if err != nil {
		return Received{}, err
	}
	var opened *packet.Opened
	out, err := writeOutput(ReceivedName(envelopePath), func(w io.Writer) error {
		contacts, err := store.ListContacts()
		var hidden *identity.InvalidContactsError
		if err != nil && !errors.As(err, &hidden) {
			return err
		}
		senders := make([]*identity.Profile, len(contacts))
		for i := range contacts {
			senders[i] = &contacts[i]
		}
		opened, err = packet.Open(in, w, store, s.Keyring, senders)
		return err
	})
	if cerr := store.Close(); err == nil && cerr != nil {
		err = errors.Join(cerr, removeLeftover(out))
	}
	if err != nil {
		return Received{}, err
	}
	r := Received{Output: out, Signer: opened.Signer, At: opened.At}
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

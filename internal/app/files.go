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

// Send encrypts inputPath, a file or a folder (as a .tar.gz), to the recipients and signs it, writing
// stateless_<name>.asc (a PQPG MESSAGE) in the current directory. It returns
// the output's name.
func (s *Session) Send(recipients []*identity.Profile, inputPath, compression string) (string, error) {
	if s.Stateful() {
		return "", ErrStatefulSender
	}
	in, name, err := openInput(inputPath)
	if err != nil {
		return "", err
	}
	defer in.Close()
	return writeOutput("stateless_"+filepath.Base(name)+".asc", func(w io.Writer) error {
		if err := in.start(w); err != nil {
			return err
		}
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
	var r Received
	err = s.updateStore(func(store *identity.SessionStore) error {
		out, err := writeOutput(ReceivedName(envelopePath), func(w io.Writer) (err error) {
			r, err = s.open(in, w, store)
			return err
		})
		r.Output = out
		return err
	})
	return s.received(r, err)
}

// open verifies and decrypts a message from in to w, adding it to store's
// replay cache. Its signer must be in the address book or be this identity.
func (s *Session) open(in io.Reader, w io.Writer, store *identity.SessionStore) (Received, error) {
	contacts, err := store.ListContacts()
	var hidden *identity.InvalidContactsError
	if err != nil && !errors.As(err, &hidden) {
		return Received{}, err
	}
	senders := make([]*identity.Profile, len(contacts))
	for i := range contacts {
		senders[i] = &contacts[i]
	}
	opened, err := packet.Open(in, w, store, s.Keyring, senders)
	if err != nil {
		return Received{}, err
	}
	return Received{Signer: opened.Signer, At: opened.At}, nil
}

// received is the result of a receiving operation that ended with err: the
// output file is kept if only the replay cache could not be saved, and
// removed after any other error.
func (s *Session) received(r Received, err error) (Received, error) {
	var notSaved *StateNotSavedError
	if err != nil && !errors.As(err, &notSaved) {
		if r.Output != "" {
			err = errors.Join(err, removeLeftover(r.Output))
		}
		return Received{}, err
	}
	return r, err
}

// LockVault encrypts inputPath to the identity itself, writing inputPath +
// ".pq_vault", or ".tar.gz.pq_vault" if it is a folder. It returns the output's name.
func (s *Session) LockVault(inputPath, compression string) (string, error) {
	in, name, err := openInput(inputPath)
	if err != nil {
		return "", err
	}
	defer in.Close()
	return writeOutput(name+".pq_vault", func(w io.Writer) error {
		if err := in.start(w); err != nil {
			return err
		}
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

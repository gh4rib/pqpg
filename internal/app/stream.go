package app

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"

	"github.com/gh4rib/pqpg/internal/identity"
	"github.com/gh4rib/pqpg/internal/packet"
)

// Stream versions of the file operations, for the command-line front end:
// they read from and write to any reader and writer (files, pipes,
// stdin/stdout). Outputs that are only released after verification keep
// that property: Decrypt and UnlockVaultStream write nothing to out unless
// the input verified.

// EncryptStream encrypts in to the recipients and signs it (message v4).
func (s *Session) EncryptStream(recipients []*identity.Profile, in io.Reader, out io.Writer, compression string) error {
	if s.Stateful() {
		return ErrStatefulSender
	}
	return packet.Seal(in, out, s.Keyring, recipients, compression)
}

// DecryptStream verifies and decrypts a message from in to out. The signer
// must be in the address book or be this identity. The replay cache is
// saved to the private folder on success; if that fails the output has
// been written and a *StateNotSavedError is returned with the result.
func (s *Session) DecryptStream(in io.Reader, out io.Writer) (Received, error) {
	store, err := s.openStore()
	if err != nil {
		return Received{}, err
	}
	contacts, err := store.ListContacts()
	var hidden *identity.InvalidContactsError
	if err != nil && !errors.As(err, &hidden) {
		_ = store.Close() // the listing error is the one to report
		return Received{}, err
	}
	senders := make([]*identity.Profile, len(contacts))
	for i := range contacts {
		senders[i] = &contacts[i]
	}
	opened, err := packet.Open(in, out, store, s.Keyring, senders)
	if cerr := store.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return Received{}, err
	}
	r := Received{Signer: opened.Signer, At: opened.At}
	if err := s.commit(); err != nil {
		return r, &StateNotSavedError{Err: err}
	}
	return r, nil
}

// LockVaultStream encrypts in for this identity alone (vault v4).
func (s *Session) LockVaultStream(in io.Reader, out io.Writer, compression string) error {
	return packet.VaultSeal(in, out, s.Keyring, compression)
}

// UnlockVaultStream decrypts a vault of this identity; out receives nothing
// unless the whole vault authenticated.
func (s *Session) UnlockVaultStream(in io.Reader, out io.Writer) error {
	return packet.VaultOpen(in, out, s.Keyring)
}

// SignStream makes a detached signature v3 over in with a stateless key and
// returns it armored.
func (s *Session) SignStream(in io.Reader) (string, error) {
	if s.Stateful() {
		return "", errors.New("stateful (LMS/XMSS) keys sign through SignStatefulStream")
	}
	return packet.SignDetached(in, s.Keyring)
}

// SignStatefulStream signs in with the LMS or XMSS identity in privDir,
// reserving the one-time key before the signature exists (see
// SignStateful).
func SignStatefulStream(privDir string, passphrase []byte, in io.Reader, acceptMissingCanary bool) (string, error) {
	stateDir, err := StateDir()
	if err != nil {
		return "", err
	}
	opts := packet.StatefulSignOptions{StateDir: stateDir, AcceptMissingCanary: acceptMissingCanary}
	return packet.SignStatefulDetached(in, privDir, string(passphrase), opts)
}

// VerifyStream checks the armored detached signature sig over in against
// the signer's profile.
func VerifyStream(prof *identity.Profile, in io.Reader, sig []byte) (packet.DetachedInfo, error) {
	return packet.VerifyDetached(in, sig, prof)
}

// ReadSignatureFile reads a detached signature file (at most a few MiB).
func ReadSignatureFile(path string) ([]byte, error) { return readSmall(path, maxSignatureFile) }

// WriteNewFile creates path, which must not exist, runs write on it and
// closes it. Unlike CreateOutputFile it never picks another name: scripts
// get the file they asked for or an error. On any error the file is
// removed.
func WriteNewFile(path string, write func(io.Writer) error) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- output path chosen by the user
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("%s already exists; PQPG never overwrites files", path)
		}
		return err
	}
	err = write(f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return errors.Join(err, removeLeftover(path))
	}
	return nil
}

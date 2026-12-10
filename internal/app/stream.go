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
	var r Received
	err := s.updateStore(func(store *identity.SessionStore) (err error) {
		r, err = s.open(in, out, store)
		return err
	})
	return s.received(r, err)
}

// DecryptFile is DecryptStream into the new file path (see WriteNewFile).
// The file is complete before the message enters the saved replay cache, so
// an interrupted run never leaves a message that can no longer be opened.
func (s *Session) DecryptFile(in io.Reader, path string) (Received, error) {
	var r Received
	err := s.updateStore(func(store *identity.SessionStore) error {
		err := WriteNewFile(path, func(w io.Writer) (err error) {
			r, err = s.open(in, w, store)
			return err
		})
		if err == nil {
			r.Output = path
		}
		return err
	})
	return s.received(r, err)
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

// HideInCarrierFile hides payloadPath in carrierPath, writing the new file
// out (see WriteNewFile) as format: "png" or "bmp" for an image carrier,
// "wav" or "aiff" for audio.
func HideInCarrierFile(payloadPath, carrierPath, format, out string) error {
	if err := checkCarrierFormat(carrierPath, format); err != nil {
		return err
	}
	payload, err := os.Open(payloadPath) // #nosec G304 -- a file the user chose to hide
	if err != nil {
		return err
	}
	defer payload.Close()
	return WriteNewFile(out, func(io.Writer) error { return embed(payload, carrierPath, out, format) })
}

// ExtractStream recovers the payload hidden in carrierPath to w.
func ExtractStream(carrierPath string, w io.Writer) error {
	if IsAudioCarrier(carrierPath) {
		return packet.ExtractFromAudio(carrierPath, w)
	}
	return packet.ExtractFromImage(carrierPath, w)
}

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
	defer trackOutput(path)()
	err = write(f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return errors.Join(err, removeLeftover(path))
	}
	return nil
}

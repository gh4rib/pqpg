package app

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/gh4rib/pqpg/internal/identity"
	"github.com/gh4rib/pqpg/internal/packet"
)

// SignDetached signs the file at path with hash, writing path + ".pqc_sig".
// It returns the signature file's name.
func (s *Session) SignDetached(path, hash string) (string, error) {
	in, err := os.Open(path) // #nosec G304 -- a file the user chose to sign
	if err != nil {
		return "", err
	}
	defer in.Close()
	sig, err := packet.SignCleartextStream(in, s.Keyring, hash)
	if err != nil {
		return "", err
	}
	return writeOutput(path+".pqc_sig", func(w io.Writer) error {
		_, err := io.WriteString(w, sig)
		return err
	})
}

// LoadProfile loads the profile in a public or private folder and checks
// its fingerprint.
func LoadProfile(dir string) (*identity.Profile, error) { return identity.LoadProfile(dir) }

// VerifyDetached checks the detached signature in sigPath over the file at
// path against the signer's profile.
func VerifyDetached(prof *identity.Profile, path, sigPath string) error {
	return verifyFile(path, sigPath, func(in io.Reader, sig string) error {
		return packet.VerifyCleartextStream(in, sig, prof)
	})
}

func verifyFile(path, sigPath string, verify func(io.Reader, string) error) error {
	in, err := os.Open(path) // #nosec G304 -- a file the user chose to verify
	if err != nil {
		return err
	}
	defer in.Close()
	sig, err := readSmall(sigPath, maxSignatureFile)
	if err != nil {
		return fmt.Errorf("read the signature: %w", err)
	}
	return verify(in, string(sig))
}

// maxSignatureFile bounds signature files read into memory. The largest
// signatures (XMSS^MT, SLH-DSA-256f) are tens of KiB before armoring.
const maxSignatureFile = 4 << 20

// readSmall reads a file of at most limit bytes.
func readSmall(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- a file the user chose
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return b, nil
}

// StatefulScheme returns "LMS" or "XMSS" for a stateful profile, or "".
func StatefulScheme(p *identity.Profile) string {
	switch {
	case strings.HasPrefix(p.DSASuite, "LMS"):
		return "LMS"
	case strings.HasPrefix(p.DSASuite, "XMSS"):
		return "XMSS"
	}
	return ""
}

// ErrNotStateful is returned when a stateful operation gets a profile
// that signs with a stateless scheme.
var ErrNotStateful = errors.New("the identity does not use a stateful hash-based signature scheme (LMS or XMSS)")

// StatefulSigned is the result of SignStateful.
type StatefulSigned struct {
	Scheme string // "LMS" or "XMSS"
	Output string // the signature file, or "" if writing it failed
	// Signature is the armored signature. If writing it failed, this is the
	// only copy: its one-time key is already used up.
	Signature string
}

// StateDir is where the second anti-rollback canary of stateful keys lives
// (identity.DefaultStateDir).
func StateDir() (string, error) { return identity.DefaultStateDir() }

// SignStateful signs the file at path with the LMS or XMSS identity in
// privDir, reserving the one-time key first: the advanced key and the
// anti-rollback canaries (key folder and StateDir) are saved before the
// signature exists (packet.SignStatefulDetached). It then writes path +
// ".lms_sig" or ".xmss_sig". If only that write fails, the result carries
// the signature and a *SignatureNotSavedError is returned.
//
// A key that has signed before but has no canary fails with
// identity.ErrCanaryMissing; acceptMissingCanary signs anyway, taking the
// key's counter as the baseline. Set it only after the user confirms the
// key folder is the newest copy.
func SignStateful(privDir string, passphrase []byte, path string, acceptMissingCanary bool) (StatefulSigned, error) {
	prof, err := identity.LoadProfile(privDir)
	if err != nil {
		return StatefulSigned{}, fmt.Errorf("load your profile: %w", err)
	}
	scheme := StatefulScheme(prof)
	if scheme == "" {
		return StatefulSigned{}, ErrNotStateful
	}
	in, err := os.Open(path) // #nosec G304 -- a file the user chose to sign
	if err != nil {
		return StatefulSigned{}, fmt.Errorf("open the file to sign: %w", err)
	}
	defer in.Close()
	stateDir, err := StateDir()
	if err != nil {
		return StatefulSigned{}, err
	}
	opts := packet.StatefulSignOptions{StateDir: stateDir, AcceptMissingCanary: acceptMissingCanary}
	sig, err := packet.SignStatefulDetached(in, privDir, string(passphrase), opts)
	if err != nil {
		return StatefulSigned{}, err
	}
	res := StatefulSigned{Scheme: scheme, Signature: sig}
	res.Output, err = writeOutput(path+"."+strings.ToLower(scheme)+"_sig", func(w io.Writer) error {
		_, err := io.WriteString(w, sig)
		return err
	})
	if err != nil {
		return res, &SignatureNotSavedError{Err: err}
	}
	return res, nil
}

// SignatureNotSavedError means a stateful signature was made, and its
// one-time key used up, but the signature file could not be written.
type SignatureNotSavedError struct{ Err error }

func (e *SignatureNotSavedError) Error() string {
	return "the key state is saved, but the signature file could not be written: " + e.Err.Error()
}
func (e *SignatureNotSavedError) Unwrap() error { return e.Err }

// VerifyStateful checks a stateful detached signature over the file at
// path against the signer's LMS or XMSS profile.
func VerifyStateful(prof *identity.Profile, path, sigPath string) error {
	if StatefulScheme(prof) == "" {
		return ErrNotStateful
	}
	return verifyFile(path, sigPath, func(in io.Reader, sig string) error {
		return packet.VerifyStatefulCleartextStream(in, sig, prof)
	})
}

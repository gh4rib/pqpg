package app

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/gh4rib/pqpg/internal/crypto"
	openpgp_pqc "github.com/gh4rib/pqpg/internal/openpgp-pqc"
)

// Operations of the OpenPGP engine (RFC 9580 + RFC 9980). Keys are armored
// files; the engine refuses any key that is not post-quantum.

// maxKeyFile limits key files read into memory. The largest RFC 9980 keys
// (SLH-DSA-SHAKE-256s) are about 150 KiB armored.
const maxKeyFile = 4 << 20

// ReadKeyFile reads an armored key file of at most 4 MiB.
func ReadKeyFile(path string) ([]byte, error) {
	b, err := readSmall(path, maxKeyFile)
	if err != nil {
		return nil, fmt.Errorf("read key file: %w", err)
	}
	return b, nil
}

// PGPKeyInfo returns the fingerprint and algorithms of an armored public
// key, so the user can compare the fingerprint with one obtained in person.
// It fails for a key that is not post-quantum.
func PGPKeyInfo(pub []byte) (fingerprint, algorithms string, err error) {
	key, err := openpgp_pqc.PublicKey(pub)
	if err != nil {
		return "", "", err
	}
	return key.GetFingerprint(), openpgp_pqc.Algorithms(key), nil
}

// PGPKeyDir returns the folder name for a new OpenPGP key pair: only
// letters, digits, '-', '_' and '.' are kept from name (spaces become '_'),
// so the folder is always created in the current directory.
func PGPKeyDir(name string) string {
	safe := strings.Map(func(r rune) rune {
		switch {
		case unicode.IsLetter(r), unicode.IsDigit(r), r == '-', r == '_', r == '.':
			return r
		case r == ' ':
			return '_'
		}
		return -1
	}, strings.TrimSpace(name))
	safe = strings.TrimLeft(safe, ".")
	if safe == "" {
		safe = "openpgp"
	}
	return safe + "_openpgp_keys"
}

// CheckNewKeyDir returns ErrIdentityExists if dir exists.
func CheckNewKeyDir(dir string) error {
	if _, err := os.Lstat(dir); err == nil {
		return fmt.Errorf("%s: %w", dir, ErrIdentityExists)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// PGPKeyPair is a generated OpenPGP key pair on disk.
type PGPKeyPair struct {
	PublicPath, PrivatePath string
	Fingerprint, Algorithms string
}

// GeneratePGPKey generates a post-quantum OpenPGP v6 key (ML-DSA-65+Ed25519
// with ML-KEM-768+X25519, or ML-DSA-87+Ed448 with ML-KEM-1024+X448 when
// high is set) and saves it in the new folder PGPKeyDir(name). Nothing is
// overwritten; on error nothing is left behind.
func GeneratePGPKey(engine *openpgp_pqc.OpenPGPEngine, name, email string, passphrase []byte, high bool) (PGPKeyPair, error) {
	dir := PGPKeyDir(name)
	if err := CheckNewKeyDir(dir); err != nil {
		return PGPKeyPair{}, err
	}
	gen, err := engine.GenerateKey(openpgp_pqc.KeyOptions{Name: name, Email: email, Passphrase: passphrase, HighSecurity: high})
	if err != nil {
		return PGPKeyPair{}, fmt.Errorf("key generation: %w", err)
	}
	pub, priv := gen.Public, gen.Private
	defer crypto.Wipe(priv)

	if err := os.Mkdir(dir, 0700); err != nil {
		return PGPKeyPair{}, err
	}
	kp := PGPKeyPair{PublicPath: filepath.Join(dir, "public_key.asc"), PrivatePath: filepath.Join(dir, "private_key.asc")}
	if err := writeNewFile(kp.PrivatePath, priv, 0600); err != nil {
		return PGPKeyPair{}, errors.Join(fmt.Errorf("save the private key: %w", err), removeLeftover(dir))
	}
	if err := writeNewFile(kp.PublicPath, pub, 0644); err != nil {
		return PGPKeyPair{}, errors.Join(fmt.Errorf("save the public key: %w", err), removeLeftover(kp.PrivatePath), removeLeftover(dir))
	}
	kp.Fingerprint, kp.Algorithms, _ = PGPKeyInfo(pub)
	return kp, nil
}

// PGPEncrypt encrypts the file at path to recipientPub and signs it with
// myPriv, writing path + ".pgp". It returns the output's name.
func PGPEncrypt(engine *openpgp_pqc.OpenPGPEngine, path string, recipientPub, myPriv, passphrase []byte) (string, error) {
	in, err := os.Open(path) // #nosec G304 -- a file the user chose to encrypt
	if err != nil {
		return "", err
	}
	defer in.Close()
	return writeOutput(path+".pgp", func(w io.Writer) error {
		return engine.EncryptAndSign(in, w, recipientPub, myPriv, passphrase)
	})
}

// PGPDecryptedName returns the output name for a decrypted file: the
// input's base name without its .pgp, .gpg or .asc extension, prefixed
// "decrypted_".
func PGPDecryptedName(path string) string {
	base := filepath.Base(path)
	for _, ext := range []string{".pgp", ".gpg", ".asc"} {
		if trimmed := strings.TrimSuffix(base, ext); trimmed != base && trimmed != "" {
			base = trimmed
			break
		}
	}
	return "decrypted_" + base
}

// PGPDecrypt decrypts the file at path with myPriv and verifies its
// signature against senderPub. Nothing is written unless it verifies.
func PGPDecrypt(engine *openpgp_pqc.OpenPGPEngine, path string, myPriv, passphrase, senderPub []byte) (string, error) {
	in, err := os.Open(path) // #nosec G304 -- a file the user chose to decrypt
	if err != nil {
		return "", err
	}
	defer in.Close()
	return writeOutput(PGPDecryptedName(path), func(w io.Writer) error {
		return engine.DecryptAndVerify(in, w, myPriv, passphrase, senderPub)
	})
}

// PGPSignDetached signs the file at path with myPriv, writing path + ".sig".
func PGPSignDetached(engine *openpgp_pqc.OpenPGPEngine, path string, myPriv, passphrase []byte) (string, error) {
	in, err := os.Open(path) // #nosec G304 -- a file the user chose to sign
	if err != nil {
		return "", err
	}
	defer in.Close()
	return writeOutput(path+".sig", func(w io.Writer) error {
		return engine.SignDetached(in, w, myPriv, passphrase)
	})
}

// PGPVerifyDetached checks the detached signature in sigPath over the file
// at path against senderPub.
func PGPVerifyDetached(engine *openpgp_pqc.OpenPGPEngine, path, sigPath string, senderPub []byte) error {
	data, err := os.Open(path) // #nosec G304 -- a file the user chose to verify
	if err != nil {
		return err
	}
	defer data.Close()
	sig, err := os.Open(sigPath) // #nosec G304 -- a signature the user chose
	if err != nil {
		return fmt.Errorf("open the signature: %w", err)
	}
	defer sig.Close()
	return engine.VerifyDetached(data, sig, senderPub)
}

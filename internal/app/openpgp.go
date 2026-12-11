package app

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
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

// The files of an OpenPGP key folder made by GeneratePGPKey.
const (
	PGPPublicFile     = "public_key.asc"
	PGPPrivateFile    = "private_key.asc"
	PGPRevocationFile = "revocation.asc"
)

// NewPGPKey describes an OpenPGP key to generate.
type NewPGPKey struct {
	Name, Email string
	Passphrase  []byte
	// High selects ML-DSA-87+Ed448 with ML-KEM-1024+X448 instead of
	// ML-DSA-65+Ed25519 with ML-KEM-768+X25519.
	High bool
	// Lifetime is how long the key is valid; 0 means it never expires.
	Lifetime time.Duration
}

// PGPKeyPair is a generated OpenPGP key pair on disk.
type PGPKeyPair struct {
	Dir                                     string
	PublicPath, PrivatePath, RevocationPath string
	Info                                    openpgp_pqc.KeyInfo
}

// GeneratePGPKey generates a post-quantum OpenPGP v6 key and saves it in
// the new folder PGPKeyDir(name): the public key, the private key
// (protected by the passphrase, 0600) and its revocation certificate
// (0600: whoever holds it can revoke the key). Nothing is overwritten; on
// error nothing is left behind.
func GeneratePGPKey(engine *openpgp_pqc.OpenPGPEngine, req NewPGPKey) (PGPKeyPair, error) {
	dir := PGPKeyDir(req.Name)
	if err := CheckNewKeyDir(dir); err != nil {
		return PGPKeyPair{}, err
	}
	gen, err := engine.GenerateKey(openpgp_pqc.KeyOptions{
		Name: req.Name, Email: req.Email, Passphrase: req.Passphrase, HighSecurity: req.High, Lifetime: req.Lifetime,
	})
	if err != nil {
		return PGPKeyPair{}, fmt.Errorf("key generation: %w", err)
	}
	defer crypto.Wipe(gen.Private)
	defer crypto.Wipe(gen.Revocation)

	if err := os.Mkdir(dir, 0700); err != nil {
		return PGPKeyPair{}, err
	}
	kp := PGPKeyPair{
		Dir:            dir,
		PublicPath:     filepath.Join(dir, PGPPublicFile),
		PrivatePath:    filepath.Join(dir, PGPPrivateFile),
		RevocationPath: filepath.Join(dir, PGPRevocationFile),
	}
	var written []string
	for _, f := range []struct {
		path string
		data []byte
		perm os.FileMode
	}{{kp.PrivatePath, gen.Private, 0600}, {kp.RevocationPath, gen.Revocation, 0600}, {kp.PublicPath, gen.Public, 0644}} {
		if err := writeNewFile(f.path, f.data, f.perm); err != nil {
			errs := []error{fmt.Errorf("save %s: %w", f.path, err)}
			for _, w := range written {
				errs = append(errs, removeLeftover(w))
			}
			return PGPKeyPair{}, errors.Join(append(errs, removeLeftover(dir))...)
		}
		written = append(written, f.path)
	}
	kp.Info, err = openpgp_pqc.InspectKey(gen.Public, nil, time.Now())
	return kp, err
}

// PGPLocalKey is an OpenPGP key folder found by ListPGPKeys.
type PGPLocalKey struct {
	Dir         string
	PublicPath  string
	PrivatePath string // "" if the folder has no private key
	Info        openpgp_pqc.KeyInfo
}

// ListPGPKeys returns the *_openpgp_keys folders in dir whose public key
// is a readable post-quantum key, described as of now.
func ListPGPKeys(dir string) ([]PGPLocalKey, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var keys []PGPLocalKey
	for _, e := range entries {
		if !e.IsDir() || !strings.HasSuffix(e.Name(), "_openpgp_keys") {
			continue
		}
		k := PGPLocalKey{Dir: filepath.Join(dir, e.Name())}
		k.PublicPath = filepath.Join(k.Dir, PGPPublicFile)
		pub, err := ReadKeyFile(k.PublicPath)
		if err != nil {
			continue
		}
		if k.Info, err = openpgp_pqc.InspectKey(pub, nil, time.Now()); err != nil {
			continue
		}
		if priv := filepath.Join(k.Dir, PGPPrivateFile); fileExists(priv) {
			k.PrivatePath = priv
		}
		keys = append(keys, k)
	}
	return keys, nil
}

func fileExists(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular()
}

// PGPInspect describes the key in the file at path. Certifications on it
// are checked against the public keys of the key folders in knownDir.
func PGPInspect(path, knownDir string) (openpgp_pqc.KeyInfo, error) {
	data, err := ReadKeyFile(path)
	if err != nil {
		return openpgp_pqc.KeyInfo{}, err
	}
	var known [][]byte
	if local, err := ListPGPKeys(knownDir); err == nil {
		for _, k := range local {
			if b, err := ReadKeyFile(k.PublicPath); err == nil {
				known = append(known, b)
			}
		}
	}
	return openpgp_pqc.InspectKey(data, known, time.Now())
}

// KeyUpdate lists the key files an operation replaced and the backups of
// their previous contents.
type KeyUpdate struct {
	Updated, Backups []string
}

func (u *KeyUpdate) replace(path string, data []byte) error {
	backup, err := ReplaceKeyFile(path, data)
	if err != nil {
		return err
	}
	u.Updated = append(u.Updated, path)
	u.Backups = append(u.Backups, backup)
	return nil
}

// lockPGPFolder takes the lock of an OpenPGP key folder, as lockIdentity
// does, so that two PQPG processes changing the key cannot overwrite each
// other's changes. A folder without a private key needs none.
func lockPGPFolder(dir string) (unlock func(), err error) {
	if !fileExists(filepath.Join(dir, PGPPrivateFile)) {
		return func() {}, nil
	}
	return lockIdentity(dir)
}

// PGPRevoke revokes the key in the folder dir with its private key, for
// reason and text, and writes the revocation into the folder's public and
// private key files (each replaced atomically, the old one kept as a
// backup). Publish the updated public key so others stop using the key.
func PGPRevoke(engine *openpgp_pqc.OpenPGPEngine, dir string, passphrase []byte, reason openpgp_pqc.RevocationReason, text string) (KeyUpdate, error) {
	unlock, err := lockPGPFolder(dir)
	if err != nil {
		return KeyUpdate{}, err
	}
	defer unlock()
	priv, err := ReadKeyFile(filepath.Join(dir, PGPPrivateFile))
	if err != nil {
		return KeyUpdate{}, err
	}
	defer crypto.Wipe(priv)
	cert, err := engine.Revoke(priv, passphrase, reason, text)
	if err != nil {
		return KeyUpdate{}, err
	}
	return applyToFolder(dir, cert)
}

// PGPSetExpiry gives the key in the folder dir a new expiry: valid for
// lifetime from now, or for ever if lifetime is 0 (see
// openpgp_pqc.SetExpiry). The private and public key files are each
// replaced atomically, the old ones kept as backups. Publish the updated
// public key so others see the new expiry.
func PGPSetExpiry(engine *openpgp_pqc.OpenPGPEngine, dir string, passphrase []byte, lifetime time.Duration) (KeyUpdate, time.Time, error) {
	unlock, err := lockPGPFolder(dir)
	if err != nil {
		return KeyUpdate{}, time.Time{}, err
	}
	defer unlock()
	priv, err := ReadKeyFile(filepath.Join(dir, PGPPrivateFile))
	if err != nil {
		return KeyUpdate{}, time.Time{}, err
	}
	defer crypto.Wipe(priv)
	pubPath := filepath.Join(dir, PGPPublicFile)
	pub, err := ReadKeyFile(pubPath)
	if err != nil {
		return KeyUpdate{}, time.Time{}, err
	}
	pubInfo, err := openpgp_pqc.InspectKey(pub, nil, time.Now())
	if err != nil {
		return KeyUpdate{}, time.Time{}, fmt.Errorf("%s: %w", pubPath, err)
	}
	if pubInfo.Revoked {
		return KeyUpdate{}, time.Time{}, openpgp_pqc.ErrKeyRevoked
	}
	n, err := engine.SetExpiry(priv, passphrase, lifetime, time.Time{})
	if err != nil {
		return KeyUpdate{}, time.Time{}, err
	}
	defer crypto.Wipe(n.Private)
	if info, err := openpgp_pqc.InspectKey(n.Public, nil, time.Now()); err != nil || info.Fingerprint != pubInfo.Fingerprint {
		return KeyUpdate{}, time.Time{}, fmt.Errorf("%s and %s hold different keys", PGPPublicFile, PGPPrivateFile)
	}
	var u KeyUpdate
	if err := u.replace(filepath.Join(dir, PGPPrivateFile), n.Private); err != nil {
		return u, time.Time{}, err
	}
	return u, n.Expires, u.replace(pubPath, n.Public)
}

// applyToFolder applies a revocation certificate to the public key and,
// if present, the private key of a key folder.
func applyToFolder(dir string, cert []byte) (KeyUpdate, error) {
	var u KeyUpdate
	for _, name := range []string{PGPPublicFile, PGPPrivateFile} {
		path := filepath.Join(dir, name)
		if name == PGPPrivateFile && !fileExists(path) {
			continue
		}
		if err := applyToFile(&u, path, cert); err != nil {
			return u, err
		}
	}
	return u, nil
}

func applyToFile(u *KeyUpdate, path string, cert []byte) error {
	key, err := ReadKeyFile(path)
	if err != nil {
		return err
	}
	defer crypto.Wipe(key)
	revoked, err := openpgp_pqc.ApplyRevocation(key, cert)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	defer crypto.Wipe(revoked)
	return u.replace(path, revoked)
}

// PGPApplyRevocation applies the revocation certificate in certPath to a
// key: keyPath is a key file, or a key folder whose public and private key
// files are both updated. Only revocations made by the key itself are
// taken; files are replaced atomically and the old ones kept as backups.
func PGPApplyRevocation(keyPath, certPath string) (KeyUpdate, error) {
	cert, err := ReadKeyFile(certPath)
	if err != nil {
		return KeyUpdate{}, err
	}
	folder := filepath.Dir(keyPath)
	fi, err := os.Stat(keyPath)
	isDir := err == nil && fi.IsDir()
	if isDir {
		folder = keyPath
	}
	unlock, err := lockPGPFolder(folder)
	if err != nil {
		return KeyUpdate{}, err
	}
	defer unlock()
	if isDir {
		return applyToFolder(keyPath, cert)
	}
	var u KeyUpdate
	err = applyToFile(&u, keyPath, cert)
	return u, err
}

// PGPCertify certifies the user ID userID (all user IDs if empty) of the
// public key in targetPath with the private key in signerPrivPath, and
// replaces targetPath with the certified key, keeping a backup. targetPath
// must hold a public key: the certified key is public, and replacing a
// private key file with it would lose the private key.
func PGPCertify(engine *openpgp_pqc.OpenPGPEngine, targetPath, userID, signerPrivPath string, passphrase []byte) (KeyUpdate, error) {
	unlock, err := lockPGPFolder(filepath.Dir(targetPath))
	if err != nil {
		return KeyUpdate{}, err
	}
	defer unlock()
	target, err := ReadKeyFile(targetPath)
	if err != nil {
		return KeyUpdate{}, err
	}
	info, err := openpgp_pqc.InspectKey(target, nil, time.Now())
	if err != nil {
		return KeyUpdate{}, err
	}
	if info.Private {
		return KeyUpdate{}, fmt.Errorf("%s holds a private key: certify the public key file", targetPath)
	}
	priv, err := ReadKeyFile(signerPrivPath)
	if err != nil {
		return KeyUpdate{}, err
	}
	defer crypto.Wipe(priv)
	certified, err := engine.Certify(target, userID, priv, passphrase)
	if err != nil {
		return KeyUpdate{}, err
	}
	var u KeyUpdate
	return u, u.replace(targetPath, certified)
}

// ReplaceKeyFile replaces the existing file at path with data atomically:
// the old contents are first copied to a new backup file
// (path.<UTC time>.bak), data is written to a temporary file in the same
// folder, synced, and renamed over path, and the folder is synced. It
// returns the backup's name.
func ReplaceKeyFile(path string, data []byte) (backup string, err error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", path)
	}
	old, err := os.ReadFile(path) // #nosec G304 -- a key file the user chose
	if err != nil {
		return "", err
	}
	defer crypto.Wipe(old)
	perm := fi.Mode().Perm()

	stamp := time.Now().UTC().Format("20060102T150405Z")
	for i := 0; ; i++ {
		backup = fmt.Sprintf("%s.%s.bak", path, stamp)
		if i > 0 {
			backup = fmt.Sprintf("%s.%s-%d.bak", path, stamp, i)
		}
		err = writeNewFile(backup, old, perm)
		if !errors.Is(err, fs.ErrExist) {
			break
		}
	}
	if err != nil {
		return "", fmt.Errorf("back up %s: %w", path, err)
	}

	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp*")
	if err != nil {
		return backup, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, removeLeftover(tmp.Name()))
		}
	}()
	if err = tmp.Chmod(perm); err == nil {
		if _, err = tmp.Write(data); err == nil {
			err = tmp.Sync()
		}
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return backup, err
	}
	if err = os.Rename(tmp.Name(), path); err != nil {
		return backup, err
	}
	d, err := os.Open(dir) // #nosec G304 -- the key file's folder
	if err != nil {
		return backup, err
	}
	defer d.Close()
	return backup, d.Sync()
}

// PGPEncryptRequest describes a file to encrypt.
type PGPEncryptRequest struct {
	Path string
	// RecipientFiles are public key files.
	RecipientFiles []string
	// Password, if set, also lets anyone who knows it decrypt.
	Password []byte
	// SignerPrivPath signs the message when set; Passphrase unlocks it.
	SignerPrivPath string
	Passphrase     []byte
	// EncryptToSelf adds the signer as a recipient.
	EncryptToSelf bool
}

// PGPEncrypt encrypts the file req.Path, writing req.Path + ".pgp". It
// returns the output's name.
func PGPEncrypt(engine *openpgp_pqc.OpenPGPEngine, req PGPEncryptRequest) (string, error) {
	opts := openpgp_pqc.EncryptOptions{Password: req.Password, Passphrase: req.Passphrase, EncryptToSigner: req.EncryptToSelf}
	for _, f := range req.RecipientFiles {
		pub, err := ReadKeyFile(f)
		if err != nil {
			return "", err
		}
		opts.Recipients = append(opts.Recipients, pub)
	}
	if req.SignerPrivPath != "" {
		priv, err := ReadKeyFile(req.SignerPrivPath)
		if err != nil {
			return "", err
		}
		defer crypto.Wipe(priv)
		opts.SignerPriv = priv
	}
	in, err := os.Open(req.Path) // #nosec G304 -- a file the user chose to encrypt
	if err != nil {
		return "", err
	}
	defer in.Close()
	return writeOutput(req.Path+".pgp", func(w io.Writer) error {
		return engine.Encrypt(in, w, opts)
	})
}

// PGPDecryptRequest describes a file to decrypt.
type PGPDecryptRequest struct {
	Path string
	// PrivatePath and Passphrase decrypt with a key; Password instead
	// decrypts a password-encrypted message.
	PrivatePath string
	Passphrase  []byte
	Password    []byte
	// SenderFiles are the public keys one of which must have signed.
	SenderFiles []string
	// AllowUnsigned opens an unsigned password message (see
	// openpgp_pqc.DecryptOptions).
	AllowUnsigned bool
}

// PGPDecrypt decrypts the file req.Path and checks its signature. Nothing
// is written unless decryption and verification succeed.
func PGPDecrypt(engine *openpgp_pqc.OpenPGPEngine, req PGPDecryptRequest) (string, error) {
	opts := openpgp_pqc.DecryptOptions{Passphrase: req.Passphrase, Password: req.Password, AllowUnsigned: req.AllowUnsigned}
	for _, f := range req.SenderFiles {
		pub, err := ReadKeyFile(f)
		if err != nil {
			return "", err
		}
		opts.Senders = append(opts.Senders, pub)
	}
	if req.PrivatePath != "" {
		priv, err := ReadKeyFile(req.PrivatePath)
		if err != nil {
			return "", err
		}
		defer crypto.Wipe(priv)
		opts.PrivateKey = priv
	}
	in, err := os.Open(req.Path) // #nosec G304 -- a file the user chose to decrypt
	if err != nil {
		return "", err
	}
	defer in.Close()
	return writeOutput(PGPDecryptedName(req.Path), func(w io.Writer) error {
		return engine.Decrypt(in, w, opts)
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

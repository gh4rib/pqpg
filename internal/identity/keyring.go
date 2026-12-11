package identity

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/gh4rib/pqpg/internal/pqkey"
)

// Files of an identity folder keys_<name>: public/PublicKeyFile, and
// private/PublicKeyFile, private/PrivateKeyFile and private/RevocationFile.
const (
	PublicKeyFile  = "public_key.asc"
	PrivateKeyFile = "private_key.asc"
	// RevocationFile is a revocation certificate made at generation: the
	// primary key and a hard revocation ("no reason"), to publish if the
	// private key or its passphrase is lost.
	RevocationFile = "revocation.asc"
)

// Profile is a verified v2 public key (internal/pqkey) and what PQPG reads
// from it. Only ProfileFromKey makes one, so every Profile comes from a key
// whose self-signatures verified; the fields are derived from Key and must
// not be changed.
type Profile struct {
	Name, Email, Comment string
	KEMSuite, DSASuite   string
	AEADSuite, XOFSuite  string // the key's first AEAD and hash preferences
	DSAPubKey, KEMPubKey []byte
	Fingerprint          string // Info.Fingerprint.String()

	Key  *pqkey.Key
	Info pqkey.Info
}

// Keyring holds the private keys of an identity in memory.
type Keyring struct {
	Profile    Profile
	DSAPrivKey []byte
	KEMPrivKey []byte
}

// UserID returns the key's user ID: "Name (Comment) <email>".
func (p *Profile) UserID() string { return p.Key.UserID }

// ProfileFromKey verifies k (every self-signature) and returns its profile.
// It refuses keys whose algorithms or first preferences do not form a
// usable suite (crypto.Registry.CheckSuite). Expiry and revocation are not
// checked here: see Profile.Info.
func ProfileFromKey(k *pqkey.Key) (*Profile, error) {
	info, err := k.Verify()
	if err != nil {
		return nil, err
	}
	name, comment, email, err := pqkey.SplitUserID(k.UserID)
	if err != nil {
		return nil, err
	}
	sig, _ := crypto.PubKeyByID(info.Sign)
	kem, _ := crypto.PubKeyByID(info.KEM)
	aead, ok := crypto.AEADByID(info.AEAD[0])
	if !ok {
		return nil, fmt.Errorf("unknown AEAD %d", info.AEAD[0])
	}
	hash, ok := crypto.HashByID(info.Hash[0])
	if !ok {
		return nil, fmt.Errorf("unknown hash %d", info.Hash[0])
	}
	if err := crypto.NewRegistry().CheckSuite(kem.Name, sig.Name, aead.Name, hash.Name); err != nil {
		return nil, fmt.Errorf("key %s: %w", info.Fingerprint, err)
	}
	return &Profile{
		Name: name, Email: email, Comment: comment,
		KEMSuite: kem.Name, DSASuite: sig.Name, AEADSuite: aead.Name, XOFSuite: hash.Name,
		DSAPubKey: k.Primary.Material, KEMPubKey: k.Subkey.Material,
		Fingerprint: info.Fingerprint.String(),
		Key:         k, Info: info,
	}, nil
}

// ParseProfile reads an armored or binary v2 public key and verifies it
// (see ProfileFromKey).
func ParseProfile(data []byte) (*Profile, error) {
	raw, err := pqkey.Dearmor(data)
	if err != nil {
		return nil, err
	}
	k, err := pqkey.Parse(raw)
	if err != nil {
		return nil, err
	}
	return ProfileFromKey(k)
}

// Armored returns the profile's key as a PQPG PUBLIC KEY BLOCK.
func (p *Profile) Armored() ([]byte, error) { return pqkey.Armor(p.Key.Encode()) }

// LoadProfile reads and verifies dir/public_key.asc (see ParseProfile).
func LoadProfile(dir string) (*Profile, error) {
	data, err := os.ReadFile(filepath.Join(dir, PublicKeyFile)) // #nosec G304 -- the user's chosen key folder
	if err != nil {
		return nil, fmt.Errorf("read the public key: %w", err)
	}
	p, err := ParseProfile(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Join(dir, PublicKeyFile), err)
	}
	return p, nil
}

// NewIdentity describes an identity to generate.
type NewIdentity struct {
	Name, Email, Comment string
	KEMSuite, DSASuite   string
	AEADSuite, XOFSuite  string
	Lifetime             time.Duration // 0: the key never expires
	// StateDir receives the second anti-rollback canary of a stateful key
	// (see CanaryPaths); empty means only the canary in the key folder.
	StateDir string
	// Now is the key's creation time; zero means time.Now().
	Now time.Time
}

// compressionPrefs are the compression preferences of new keys.
var compressionPrefs = []string{"Zstd", "Gzip", "None"}

// GenerateIdentity generates the keys of req, builds and self-signs its v2
// public key and writes outDir/keys_<name> (spaces in name become '_'):
// public/public_key.asc, private/public_key.asc, private/private_key.asc
// (the private keys encrypted under passphrase with the suite's AEAD) and
// private/revocation.asc (see RevocationFile). Every file and folder is
// created exclusively and synced to disk.
//
// A stateful (LMS/XMSS) primary key spends one-time signatures on its three
// self-signatures and the revocation certificate; the advanced private key
// is written before anything signed, and its counter is then committed to
// the anti-rollback canaries.
func GenerateIdentity(req NewIdentity, outDir, passphrase string) (*Profile, error) {
	registry := crypto.NewRegistry()
	if err := registry.CheckSuite(req.KEMSuite, req.DSASuite, req.AEADSuite, req.XOFSuite); err != nil {
		return nil, fmt.Errorf("invalid suite: %w", err)
	}
	uid, err := pqkey.JoinUserID(req.Name, req.Comment, req.Email)
	if err != nil {
		return nil, err
	}
	sigInfo, _ := crypto.PubKeyByName(req.DSASuite)
	kemInfo, _ := crypto.PubKeyByName(req.KEMSuite)
	aeadInfo, _ := crypto.AEADByName(req.AEADSuite)
	hashInfo, _ := crypto.HashByName(req.XOFSuite)
	nk := pqkey.NewKey{
		Created: req.Now, Sign: sigInfo.ID, KEM: kemInfo.ID, UserID: uid, Lifetime: req.Lifetime,
		AEAD: []crypto.AEADAlgo{aeadInfo.ID}, Hash: []crypto.HashAlgo{hashInfo.ID},
	}
	if nk.Created.IsZero() {
		nk.Created = time.Now()
	}
	for _, name := range compressionPrefs {
		c, ok := crypto.CompressionByName(name)
		if !ok {
			return nil, fmt.Errorf("compression %s is not registered", name)
		}
		nk.Compression = append(nk.Compression, c.ID)
	}

	kem, err := registry.GetKEM(req.KEMSuite)
	if err != nil {
		return nil, fmt.Errorf("initialize the KEM: %w", err)
	}
	var kemPriv, dsaPriv []byte
	defer func() { crypto.Wipe(kemPriv); crypto.Wipe(dsaPriv) }()
	if nk.KEMPublic, kemPriv, err = kem.GenerateKeyPair(); err != nil {
		return nil, fmt.Errorf("KEM key generation: %w", err)
	}

	var sign pqkey.SignFunc
	var stateful crypto.StatefulDSA
	if sigInfo.Stateful {
		if stateful, err = registry.GetStatefulDSA(req.DSASuite); err != nil {
			return nil, err
		}
		if nk.SignPublic, dsaPriv, err = stateful.GenerateKeyPair(); err != nil {
			return nil, fmt.Errorf("stateful key generation: %w", err)
		}
		// Each self-signature spends a one-time key; nothing signed here
		// leaves memory before the advanced key is on disk.
		sign = func(m []byte) ([]byte, error) {
			sig, next, err := stateful.Sign(dsaPriv, m, "")
			if err != nil {
				return nil, err
			}
			crypto.Wipe(dsaPriv)
			dsaPriv = next
			return sig, nil
		}
	} else {
		dsa, err := registry.GetDSA(req.DSASuite)
		if err != nil {
			return nil, err
		}
		if nk.SignPublic, dsaPriv, err = dsa.GenerateKeyPair(); err != nil {
			return nil, fmt.Errorf("signature key generation: %w", err)
		}
		sign = func(m []byte) ([]byte, error) { return dsa.Sign(dsaPriv, m) }
	}

	k, err := pqkey.Build(nk, sign)
	if err != nil {
		return nil, fmt.Errorf("build the public key: %w", err)
	}
	prof, err := ProfileFromKey(k)
	if err != nil {
		return nil, fmt.Errorf("the new key does not verify: %w", err)
	}
	rev, err := k.NewRevocation(pqkey.ReasonNone, "", nk.Created, sign)
	if err != nil {
		return nil, fmt.Errorf("revocation certificate: %w", err)
	}
	revCert, err := pqkey.Armor(k.RevocationCertificate(rev))
	if err != nil {
		return nil, err
	}
	privDir, err := saveToDisk(outDir, prof, kemPriv, dsaPriv, revCert, passphrase)
	if err != nil {
		return nil, err
	}
	if stateful != nil {
		counter, err := stateful.ExtractCounter(dsaPriv)
		if err != nil {
			return nil, fmt.Errorf("read the key's signature counter: %w", err)
		}
		unlock, err := LockIdentity(privDir)
		if err != nil {
			return nil, err
		}
		defer unlock()
		if err := CommitCounter(prof.Fingerprint, counter, passphrase, CanaryPaths(privDir, req.StateDir, prof.Fingerprint)); err != nil {
			return nil, err
		}
	}
	return prof, nil
}

// saveToDisk writes a new identity folder and returns its private folder.
// The private key goes first, so a crash never leaves a signature whose
// one-time key no saved private key accounts for.
func saveToDisk(dir string, prof *Profile, kemPriv, dsaPriv, revCert []byte, passphrase string) (string, error) {
	base := filepath.Join(dir, "keys_"+strings.ReplaceAll(prof.Name, " ", "_"))
	privDir, pubDir := filepath.Join(base, "private"), filepath.Join(base, "public")
	if err := os.Mkdir(base, 0o755); err != nil { // #nosec G301 -- holds the public folder
		return "", err
	}
	if err := os.Mkdir(privDir, 0o700); err != nil {
		return "", err
	}
	if err := os.Mkdir(pubDir, 0o755); err != nil { // #nosec G301 -- the public key is meant to be shared
		return "", err
	}
	armoredPriv, err := protectKeys(prof.Key, kemPriv, dsaPriv, passphrase, prof.AEADSuite)
	if err != nil {
		return "", fmt.Errorf("protect the private keys: %w", err)
	}
	pub, err := prof.Armored()
	if err != nil {
		return "", err
	}
	for _, f := range []struct {
		path string
		data []byte
		perm os.FileMode
	}{
		{filepath.Join(privDir, PrivateKeyFile), armoredPriv, 0o600},
		{filepath.Join(privDir, RevocationFile), revCert, 0o600},
		{filepath.Join(privDir, PublicKeyFile), pub, 0o600},
		{filepath.Join(pubDir, PublicKeyFile), pub, 0o644},
	} {
		if err := writeNewFile(f.path, f.data, f.perm); err != nil {
			return "", err
		}
	}
	for _, d := range []string{privDir, pubDir, base} {
		if err := syncDir(d); err != nil {
			return "", err
		}
	}
	return privDir, nil
}

// writeNewFile creates path, which must not exist, with data and syncs it.
func writeNewFile(path string, data []byte, perm os.FileMode) (err error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm) // #nosec G304 -- inside a new identity folder
	if err != nil {
		return err
	}
	defer func() {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}()
	if _, err := f.Write(data); err != nil {
		return err
	}
	return f.Sync()
}

// LoadKeyring reads and verifies privDir/public_key.asc and decrypts
// privDir/private_key.asc (key protection v2) with passphrase; the private
// keys must belong to that public key.
func LoadKeyring(privDir string, passphrase string) (*Keyring, error) {
	prof, err := LoadProfile(privDir)
	if err != nil {
		return nil, err
	}
	armoredBytes, err := os.ReadFile(filepath.Join(privDir, PrivateKeyFile)) // #nosec G304 -- the user's chosen key folder
	if err != nil {
		return nil, fmt.Errorf("read the private key: %w", err)
	}
	kemPriv, dsaPriv, err := unprotectKeys(armoredBytes, prof.Key, passphrase)
	if err != nil {
		return nil, err
	}
	return &Keyring{Profile: *prof, KEMPrivKey: kemPriv, DSAPrivKey: dsaPriv}, nil
}

// SaveKeyring re-encrypts kr's private keys under passphrase with its
// profile's AEAD and replaces privDir/private_key.asc durably (see
// writeFileAtomic): when SaveKeyring returns nil, the new key state is on
// disk. Stateful signing calls it before releasing a signature.
func SaveKeyring(privDir string, kr *Keyring, passphrase string) error {
	armored, err := protectKeys(kr.Profile.Key, kr.KEMPrivKey, kr.DSAPrivKey, passphrase, kr.Profile.AEADSuite)
	if err != nil {
		return fmt.Errorf("re-encrypt private keys: %w", err)
	}
	return savePrivateKey(privDir, armored)
}

// savePrivateKey replaces privDir/private_key.asc durably.
func savePrivateKey(privDir string, armored []byte) error {
	if err := writeFileAtomic(filepath.Join(privDir, PrivateKeyFile), armored, 0600); err != nil {
		return fmt.Errorf("write private key state: %w", err)
	}
	return nil
}

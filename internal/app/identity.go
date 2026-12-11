package app

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/gh4rib/pqpg/internal/identity"
	"github.com/gh4rib/pqpg/internal/phantom"
	"github.com/gh4rib/pqpg/internal/pqkey"
)

// NewIdentity describes an identity to generate.
type NewIdentity struct {
	Name, Email, Comment string
	Passphrase           []byte
	Suite                crypto.Suite
	// Lifetime is how long the key is valid; 0 means it never expires.
	Lifetime time.Duration
	// Dir is the folder that receives keys_<name>; empty means ".".
	Dir string
}

// ErrIdentityExists is returned when the identity's folder already exists:
// PQPG never overwrites keys.
var ErrIdentityExists = errors.New("an identity folder with this name already exists")

// IdentityDir returns the folder name identity.GenerateIdentity uses for
// name: keys_<name> with spaces replaced by '_'. It refuses names that
// would put the folder anywhere but directly in the target directory.
func IdentityDir(name string) (string, error) {
	if name == "" || strings.ContainsAny(name, `/\`) || strings.ContainsFunc(name, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return "", fmt.Errorf("name %q: use letters, digits and spaces, no slashes or control characters", name)
	}
	return "keys_" + strings.ReplaceAll(name, " ", "_"), nil
}

// CheckUserID reports whether name, comment and email make a valid user ID
// "Name (Comment) <email>": no <, >, ( or ) or control characters, and an
// email with an @.
func CheckUserID(name, comment, email string) error {
	_, err := pqkey.JoinUserID(name, comment, email)
	return err
}

// GenerateIdentity generates an identity from a suite in a RAM workspace and
// copies the result, with its private key encrypted under the passphrase,
// to Dir/keys_<name>. It refuses if that folder exists, and removes what it
// copied if the copy fails. It returns the identity's public profile and
// its folder.
func GenerateIdentity(req NewIdentity) (*identity.Profile, string, error) {
	dirName, err := IdentityDir(req.Name)
	if err != nil {
		return nil, "", err
	}
	if err := req.Suite.Check(); err != nil {
		return nil, "", fmt.Errorf("suite %s: %w", req.Suite.Name(), err)
	}
	stateDir, err := StateDir()
	if err != nil {
		return nil, "", err
	}
	if req.Dir == "" {
		req.Dir = "."
	}
	dst := filepath.Join(req.Dir, dirName)
	if _, err := os.Lstat(dst); err == nil {
		return nil, "", fmt.Errorf("%s: %w", dst, ErrIdentityExists)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, "", err
	}
	if err := CheckUserID(req.Name, req.Comment, req.Email); err != nil {
		return nil, "", err
	}

	ws, err := phantom.NewWorkspace()
	if err != nil {
		return nil, "", fmt.Errorf("RAM workspace: %w", err)
	}
	defer ws.Destroy()

	kem, sig, aead, hash := req.Suite.Names()
	prof, err := identity.GenerateIdentity(identity.NewIdentity{
		Name: req.Name, Email: req.Email, Comment: req.Comment,
		KEMSuite: kem, DSASuite: sig, AEADSuite: aead, XOFSuite: hash,
		Lifetime: req.Lifetime, StateDir: stateDir,
	}, ws.MountPoint, string(req.Passphrase))
	if err != nil {
		return nil, "", fmt.Errorf("generate the identity: %w", err)
	}
	if err := copyNewTree(filepath.Join(ws.MountPoint, dirName), dst); err != nil {
		return nil, "", fmt.Errorf("save the identity to %s: %w", dst, err)
	}
	if _, err := identity.LoadProfile(filepath.Join(dst, "public")); err != nil {
		return nil, "", fmt.Errorf("read back the new identity: %w", err)
	}
	return prof, dst, nil
}

// copyNewTree copies the directory tree src to dst, which must not exist.
// Nothing is overwritten: dst and everything in it is created exclusively.
// Symlinks and special files are refused. Every file and folder is synced
// to stable storage. On error the copy is removed.
func copyNewTree(src, dst string) (err error) {
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	if err := os.Mkdir(dst, info.Mode().Perm()); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s: %w", dst, ErrIdentityExists)
		}
		return err
	}
	defer func() {
		if err != nil {
			if rerr := os.RemoveAll(dst); rerr != nil {
				err = errors.Join(err, fmt.Errorf("could not remove the incomplete %s: %w", dst, rerr))
			}
		}
	}()
	root, err := os.OpenRoot(src)
	if err != nil {
		return err
	}
	defer root.Close()
	folders := []string{dst}
	if err := walkRoot(root, ".", func(rel string, fi os.FileInfo) error {
		target := filepath.Join(dst, rel)
		switch {
		case fi.IsDir():
			folders = append(folders, target)
			return os.Mkdir(target, fi.Mode().Perm())
		case fi.Mode().IsRegular():
			in, err := root.Open(rel)
			if err != nil {
				return err
			}
			defer in.Close()
			out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, fi.Mode().Perm()) // #nosec G304 -- inside the new identity folder
			if err != nil {
				return err
			}
			_, err = io.Copy(out, in)
			if err == nil {
				err = out.Sync()
			}
			if cerr := out.Close(); err == nil {
				err = cerr
			}
			return err
		default:
			return fmt.Errorf("%s: not a regular file or folder", rel)
		}
	}); err != nil {
		return err
	}
	for _, d := range append(folders, filepath.Dir(dst)) {
		if err := syncDir(d); err != nil {
			return err
		}
	}
	return nil
}

// walkRoot calls fn for every entry below dir in root, parents first,
// without following symlinks out of root.
func walkRoot(root *os.Root, dir string, fn func(rel string, fi os.FileInfo) error) error {
	f, err := root.Open(dir)
	if err != nil {
		return err
	}
	entries, err := f.ReadDir(-1)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		rel := filepath.Join(dir, e.Name())
		fi, err := root.Lstat(rel)
		if err != nil {
			return err
		}
		if err := fn(rel, fi); err != nil {
			return err
		}
		if fi.IsDir() {
			if err := walkRoot(root, rel, fn); err != nil {
				return err
			}
		}
	}
	return nil
}

// LocalIdentity is an identity folder found by ListIdentities.
type LocalIdentity struct {
	Dir     string
	Profile *identity.Profile
	// Suite is the profile's suite; a custom one if its algorithms form
	// none of the suite table (crypto.Suite.IsCustom).
	Suite crypto.Suite
}

// ListIdentities returns the identities in the keys_* folders of dir whose
// public key loads and verifies.
func ListIdentities(dir string) ([]LocalIdentity, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []LocalIdentity
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), "keys_") {
			continue
		}
		prof, err := identity.LoadProfile(filepath.Join(dir, e.Name(), "public"))
		if err != nil {
			continue
		}
		suite, err := crypto.CustomSuite(prof.KEMSuite, prof.DSASuite, prof.AEADSuite, prof.XOFSuite)
		if err != nil {
			continue
		}
		out = append(out, LocalIdentity{Dir: filepath.Join(dir, e.Name()), Profile: prof, Suite: suite})
	}
	return out, nil
}

// RetiredIdentities returns the keys_* folders of dir that ListIdentities
// leaves out because their key uses a retired algorithm (crypto.ErrRetired).
// The errors name the algorithm.
func RetiredIdentities(dir string) (map[string]error, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := map[string]error{}
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), "keys_") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		if _, err := identity.LoadProfile(filepath.Join(path, "public")); errors.Is(err, crypto.ErrRetired) {
			out[path] = err
		}
	}
	return out, nil
}

// ImportContact unlocks the identity in privDir and adds the profile in the
// public folder pubDir to its address book (see Session.ImportContact).
func ImportContact(privDir string, passphrase []byte, pubDir string) (*identity.Profile, int, error) {
	s, err := Unlock(privDir, passphrase)
	if err != nil {
		return nil, 0, err
	}
	defer s.Close()
	return s.ImportContact(pubDir)
}

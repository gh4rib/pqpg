package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"

	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/gh4rib/pqpg/internal/identity"
)

// SavedSuite is a suite the user put together and named.
type SavedSuite struct {
	Name  string
	Suite crypto.Suite
	// Err is why the suite cannot be used now, e.g. an algorithm was
	// retired since or is not in this build.
	Err error
}

// ErrSuiteName is returned for a saved suite's name that is not allowed.
var ErrSuiteName = errors.New("a suite's name is 1 to 32 lower-case letters, digits and dashes, starting with a letter or digit")

// ErrSuiteExists is returned when a saved suite of that name exists.
var ErrSuiteExists = errors.New("a saved suite has this name already")

var suiteName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// maxSuiteFile limits how much of the suites file is read.
const maxSuiteFile = 1 << 20

type suiteFile struct {
	Version int          `json:"version"`
	Suites  []suiteEntry `json:"suites"`
}

type suiteEntry struct {
	Name      string `json:"name"`
	KEM       string `json:"kem"`
	Signature string `json:"signature"`
	AEAD      string `json:"aead"`
	Hash      string `json:"hash"`
}

// SuitesPath is the file that keeps the user's own suites. It holds only
// algorithm names, nothing secret.
func SuitesPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "pqpg", "suites.json"), nil
}

func readSuiteFile() (suiteFile, string, error) {
	path, err := SuitesPath()
	if err != nil {
		return suiteFile{}, "", err
	}
	f, err := os.Open(path) // #nosec G304 -- our file in the user's configuration folder
	if errors.Is(err, fs.ErrNotExist) {
		return suiteFile{Version: 1}, path, nil
	}
	if err != nil {
		return suiteFile{}, "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxSuiteFile+1))
	if err != nil {
		return suiteFile{}, "", err
	}
	if len(data) > maxSuiteFile {
		return suiteFile{}, "", fmt.Errorf("%s is too large", path)
	}
	var sf suiteFile
	if err := json.Unmarshal(data, &sf); err != nil {
		return suiteFile{}, "", fmt.Errorf("%s: %w", path, err)
	}
	if sf.Version != 1 {
		return suiteFile{}, "", fmt.Errorf("%s: unknown version %d", path, sf.Version)
	}
	seen := map[string]bool{}
	for _, e := range sf.Suites {
		if !suiteName.MatchString(e.Name) || seen[e.Name] {
			return suiteFile{}, "", fmt.Errorf("%s: bad or repeated suite name %q", path, e.Name)
		}
		seen[e.Name] = true
	}
	return sf, path, nil
}

func (sf suiteFile) write(path string) error {
	data, err := json.MarshalIndent(sf, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return identity.WriteFileAtomic(path, append(data, '\n'), 0o600)
}

// SavedSuites returns the user's own suites. Each is checked again, as the
// file may have been changed: see SavedSuite.Err.
func SavedSuites() ([]SavedSuite, error) {
	sf, _, err := readSuiteFile()
	if err != nil {
		return nil, err
	}
	var out []SavedSuite
	for _, e := range sf.Suites {
		s, err := crypto.CustomSuite(e.KEM, e.Signature, e.AEAD, e.Hash)
		out = append(out, SavedSuite{Name: e.Name, Suite: s, Err: err})
	}
	return out, nil
}

// FindSavedSuite returns the user's own suite called name.
func FindSavedSuite(name string) (crypto.Suite, error) {
	list, err := SavedSuites()
	if err != nil {
		return crypto.Suite{}, err
	}
	for _, s := range list {
		if s.Name == name {
			return s.Suite, s.Err
		}
	}
	return crypto.Suite{}, fmt.Errorf("no saved suite %q", name)
}

// CheckSuiteName reports whether a suite can be saved as name.
func CheckSuiteName(name string) error {
	if !suiteName.MatchString(name) {
		return ErrSuiteName
	}
	sf, _, err := readSuiteFile()
	if err != nil {
		return err
	}
	for _, e := range sf.Suites {
		if e.Name == name {
			return ErrSuiteExists
		}
	}
	return nil
}

// SaveSuite saves s as name. It never replaces another suite, nor a suites
// file it cannot read.
func SaveSuite(name string, s crypto.Suite) error {
	if err := s.Check(); err != nil {
		return err
	}
	if err := CheckSuiteName(name); err != nil {
		return err
	}
	sf, path, err := readSuiteFile()
	if err != nil {
		return err
	}
	k, g, a, h := s.Names()
	sf.Suites = append(sf.Suites, suiteEntry{Name: name, KEM: k, Signature: g, AEAD: a, Hash: h})
	return sf.write(path)
}

// ForgetSuite deletes the saved suite called name. Identities made from it
// are not affected.
func ForgetSuite(name string) error {
	sf, path, err := readSuiteFile()
	if err != nil {
		return err
	}
	for i, e := range sf.Suites {
		if e.Name == name {
			sf.Suites = append(sf.Suites[:i], sf.Suites[i+1:]...)
			return sf.write(path)
		}
	}
	return fmt.Errorf("no saved suite %q", name)
}

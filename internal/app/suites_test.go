package app

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gh4rib/pqpg/internal/crypto"
)

func TestSavedSuites(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	if l, err := SavedSuites(); err != nil || len(l) != 0 {
		t.Fatalf("%v, %v", l, err)
	}
	s, err := crypto.CustomSuite("X-Wing", "ML-DSA-65", "Serpent-256-EtM", "SHA-512")
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveSuite("mine", s); err != nil {
		t.Fatal(err)
	}
	if err := SaveSuite("mine", s); !errors.Is(err, ErrSuiteExists) {
		t.Errorf("saved twice: %v", err)
	}
	for _, bad := range []string{"", "My", "-x", "a b", "../x", strings.Repeat("a", 33)} {
		if err := SaveSuite(bad, s); !errors.Is(err, ErrSuiteName) {
			t.Errorf("name %q: %v", bad, err)
		}
	}
	if err := SaveSuite("empty", crypto.Suite{}); err == nil {
		t.Error("saved an empty suite")
	}
	if got, err := FindSavedSuite("mine"); err != nil || got != s {
		t.Errorf("%+v, %v", got, err)
	}
	if err := ForgetSuite("other"); err == nil {
		t.Error("forgot an unknown suite")
	}
	if err := ForgetSuite("mine"); err != nil {
		t.Fatal(err)
	}
	if _, err := FindSavedSuite("mine"); err == nil {
		t.Error("the suite is still there")
	}
}

// TestSavedSuitesDamaged: a suites file that was changed is checked again,
// and one that cannot be read is neither used nor replaced.
func TestSavedSuitesDamaged(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	path, err := SuitesPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	good, _ := crypto.CustomSuite("X-Wing", "ML-DSA-65", "AES-256-GCM", "SHA-512")
	entry := func(name, kem string) string {
		return `{"name":"` + name + `","kem":"` + kem + `","signature":"ML-DSA-65","aead":"AES-256-GCM","hash":"SHA-512"}`
	}
	for _, bad := range []string{
		"", "junk", `{"version":2}`, `{"version":1,"suites":[` + entry("a b", "X-Wing") + `]}`,
		`{"version":1,"suites":[` + entry("a", "X-Wing") + "," + entry("a", "X-Wing") + `]}`,
		strings.Repeat(" ", maxSuiteFile+1),
	} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := SavedSuites(); err == nil {
			t.Errorf("%.40q accepted", bad)
		}
		if SaveSuite("x", good) == nil || ForgetSuite("a") == nil {
			t.Errorf("%.40q: the file was replaced", bad)
		}
		if b := mustRead(t, path); string(b) != bad {
			t.Errorf("%.40q: the file changed", bad)
		}
	}
	// One unusable suite does not hide the others.
	text := `{"version":1,"suites":[` + entry("old", "Kyber768") + "," + entry("ok", "X-Wing") + `]}`
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := SavedSuites()
	if err != nil || len(l) != 2 || !errors.Is(l[0].Err, crypto.ErrRetired) || l[1].Err != nil {
		t.Errorf("%+v, %v", l, err)
	}
	if _, err := FindSavedSuite("old"); !errors.Is(err, crypto.ErrRetired) {
		t.Errorf("retired suite: %v", err)
	}
}

// TestCustomSuiteIdentity: an identity of a custom suite works and is
// listed under its engine.
func TestCustomSuiteIdentity(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	dir := t.TempDir()
	t.Chdir(dir)
	s, err := crypto.CustomSuite("X-Wing", "ML-DSA-65", "Serpent-256-EtM", "SHA-512")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := GenerateIdentity(NewIdentity{Name: "Cus", Email: "c@example.invalid", Passphrase: testPass, Suite: s, Dir: dir}); err != nil {
		t.Fatal(err)
	}
	ids, err := ListIdentities(dir)
	if err != nil || len(ids) != 1 || !ids[0].Suite.IsCustom() || ids[0].Suite.Engine != crypto.EngineCore {
		t.Fatalf("%+v, %v", ids, err)
	}
}

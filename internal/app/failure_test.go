package app

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/gh4rib/pqpg/internal/identity"
)

func lmsIdentity(t *testing.T, dir string) string {
	t.Helper()
	s, ok := crypto.SuiteFor("Hybrid-ML-KEM-768+X25519", "LMS_H10_W4", "ChaCha20-Poly1305", "SHA3-512")
	if !ok {
		t.Fatal("suite missing")
	}
	_, folder, err := GenerateIdentity(NewIdentity{Name: "Rel", Email: "r@example.invalid", Passphrase: testPass, Suite: s, Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	return folder
}

func TestErrorsUnwrap(t *testing.T) {
	boom := errors.New("boom")
	for _, err := range []error{&AccessDeniedError{boom}, &StateNotSavedError{boom}, &SignatureNotSavedError{boom}} {
		if !errors.Is(err, boom) || !strings.Contains(err.Error(), "boom") {
			t.Errorf("%T hides its cause: %v", err, err)
		}
	}
}

// TestStatefulSession: LMS identities sign only through the stateful path.
func TestStatefulSession(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	dir := t.TempDir()
	t.Chdir(dir)
	folder := lmsIdentity(t, dir)
	priv := filepath.Join(folder, "private")
	s, err := Unlock(priv, testPass)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if !s.Stateful() {
		t.Error("not stateful")
	}
	if _, err := s.SignStream(strings.NewReader("x")); err == nil {
		t.Error("signed outside the stateful path")
	}
	if err := os.WriteFile("f", []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SignDetached("f"); err == nil {
		t.Error("signed a file outside the stateful path")
	}
	self := []*identity.Profile{s.Profile()}
	if _, err := s.Send(self, "f", CompressNone); !errors.Is(err, ErrStatefulSender) {
		t.Errorf("send: %v", err)
	}
	if err := s.EncryptStream(self, strings.NewReader("x"), io.Discard, CompressNone); !errors.Is(err, ErrStatefulSender) {
		t.Errorf("encrypt: %v", err)
	}

	res, err := SignStateful(priv, testPass, "f", false)
	if err != nil || res.Scheme != "LMS" {
		t.Fatalf("%+v, %v", res, err)
	}
	prof := s.Profile()
	if _, err := VerifyStateful(prof, "f", res.Output); err != nil {
		t.Error(err)
	}
	stateless, err := LoadProfile(filepath.Join(generateIn(t, dir, "Alice"), "public"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyStateful(stateless, "f", res.Output); !errors.Is(err, ErrNotStateful) {
		t.Errorf("verify with a stateless key: %v", err)
	}
	if _, err := SignStateful(filepath.Join("keys_Alice", "private"), testPass, "f", false); !errors.Is(err, ErrNotStateful) {
		t.Errorf("sign with a stateless key: %v", err)
	}
	if _, err := SignStateful(priv, testPass, "missing", false); err == nil {
		t.Error("signed a missing file")
	}

	// If the signature file cannot be written, the signature is returned:
	// its one-time key is gone.
	if os.Geteuid() != 0 {
		if err := os.Mkdir("ro", 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile("ro/f", []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod("ro", 0o500); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod("ro", 0o700)
		res, err := SignStateful(priv, testPass, "ro/f", false)
		var notSaved *SignatureNotSavedError
		if !errors.As(err, &notSaved) {
			t.Fatalf("unwritable folder: %v", err)
		}
		if _, err := VerifyStream(prof, strings.NewReader("x"), []byte(res.Signature)); err != nil {
			t.Errorf("the returned signature: %v", err)
		}
	}
}

// TestStateNotSaved: if the replay cache cannot be saved, the decrypted file
// is kept and the caller is told; an import fails.
func TestStateNotSaved(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes everywhere")
	}
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	dir := t.TempDir()
	t.Chdir(dir)
	priv := filepath.Join(generateIn(t, dir, "Alice"), "private")
	bob, err := LoadProfile(filepath.Join(generateIn(t, dir, "Bob"), "public"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := Unlock(priv, testPass)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var msg bytes.Buffer
	if err := s.EncryptStream([]*identity.Profile{s.Profile()}, strings.NewReader("hello"), &msg, CompressNone); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(priv, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(priv, 0o700)
	var notSaved *StateNotSavedError
	r, err := s.DecryptFile(bytes.NewReader(msg.Bytes()), "out")
	if !errors.As(err, &notSaved) || r.Output != "out" {
		t.Fatalf("%+v, %v", r, err)
	}
	if b, _ := os.ReadFile("out"); string(b) != "hello" {
		t.Errorf("output %q", b)
	}
	if _, _, err := s.ImportContactKey(bob); !errors.As(err, &notSaved) {
		t.Errorf("import: %v", err)
	}
	if err := ChangePassphrase(priv, testPass, []byte("new")); err == nil {
		t.Error("changed the passphrase in a read-only folder")
	}
	_ = os.Chmod(priv, 0o700)
	again, err := Unlock(priv, testPass)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if _, err := again.DecryptFile(bytes.NewReader(msg.Bytes()), "out2"); err != nil {
		t.Errorf("after the folder is writable again: %v", err)
	}
}

// TestUnsealFailures: what cannot be opened leaves no file.
func TestUnsealFailures(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	priv := filepath.Join(generateIn(t, dir, "Alice"), "private")
	s, err := Unlock(priv, testPass)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := os.WriteFile("junk", []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func() error{
		"receive junk":       func() error { _, err := s.Receive("junk"); return err },
		"receive missing":    func() error { _, err := s.Receive("missing"); return err },
		"decrypt junk":       func() error { _, err := s.DecryptStream(strings.NewReader("junk"), io.Discard); return err },
		"unlock junk":        func() error { _, err := s.UnlockVault("junk"); return err },
		"unlock missing":     func() error { _, err := s.UnlockVault("missing"); return err },
		"lock missing":       func() error { _, err := s.LockVault("missing", CompressNone); return err },
		"bad compression":    func() error { _, err := s.LockVault("junk", "lzma"); return err },
		"import junk":        func() error { _, _, err := s.ImportContact("junk"); return err },
		"import, no unlock":  func() error { _, _, err := ImportContact(priv, []byte("wrong"), priv); return err },
		"verify junk":        func() error { _, err := VerifyDetached(s.Profile(), "junk", "junk"); return err },
		"verify missing":     func() error { _, err := VerifyDetached(s.Profile(), "junk", "missing"); return err },
		"hide in no carrier": func() error { return HideInCarrierFile("junk", "missing.png", "png", "o.png") },
		"extract junk":       func() error { _, err := ExtractFromCarrier("junk"); return err },
		"bundle nothing":     func() error { _, err := s.LockVault("", CompressNone); return err },
		"unlock no identity": func() error { _, err := Unlock(dir, testPass); return err },
		"inspect nothing":    func() error { _, err := InspectKey(dir); return err },
		"small file":         func() error { _, err := readSmall("junk", 2); return err },
	} {
		if err := f(); err == nil {
			t.Errorf("%s: no error", name)
		}
		if e, _ := os.ReadDir("."); len(e) != 2 {
			t.Errorf("%s: left a file", name)
		}
	}
	if _, added, err := ImportContact(priv, testPass, priv); err != nil || added != 0 {
		t.Errorf("ImportContact: %d, %v", added, err)
	}
}

func TestRemovePartialOutputs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	err := WriteNewFile(path, func(w io.Writer) error {
		_, _ = w.Write([]byte("partial"))
		RemovePartialOutputs()
		if _, err := os.Stat(path); err == nil {
			t.Error("the partial output is still there")
		}
		return errors.New("interrupted")
	})
	if err == nil {
		t.Error("no error")
	}
}

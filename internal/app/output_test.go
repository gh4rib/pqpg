package app

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCreateOutputFileNeverOverwrites(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, "secret.txt")
	if err := os.WriteFile(name, []byte("existing"), 0644); err != nil {
		t.Fatal(err)
	}
	want := []string{"secret (1).txt", "secret (2).txt"}
	for _, w := range want {
		f, got, err := CreateOutputFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f.Close()
		if got != filepath.Join(dir, w) {
			t.Errorf("got %s, want %s", got, w)
		}
		info, _ := os.Stat(got)
		if info.Mode().Perm() != 0600 {
			t.Errorf("%s has mode %v, want 0600", w, info.Mode().Perm())
		}
	}
	if b, _ := os.ReadFile(name); string(b) != "existing" {
		t.Errorf("existing file changed: %q", b)
	}
}

func TestWriteNewFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out")
	if err := WriteNewFile(path, func(w io.Writer) error { _, err := io.WriteString(w, "first"); return err }); err != nil {
		t.Fatal(err)
	}
	// Never overwrites, and does not call write.
	err := WriteNewFile(path, func(io.Writer) error { t.Fatal("write called"); return nil })
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("got %v, want an existing-file error", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "first" {
		t.Fatalf("file changed to %q", b)
	}
	// A failed write leaves no file.
	failed := filepath.Join(dir, "failed")
	boom := errors.New("boom")
	if err := WriteNewFile(failed, func(w io.Writer) error { _, _ = io.WriteString(w, "partial"); return boom }); !errors.Is(err, boom) {
		t.Fatalf("got %v, want boom", err)
	}
	if _, err := os.Stat(failed); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("partial output left behind: %v", err)
	}
}

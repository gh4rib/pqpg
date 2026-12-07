package main

import (
	"os"
	"path/filepath"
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
		f, got, err := createOutputFile(name)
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

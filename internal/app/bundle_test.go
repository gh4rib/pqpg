package app

import (
	"archive/tar"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestBundleDirectory(t *testing.T) {
	base := t.TempDir()
	src := filepath.Join(base, "docs")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(src, "sub"), 0o700))
	must(os.WriteFile(filepath.Join(src, "a.txt"), []byte("alpha"), 0o600))
	must(os.WriteFile(filepath.Join(src, "sub", "b.txt"), []byte("beta"), 0o600))
	// A symlink pointing outside is stored as a link, never followed.
	must(os.WriteFile(filepath.Join(base, "outside.txt"), []byte("secret"), 0o600))
	must(os.Symlink("../outside.txt", filepath.Join(src, "link")))

	out, err := BundleDirectory(src)
	must(err)
	if out != src+".tar.gz" {
		t.Fatalf("output %q", out)
	}
	if _, err := BundleDirectory(src); err != nil {
		t.Fatalf("second bundle: %v", err) // takes a fresh name
	}

	f, err := os.Open(out)
	must(err)
	defer f.Close()
	gr, err := gzip.NewReader(f)
	must(err)
	tr := tar.NewReader(gr)
	got := map[string]string{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		must(err)
		switch h.Typeflag {
		case tar.TypeReg:
			b, err := io.ReadAll(tr)
			must(err)
			got[h.Name] = string(b)
		case tar.TypeSymlink:
			got[h.Name] = "-> " + h.Linkname
		case tar.TypeDir:
			got[h.Name] = "dir"
		}
	}
	want := map[string]string{
		"docs": "dir", "docs/sub": "dir",
		"docs/a.txt": "alpha", "docs/sub/b.txt": "beta",
		"docs/link": "-> ../outside.txt",
	}
	if len(got) != len(want) {
		t.Fatalf("entries = %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
}

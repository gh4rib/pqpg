package app

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/gh4rib/pqpg/internal/identity"
)

func TestFolderInput(t *testing.T) {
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

	// The output of the encryption is inside the folder; it is left out.
	inside, err := os.Create(filepath.Join(src, "out.asc"))
	must(err)
	defer inside.Close()
	in, name, err := openInput(src)
	must(err)
	if name != src+".tar.gz" {
		t.Fatalf("name %q", name)
	}
	must(in.start(inside))
	defer in.Close()
	gr, err := gzip.NewReader(in)
	must(err)
	tr := tar.NewReader(gr)
	got := map[string]string{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		must(err)
		if h.Uid != 0 || h.Gid != 0 || h.Uname != "" || h.Gname != "" {
			t.Errorf("%s names its owner: %d %d %q %q", h.Name, h.Uid, h.Gid, h.Uname, h.Gname)
		}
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

// TestSendFolder: a folder is encrypted as an archive that never reaches the
// disk, also when the output is inside it or encrypting fails.
func TestSendFolder(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	alice := generateIn(t, dir, "Alice")
	if err := os.MkdirAll("docs", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("docs/a.txt", []byte("alpha"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Unlock(filepath.Join(alice, "private"), testPass)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	to := []*identity.Profile{s.Profile()}

	files := func(want ...string) {
		t.Helper()
		entries, _ := os.ReadDir(".")
		var got []string
		for _, e := range entries {
			got = append(got, e.Name())
		}
		if !slices.Equal(got, want) {
			t.Fatalf("files %v, want %v", got, want)
		}
	}
	if out, err := s.LockVault("docs", CompressNone); err != nil || out != "docs.tar.gz.pq_vault" {
		t.Fatalf("vault: %q, %v", out, err)
	}
	files("docs", "docs.tar.gz.pq_vault", "keys_Alice")
	if out, err := s.UnlockVault("docs.tar.gz.pq_vault"); err != nil || out != "docs.tar.gz" {
		t.Fatalf("unlock: %q, %v", out, err)
	}
	if err := os.Remove("docs.tar.gz"); err != nil {
		t.Fatal(err)
	}

	// The output is written into the folder being sent.
	t.Chdir("docs")
	out, err := s.Send(to, ".", CompressZstd)
	if err != nil || out != "stateless_docs.tar.gz.asc" {
		t.Fatalf("send .: %q, %v", out, err)
	}
	r, err := s.Receive(out)
	if err != nil {
		t.Fatal(err)
	}
	if names := tarNames(t, r.Output); !slices.Equal(names, []string{"docs", "docs/a.txt"}) {
		t.Fatalf("archive holds %v", names)
	}
	t.Chdir(dir)

	// An unreadable file stops it, and nothing is left.
	if os.Geteuid() != 0 {
		if err := os.WriteFile("docs/secret", nil, 0); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Send(to, "docs", CompressNone); !errors.Is(err, fs.ErrPermission) {
			t.Fatalf("unreadable file: %v", err)
		}
	}
	files("docs", "docs.tar.gz.pq_vault", "keys_Alice")
	if _, err := s.Send(to, "/", CompressNone); err == nil {
		t.Error("sent /")
	}
	if _, err := s.Send(to, "missing", CompressNone); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing: %v", err)
	}
}

func tarNames(t *testing.T, path string) (names []string) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	for tr := tar.NewReader(gr); ; {
		h, err := tr.Next()
		if err == io.EOF {
			return names
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
	}
}

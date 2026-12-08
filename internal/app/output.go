package app

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// CreateOutputFile creates a new file with mode 0600. It never overwrites
// an existing file (including the input being read): if name exists it
// tries "base (1).ext", "base (2).ext" and so on, and returns the name used.
func CreateOutputFile(name string) (*os.File, string, error) {
	ext := filepath.Ext(name)
	base := strings.TrimSuffix(name, ext)
	candidate := name
	for i := 1; i <= 1000; i++ {
		f, err := os.OpenFile(candidate, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600) // #nosec G304 -- output path chosen by the user
		if err == nil {
			return f, candidate, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, "", err
		}
		candidate = fmt.Sprintf("%s (%d)%s", base, i, ext)
	}
	return nil, "", fmt.Errorf("%s and 1000 numbered variants already exist", name)
}

// writeOutput creates a new output file from name (see CreateOutputFile),
// runs write on it and closes it. If write or the close fails, the file is
// removed and the error returned.
func writeOutput(name string, write func(io.Writer) error) (string, error) {
	f, path, err := CreateOutputFile(name)
	if err != nil {
		return "", fmt.Errorf("create the output file: %w", err)
	}
	err = write(f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", errors.Join(err, removeLeftover(path))
	}
	return path, nil
}

// writeNewFile writes data to path, which must not exist yet.
func writeNewFile(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm) // #nosec G304 -- path built by PQPG
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return errors.Join(err, removeLeftover(path))
	}
	return nil
}

// removeLeftover deletes a file or empty folder that an operation created
// before it failed. It returns an error only if the leftover remains.
func removeLeftover(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("could not remove the incomplete %s: %w", path, err)
	}
	return nil
}

// BundleDirectory writes dir as a .tar.gz with maximum compression next to
// it (dir + ".tar.gz", or a numbered variant) and returns the archive's
// name. A partial archive is removed on error.
func BundleDirectory(dir string) (string, error) {
	return writeOutput(filepath.Clean(dir)+".tar.gz", func(w io.Writer) error {
		out, ok := w.(*os.File)
		if !ok {
			return errors.New("archive output is not a file")
		}
		return writeTarball(dir, out)
	})
}

func writeTarball(sourceDir string, out *os.File) error {
	// Highest compression, because post-quantum encryption only adds size.
	gw, err := gzip.NewWriterLevel(out, gzip.BestCompression)
	if err != nil {
		return err
	}
	tw := tar.NewWriter(gw)
	sourceBase := filepath.Base(sourceDir)
	self, err := out.Stat()
	if err != nil {
		return err
	}

	// Every access goes through an os.Root, so a symlink swapped in while
	// the walk runs cannot pull in files from outside sourceDir.
	root, err := os.OpenRoot(sourceDir)
	if err != nil {
		return err
	}
	defer root.Close()
	add := func(rel string, fi os.FileInfo) error {
		if os.SameFile(fi, self) {
			return nil // the archive itself, if it is inside sourceDir
		}
		link := ""
		if fi.Mode()&os.ModeSymlink != 0 {
			l, err := root.Readlink(rel)
			if err != nil {
				return err
			}
			link = l
		}
		header, err := tar.FileInfoHeader(fi, link)
		if err != nil {
			return err
		}
		// Relative names keep the folder structure when unpacked.
		header.Name = filepath.ToSlash(filepath.Join(sourceBase, rel))
		if err := tw.WriteHeader(header); err != nil {
			return err
		}
		if !fi.Mode().IsRegular() {
			return nil // directories, symlinks and devices have no body
		}
		f, err := root.Open(rel)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(tw, f)
		return err
	}
	top, err := root.Stat(".")
	if err != nil {
		return err
	}
	if err := add(".", top); err != nil {
		return err
	}
	if err := walkRoot(root, ".", add); err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gw.Close()
}

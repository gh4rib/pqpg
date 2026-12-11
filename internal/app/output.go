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
	"sync"
	"syscall"

	"github.com/gh4rib/pqpg/internal/identity"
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

// outputs holds the files being written, so RemovePartialOutputs can delete
// them when a signal ends the process.
var outputs = struct {
	sync.Mutex
	paths map[string]bool
}{paths: map[string]bool{}}

// trackOutput records path as being written until the returned function
// runs.
func trackOutput(path string) (done func()) {
	outputs.Lock()
	defer outputs.Unlock()
	outputs.paths[path] = true
	return func() {
		outputs.Lock()
		defer outputs.Unlock()
		delete(outputs.paths, path)
	}
}

// RemovePartialOutputs deletes the output files that are still being
// written. A process about to exit because of a signal calls it.
func RemovePartialOutputs() {
	outputs.Lock()
	defer outputs.Unlock()
	for path := range outputs.paths {
		_ = os.Remove(path)
	}
}

// writeOutput creates a new output file from name (see CreateOutputFile),
// runs write on it and closes it, on stable storage. If anything fails, the
// file is removed and the error returned.
func writeOutput(name string, write func(io.Writer) error) (string, error) {
	f, path, err := CreateOutputFile(name)
	if err != nil {
		return "", fmt.Errorf("create the output file: %w", err)
	}
	defer trackOutput(path)()
	if err := finish(f, write(f)); err != nil {
		return "", errors.Join(err, removeLeftover(path))
	}
	return path, nil
}

// finish ends the writing of the new file f, which failed if err is not
// nil. It syncs f and its folder, so a power loss after it returns loses
// nothing (a message enters the replay cache only then), and closes f.
func finish(f *os.File, err error) error {
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = syncDir(filepath.Dir(f.Name()))
	}
	return err
}

// syncDir makes the names of new files in dir durable. A folder that PQPG
// may write to but not read, and file systems that cannot sync a folder,
// are let through: the files themselves are synced.
func syncDir(dir string) error {
	err := identity.SyncDir(dir)
	if errors.Is(err, fs.ErrPermission) || errors.Is(err, syscall.EINVAL) || errors.Is(err, errors.ErrUnsupported) {
		return nil
	}
	return err
}

// writeNewFile writes data to path, which must not exist yet.
func writeNewFile(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm) // #nosec G304 -- path built by PQPG
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err := finish(f, err); err != nil {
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

// openInput opens the file path, or the folder path as a .tar.gz that is
// made while it is read, so the archive is never on disk. name is path, with
// ".tar.gz" added for a folder. Close ends the archiving. Call
// start before reading.
func openInput(path string) (in *input, name string, err error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, "", err
	}
	if !fi.IsDir() {
		f, err := os.Open(path) // #nosec G304 -- a file the user chose
		return &input{ReadCloser: f}, path, err
	}
	dir, err := filepath.Abs(path) // "." has no usable name
	if err != nil {
		return nil, "", err
	}
	if filepath.Base(dir) == string(filepath.Separator) {
		return nil, "", fmt.Errorf("%s has no name to make an archive of", path)
	}
	name = filepath.Clean(path) + ".tar.gz"
	if b := filepath.Base(filepath.Clean(path)); b == "." || b == ".." {
		name = dir + ".tar.gz"
	}
	return &input{dir: dir}, name, nil
}

// input is an opened file or folder (see openInput).
type input struct {
	io.ReadCloser        // nil for a folder until start
	dir           string // the folder
}

// start begins archiving a folder to be written, encrypted, to out. out is
// left out of the archive if it is inside the folder.
func (in *input) start(out io.Writer) error {
	if in.dir == "" {
		return nil
	}
	var self os.FileInfo
	if f, ok := out.(*os.File); ok {
		var err error
		if self, err = f.Stat(); err != nil {
			return err
		}
	}
	r, w := io.Pipe()
	go func() { _ = w.CloseWithError(writeTarball(in.dir, w, self)) }()
	in.ReadCloser = r
	return nil
}

// Close closes the file, or ends the archiving.
func (in *input) Close() error {
	if in.ReadCloser == nil {
		return nil
	}
	return in.ReadCloser.Close()
}

// writeTarball writes sourceDir to out as a .tar.gz, leaving out the file
// self (nil: none). The entries carry no user or group.
func writeTarball(sourceDir string, out io.Writer, self os.FileInfo) error {
	// Highest compression, because post-quantum encryption only adds size.
	gw, err := gzip.NewWriterLevel(out, gzip.BestCompression)
	if err != nil {
		return err
	}
	tw := tar.NewWriter(gw)
	sourceBase := filepath.Base(sourceDir)

	// Every access goes through an os.Root, so a symlink swapped in while
	// the walk runs cannot pull in files from outside sourceDir.
	root, err := os.OpenRoot(sourceDir)
	if err != nil {
		return err
	}
	defer root.Close()
	add := func(rel string, fi os.FileInfo) error {
		if self != nil && os.SameFile(fi, self) {
			return nil // the output itself, if it is inside sourceDir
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
		header.Uid, header.Gid, header.Uname, header.Gname = 0, 0, "", ""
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

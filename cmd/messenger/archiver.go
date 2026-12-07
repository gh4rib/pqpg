package main

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// resolveInputPath asks for a path. If it's a directory, it bundles it into a tar.gz.
// It returns the final absolute/relative path of the file to be processed.
func resolveInputPath(reader *bufio.Reader, promptMsg string) (string, error) {
	fmt.Print(promptMsg)
	inputPath := readInput(reader)

	info, err := os.Stat(inputPath)
	if err != nil {
		return "", fmt.Errorf("failed to access path: %w", err)
	}

	if !info.IsDir() {
		return inputPath, nil // Normal file, return exactly as entered
	}

	fmt.Printf("\n[*] '%s' is a Directory.\n", inputPath)
	fmt.Print("[?] Do you want PQPG to automatically bundle it into a compressed archive (.tar.gz)? (y/N): ")
	choice := readInput(reader)
	if strings.ToLower(choice) != "y" {
		return "", fmt.Errorf("operation aborted: directories cannot be encrypted natively without archiving")
	}

	outPath := filepath.Clean(inputPath) + ".tar.gz"
	fmt.Printf("[*] Bundling directory into %s (Maximum GZIP Compression). Please wait...\n", outPath)

	outPath, err = createTarball(inputPath, outPath)
	if err != nil {
		return "", fmt.Errorf("archiving failed: %w", err)
	}

	fmt.Println("[+] Archive created successfully.")
	return outPath, nil
}

// createTarball builds a .tar.gz of sourceDir with maximum compression. It
// never overwrites an existing file (see createOutputFile) and returns the
// name it wrote. On error the partial archive is removed.
func createTarball(sourceDir, targetFilePath string) (path string, err error) {
	outFile, path, err := createOutputFile(targetFilePath)
	if err != nil {
		return "", err
	}
	defer func() {
		if cerr := outFile.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(path)
		}
	}()

	// Use highest compression to save disk space before Post-Quantum encryption expands it
	gw, err := gzip.NewWriterLevel(outFile, gzip.BestCompression)
	if err != nil {
		return path, err
	}
	tw := tar.NewWriter(gw)
	sourceBase := filepath.Base(sourceDir)

	err = filepath.Walk(sourceDir, func(file string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if file == path {
			return nil // the archive itself, if it is inside sourceDir
		}

		link := ""
		if fi.Mode()&os.ModeSymlink != 0 {
			if link, err = os.Readlink(file); err != nil {
				return err
			}
		}
		header, err := tar.FileInfoHeader(fi, link)
		if err != nil {
			return err
		}

		// Calculate relative paths so the unarchived folder structure remains intact
		relPath, err := filepath.Rel(sourceDir, file)
		if err != nil {
			return err
		}
		if relPath == "." {
			header.Name = sourceBase
		} else {
			header.Name = filepath.Join(sourceBase, relPath)
		}
		// Ensure cross-platform compatibility (Windows uses \, Tar requires /)
		header.Name = filepath.ToSlash(header.Name)

		if err := tw.WriteHeader(header); err != nil {
			return err
		}
		if !fi.Mode().IsRegular() {
			return nil // directories, symlinks and devices have no body
		}
		f, err := os.Open(file) // #nosec G304 -- inside the directory the user chose
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(tw, f)
		return err
	})
	if err != nil {
		return path, err
	}
	if err := tw.Close(); err != nil {
		return path, err
	}
	return path, gw.Close()
}

package main

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestMain lets a test run this binary as pqpg itself, and isolates the
// state folder.
func TestMain(m *testing.M) {
	if os.Getenv("PQPG_TEST_MAIN") == "1" {
		main()
		return
	}
	// Keep the tests' anti-rollback canaries out of the real state folder.
	state, err := os.MkdirTemp("", "pqpg-test-state-*")
	if err != nil {
		panic(err)
	}
	if err := os.Setenv("XDG_STATE_HOME", state); err != nil {
		panic(err)
	}
	// Nor do they see or change the user's saved suites.
	if err := os.Setenv("XDG_CONFIG_HOME", state); err != nil {
		panic(err)
	}
	status := m.Run()
	_ = os.RemoveAll(state)
	os.Exit(status)
}

// pqpgProcess is a pqpg process running args.
func pqpgProcess(args ...string) *exec.Cmd {
	cmd := exec.Command(os.Args[0], args...) // #nosec G204 -- the test binary
	cmd.Env = append(os.Environ(), "PQPG_TEST_MAIN=1")
	return cmd
}

func workspaces(t *testing.T) map[string]bool {
	t.Helper()
	m := map[string]bool{}
	for _, base := range []string{"/dev/shm", os.Getenv("XDG_RUNTIME_DIR")} {
		dirs, err := filepath.Glob(filepath.Join(base, "pqpg_phantom_*"))
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range dirs {
			m[d] = true
		}
	}
	return m
}

// TestSignalCleansUp interrupts an encryption: the RAM workspace and the
// incomplete output must go.
func TestSignalCleansUp(t *testing.T) {
	t.Chdir(t.TempDir())
	writeFile(t, "a.pw", []byte(testPass))
	mustRun(t, "", "gen-key", "--name", "Alice", "--email", "a@example.invalid", "--passphrase-file", "a.pw")
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		before := workspaces(t)
		cmd := pqpgProcess("encrypt", "-k", "Alice", "-r", "Alice", "--passphrase-file", "a.pw", "-o", "out.asc")
		stdin, err := cmd.StdinPipe() // never closed: the command waits for data
		if err != nil {
			t.Fatal(err)
		}
		defer stdin.Close()
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			if _, err := os.Stat("out.asc"); err == nil {
				break
			}
			if time.Now().After(deadline) {
				_ = cmd.Process.Kill()
				t.Fatal("the output file never appeared")
			}
		}
		if err := cmd.Process.Signal(sig); err != nil {
			t.Fatal(err)
		}
		_ = cmd.Wait()
		if got := cmd.ProcessState.ExitCode(); got != 128+int(sig) {
			t.Errorf("%v: exit status %d", sig, got)
		}
		if _, err := os.Stat("out.asc"); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%v: incomplete output left: %v", sig, err)
		}
		for d := range workspaces(t) {
			if !before[d] {
				t.Errorf("%v: workspace %s left", sig, d)
			}
		}
	}
}

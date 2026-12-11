//go:build linux

package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// terminal is a pseudo-terminal: what is written to master is typed, and
// what the program shows, with the echo of the typing, is read from it.
type terminal struct {
	t             *testing.T
	master, slave *os.File
	mu            sync.Mutex
	shown         strings.Builder
}

func newTerminal(t *testing.T) *terminal {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { master.Close() })
	fd := int(master.Fd()) // #nosec G115
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		t.Skip(err)
	}
	n, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		t.Skip(err)
	}
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { slave.Close() })
	tm := &terminal{t: t, master: master, slave: slave}
	go func() {
		b := make([]byte, 4096)
		for {
			n, err := master.Read(b)
			tm.mu.Lock()
			tm.shown.Write(b[:n])
			tm.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	return tm
}

func (tm *terminal) output() string {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	return tm.shown.String()
}

func (tm *terminal) echo() bool {
	s, err := unix.IoctlGetTermios(int(tm.slave.Fd()), unix.TCGETS) // #nosec G115
	if err != nil {
		tm.t.Fatal(err)
	}
	return s.Lflag&unix.ECHO != 0
}

// wait waits until ok.
func (tm *terminal) wait(what string, ok func() bool) {
	tm.t.Helper()
	for end := time.Now().Add(20 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			tm.t.Fatalf("timeout: %s; the terminal shows:\n%s", what, tm.output())
		}
	}
}

// answer types text once prompt shows for the n-th time with echo off.
func (tm *terminal) answer(prompt string, n int, text string) {
	tm.t.Helper()
	tm.wait(prompt, func() bool { return strings.Count(tm.output(), prompt) >= n && !tm.echo() })
	if _, err := io.WriteString(tm.master, text+"\n"); err != nil {
		tm.t.Fatal(err)
	}
}

// start runs pqpg with the terminal as its controlling one.
func (tm *terminal) start(args ...string) *exec.Cmd {
	tm.t.Helper()
	cmd := pqpgProcess(args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = tm.slave, tm.slave, tm.slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := cmd.Start(); err != nil {
		tm.t.Fatal(err)
	}
	tm.t.Cleanup(func() { _ = cmd.Process.Kill() })
	return cmd
}

// TestPassphrasePrompt: passphrases typed at a terminal are never shown,
// and the echo is back afterwards.
func TestPassphrasePrompt(t *testing.T) {
	t.Chdir(t.TempDir())
	const secret = "typed secret"
	gen := []string{"gen-key", "--name", "Alice", "--email", "a@example.invalid"}

	t.Run("two entries differ", func(t *testing.T) {
		tm := newTerminal(t)
		cmd := tm.start(gen...)
		tm.answer("Passphrase for the new key: ", 1, secret)
		tm.answer("Repeat it: ", 1, "another")
		if err := cmd.Wait(); err == nil {
			t.Error("accepted")
		}
		tm.wait("message", func() bool { return strings.Contains(tm.output(), "the two entries differ") })
		if _, err := os.Stat("keys_Alice"); err == nil {
			t.Error("made a key")
		}
	})
	t.Run("generate", func(t *testing.T) {
		tm := newTerminal(t)
		cmd := tm.start(gen...)
		tm.answer("Passphrase for the new key: ", 1, secret)
		tm.answer("Repeat it: ", 1, secret)
		if err := cmd.Wait(); err != nil {
			t.Fatalf("%v\n%s", err, tm.output())
		}
		if strings.Contains(tm.output(), secret) || !tm.echo() {
			t.Error("the passphrase was shown, or echo stayed off")
		}
	})
	t.Run("change passphrase", func(t *testing.T) {
		tm := newTerminal(t)
		cmd := tm.start("change-passphrase", "-k", "Alice")
		tm.answer("Passphrase for keys_Alice/private: ", 1, secret)
		tm.answer("New passphrase: ", 1, "new secret")
		tm.answer("Repeat it: ", 1, "new secret")
		if err := cmd.Wait(); err != nil {
			t.Fatalf("%v\n%s", err, tm.output())
		}
		if strings.Contains(tm.output(), "secret") {
			t.Error("a passphrase was shown")
		}
		writeFile(t, "new.pw", []byte("new secret\n"))
		mustRun(t, "", "contacts", "-k", "Alice", "--passphrase-file", "new.pw")
	})
	t.Run("interrupted", func(t *testing.T) {
		tm := newTerminal(t)
		cmd := tm.start("contacts", "-k", "Alice")
		tm.wait("prompt", func() bool { return strings.Contains(tm.output(), "Passphrase for") && !tm.echo() })
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		_ = cmd.Wait()
		if got := cmd.ProcessState.ExitCode(); got != 128+int(syscall.SIGTERM) {
			t.Errorf("exit status %d", got)
		}
		if !tm.echo() {
			t.Error("echo stayed off")
		}
	})
	t.Run("menu", func(t *testing.T) {
		tm := newTerminal(t)
		cmd := tm.start()
		typed := func(prompt, text string) {
			t.Helper()
			tm.wait(prompt, func() bool { return strings.Contains(tm.output(), prompt) })
			if _, err := io.WriteString(tm.master, text+"\n"); err != nil {
				t.Fatal(err)
			}
		}
		typed("Exit", "1")
		typed("Change your identity's passphrase", "19")
		typed("YOUR key [1-1", "1")
		tm.answer("Enter the current passphrase: ", 1, "new secret")
		tm.answer("Enter the new passphrase: ", 1, secret)
		tm.answer("Confirm the new passphrase: ", 1, secret)
		tm.wait("done", func() bool { return strings.Contains(tm.output(), "[+] Done") })
		if strings.Contains(tm.output(), "secret") {
			t.Error("a passphrase was shown")
		}
		if _, err := tm.master.Write([]byte{4}); err != nil { // Ctrl+D
			t.Fatal(err)
		}
		if err := cmd.Wait(); err != nil {
			t.Errorf("Ctrl+D: %v", err)
		}
	})
}

// TestReadSecretTerminal is the same in this process.
func TestReadSecretTerminal(t *testing.T) {
	tm := newTerminal(t)
	saved := os.Stdin
	os.Stdin = tm.slave
	defer func() { os.Stdin = saved }()
	typed := make(chan error, 1)
	go func() { // no t.Fatal here: it is not the test's goroutine
		for end := time.Now().Add(20 * time.Second); tm.echo() && time.Now().Before(end); {
			time.Sleep(5 * time.Millisecond)
		}
		_, err := io.WriteString(tm.master, "  spaced out \n")
		typed <- err
	}()
	var got []byte
	runFlow(t, func(*bufio.Reader) { got = readSecret(bufio.NewReader(tm.slave)) }, "")
	if err := <-typed; err != nil {
		t.Error(err)
	}
	if string(got) != "spaced out" {
		t.Errorf("read %q", got)
	}
	if prompt.state != nil || !tm.echo() {
		t.Error("the terminal was not restored")
	}
	if _, err := readPassword(-1); err == nil {
		t.Error("read from no terminal")
	}
}

// TestSecretSources: a passphrase from a file descriptor, and the errors.
func TestSecretSources(t *testing.T) {
	c := &cli{stdin: strings.NewReader("one\ntwo"), stderr: io.Discard}
	for _, want := range []string{"one", "two", ""} {
		if got, err := c.secret(secretSource{fd: 0}, "p", "", false); err != nil || string(got) != want {
			t.Errorf("%q, %v; want %q", got, err, want)
		}
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Dup(int(r.Fd())) // #nosec G115 -- secret closes it
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err := w.WriteString(" from fd \n"); err != nil {
		t.Fatal(err)
	}
	w.Close()
	if got, err := c.secret(secretSource{fd: fd}, "p", "", false); err != nil || string(got) != "from fd" {
		t.Errorf("%q, %v", got, err)
	}
	for _, src := range []secretSource{{fd: 9999}, {fd: -1, file: "/missing"}, {fd: -1, file: filepath.Join(t.TempDir())}, {fd: 0, file: "x"}, {fd: -1}} {
		if _, err := c.secret(src, "p", "", false); err == nil {
			t.Errorf("%+v: no error", src)
		}
	}
	long := &cli{stdin: strings.NewReader(strings.Repeat("x", 70<<10)), stderr: io.Discard}
	if _, err := long.secret(secretSource{fd: 0}, "p", "", false); err == nil {
		t.Error("an endless line was accepted")
	}
	answers := []string{"a", "b"}
	c.askPass = func() ([]byte, error) { a := answers[0]; answers = answers[1:]; return []byte(a), nil }
	if _, err := c.secret(secretSource{fd: -1}, "p", "", true); err == nil {
		t.Error("two different entries were accepted")
	}
	c.askPass = func() ([]byte, error) { return nil, io.ErrUnexpectedEOF }
	if _, err := c.secret(secretSource{fd: -1}, "p", "", true); err == nil {
		t.Error("a failed prompt was accepted")
	}
}

// TestMenuWaitsAtTerminal: the real program waits after an action, and q
// ends it.
func TestMenuWaitsAtTerminal(t *testing.T) {
	t.Chdir(t.TempDir())
	tm := newTerminal(t)
	cmd := tm.start()
	typeAfter := func(prompt string, n int, text string) {
		t.Helper()
		tm.wait(prompt, func() bool { return strings.Count(tm.output(), prompt) >= n })
		if _, err := io.WriteString(tm.master, text+"\n"); err != nil {
			t.Fatal(err)
		}
	}
	typeAfter("Select an option: ", 1, "1")
	typeAfter("Select an option: ", 2, "2") // list identities
	typeAfter("[q] quit PQPG: ", 1, "")
	typeAfter("Select an option: ", 3, "2")
	typeAfter("[q] quit PQPG: ", 2, "q")
	if err := cmd.Wait(); err != nil {
		t.Errorf("%v\n%s", err, tm.output())
	}
	tm.wait("message", func() bool { return strings.Contains(tm.output(), "Exiting PQPG.") })
	if n := strings.Count(tm.output(), "No local keyrings found"); n != 2 {
		t.Errorf("listed %d times, want 2", n)
	}
}

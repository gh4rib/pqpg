package main

import (
	"fmt"
	"io"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/gh4rib/pqpg/internal/app"
	"github.com/gh4rib/pqpg/internal/phantom"
	"golang.org/x/term"
)

// prompt is the terminal a passphrase is being read from, with the state to
// restore: reading turns echo off, and dying from a signal would leave it
// off.
var prompt struct {
	sync.Mutex
	fd    int
	state *term.State
}

// readPassword reads a line from the terminal fd without echo.
func readPassword(fd int) ([]byte, error) {
	if state, err := term.GetState(fd); err == nil {
		prompt.Lock()
		prompt.fd, prompt.state = fd, state
		prompt.Unlock()
		defer func() {
			prompt.Lock()
			prompt.state = nil
			prompt.Unlock()
		}()
	}
	return term.ReadPassword(fd)
}

// cleanUpOnSignals makes SIGINT, SIGTERM and SIGHUP remove the RAM
// workspaces and incomplete output files and restore the terminal before
// the process exits (status 128 + signal), since they skip deferred calls.
// SIGKILL and crashes cannot be handled. With SIGPIPE caught, writing to a
// closed pipe is an ordinary error instead of the end of the process.
func cleanUpOnSignals() {
	signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE)
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	if !signal.Ignored(syscall.SIGHUP) { // nohup
		signal.Notify(ch, syscall.SIGHUP)
	}
	go func() {
		sig := <-ch
		phantom.DestroyAll()
		app.RemovePartialOutputs()
		prompt.Lock()
		if prompt.state != nil {
			_ = term.Restore(prompt.fd, prompt.state)
			fmt.Fprintln(os.Stderr)
		}
		status := 1
		if s, ok := sig.(syscall.Signal); ok {
			status = 128 + int(s)
		}
		os.Exit(status)
	}()
}

// stickyWriter remembers the first write error.
type stickyWriter struct {
	w   io.Writer
	err error
}

func (s *stickyWriter) Write(p []byte) (int, error) {
	if s.err != nil {
		return 0, s.err
	}
	n, err := s.w.Write(p)
	s.err = err
	return n, err
}

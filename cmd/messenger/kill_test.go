package main

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/gh4rib/pqpg/internal/pqkey"
)

// TestStatefulSignKilled kills signing processes at random moments
// (SIGKILL, which nothing can handle). No one-time LMS key may ever sign
// twice, and the identity must keep working. It does not test a power loss,
// which also needs the disk to honour fsync.
func TestStatefulSignKilled(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	t.Chdir(t.TempDir())
	writeFile(t, "a.pw", []byte(testPass))
	lms := suiteID(t, "Hybrid-ML-KEM-768+X25519", "LMS_H10_W4", "ChaCha20-Poly1305", "SHA3-512")
	mustRun(t, "", "gen-key", "--name", "Rel", "--email", "r@example.invalid", "--suite", lms, "--passphrase-file", "a.pw")

	next := uint32(0) // the lowest index that has certainly not signed
	released, killed := 0, 0
	sign := func(killAfter time.Duration) {
		t.Helper()
		cmd := pqpgProcess("sign", "-k", "Rel", "--passphrase-file", "a.pw", "-")
		var out, errOut bytes.Buffer
		cmd.Stdin = bytes.NewReader([]byte(time.Now().String())) // a new message each time
		cmd.Stdout, cmd.Stderr = &out, &errOut
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		if killAfter > 0 {
			timer := time.AfterFunc(killAfter, func() { _ = cmd.Process.Kill() })
			defer timer.Stop()
		}
		if err := cmd.Wait(); err != nil {
			if killAfter == 0 || cmd.ProcessState.ExitCode() != -1 {
				t.Fatalf("sign: %v\n%s", err, errOut.String())
			}
			killed++
		}
		// A killed process may still have released its signature.
		sig, err := pqkey.ParseDocumentSignature(out.Bytes())
		if err != nil {
			return
		}
		q := binary.BigEndian.Uint32(sig.Value) // an LMS signature starts with its index
		if q < next {
			t.Fatalf("index %d signed again: the next unused one was %d", q, next)
		}
		next = q + 1
		released++
	}

	start := time.Now()
	sign(0)
	took := time.Since(start)
	for range 15 {
		sign(time.Duration(rand.Int64N(int64(took)*5/4) + 1)) // #nosec G404 -- test timing
	}
	sign(0)
	t.Logf("%d signatures released, %d processes killed, next index %d", released, killed, next)
	if killed == 0 || released < 2 || next < uint32(released) {
		t.Error("the test killed nothing or released nothing")
	}
}

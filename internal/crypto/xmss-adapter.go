package crypto

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/bwesterb/go-xmssmt"
	"github.com/gh4rib/pqpg/internal/ramdir"
)

type xmssAdapter struct {
	algName string
}

func (a *xmssAdapter) Name() string { return a.algName }

// go-xmssmt keeps a private key in files. The adapter gives it a RAM
// workspace (tmpfs), never a disk directory, and overwrites the files
// afterwards: they hold the unencrypted key. Without a tmpfs directory,
// XMSS keys cannot be generated or used to sign.

func packState(keyPath string) ([]byte, error) {
	keyData, err := os.ReadFile(keyPath) // #nosec G304 -- our workspace
	if err != nil {
		return nil, fmt.Errorf("failed to read xmss key file: %v", err)
	}
	cacheData, err := os.ReadFile(keyPath + ".cache") // #nosec G304 -- our workspace
	if err != nil {
		return nil, fmt.Errorf("failed to read xmss cache file: %v", err)
	}

	defer Wipe(keyData)
	out := make([]byte, 8+len(keyData)+len(cacheData))
	binary.BigEndian.PutUint64(out[:8], uint64(len(keyData)))
	copy(out[8:], keyData)
	copy(out[8+len(keyData):], cacheData)
	return out, nil
}

func unpackState(privKey []byte, keyPath string) error {
	if len(privKey) < 8 {
		return errors.New("invalid xmss state length")
	}
	keyLen := binary.BigEndian.Uint64(privKey[:8])
	if keyLen > uint64(len(privKey)-8) { // #nosec G115 -- at least 8, checked above
		return errors.New("corrupt xmss state payload")
	}

	keyData := privKey[8 : 8+keyLen]
	cacheData := privKey[8+keyLen:]

	if err := os.WriteFile(keyPath, keyData, 0600); err != nil {
		return err
	}
	if err := os.WriteFile(keyPath+".cache", cacheData, 0600); err != nil {
		return err
	}
	return nil
}

func (a *xmssAdapter) GenerateKeyPair() ([]byte, []byte, error) {
	ws, err := ramdir.NewWorkspace()
	if err != nil {
		return nil, nil, err
	}
	defer ws.Destroy()

	keyPath := filepath.Join(ws.MountPoint, "key")

	sk, pk, err := xmssmt.GenerateKeyPair(a.algName, keyPath)
	if err != nil {
		return nil, nil, fmt.Errorf("xmssmt generation failed: %w", err)
	}

	pubBytes, err := pk.MarshalBinary()
	if err != nil {
		sk.Close()
		return nil, nil, err
	}

	// Closing flushes the key's files; read them only after that.
	if err := sk.Close(); err != nil {
		return nil, nil, fmt.Errorf("close the XMSS key: %w", err)
	}

	privPacked, err := packState(keyPath)
	if err != nil {
		return nil, nil, err
	}

	return pubBytes, privPacked, nil
}

func (a *xmssAdapter) Sign(privKey []byte, message []byte, privDir string) ([]byte, []byte, error) {
	ws, err := ramdir.NewWorkspace()
	if err != nil {
		return nil, nil, err
	}
	defer ws.Destroy()

	keyPath := filepath.Join(ws.MountPoint, "key")
	if err := unpackState(privKey, keyPath); err != nil {
		return nil, nil, err
	}

	sk, _, _, err := xmssmt.LoadPrivateKey(keyPath)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to load XMSS private key container: %w", err)
	}

	sig, err := sk.Sign(message)
	if err != nil {
		sk.Close()
		return nil, nil, fmt.Errorf("XMSS signing failed (key exhausted?): %w", err)
	}

	sigBytes, err := sig.MarshalBinary()
	if err != nil {
		sk.Close()
		return nil, nil, err
	}

	// Closing flushes the key's files; read the advanced key only after that.
	if err := sk.Close(); err != nil {
		return nil, nil, fmt.Errorf("close the XMSS key: %w", err)
	}

	newPrivBytes, err := packState(keyPath)
	if err != nil {
		return nil, nil, err
	}

	return sigBytes, newPrivBytes, nil
}

func (a *xmssAdapter) Verify(pubKey []byte, message []byte, signature []byte) bool {
	valid, err := xmssmt.Verify(pubKey, signature, message)
	return err == nil && valid
}

func (a *xmssAdapter) ExtractCounter(privKey []byte) (uint64, error) {
	ws, err := ramdir.NewWorkspace()
	if err != nil {
		return 0, err
	}
	defer ws.Destroy()

	keyPath := filepath.Join(ws.MountPoint, "key")
	if err := unpackState(privKey, keyPath); err != nil {
		return 0, err
	}

	sk, _, _, err := xmssmt.LoadPrivateKey(keyPath)
	if err != nil {
		return 0, fmt.Errorf("failed to load XMSS container for rollback check: %w", err)
	}

	seqNo := uint64(sk.SeqNo())

	if err := sk.Close(); err != nil {
		return 0, fmt.Errorf("close the XMSS key: %w", err)
	}

	return seqNo, nil
}

// Package app holds PQPG's operations: one function per thing a user can
// do (generate an identity, send a file, lock a vault, sign, ...). It takes
// paths, passphrases and choices that a front end has already collected,
// does the work through internal/identity, internal/packet, internal/phantom
// and internal/openpgp-pqc, and returns results and errors. It never prompts
// or prints, so the interactive menu and later front ends share it.
//
// Every operation that writes a file creates a new one (CreateOutputFile)
// and removes it again if the operation fails, so nothing unverified or
// partial is left behind and no existing file is overwritten.
package app

import (
	"errors"
	"fmt"

	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/gh4rib/pqpg/internal/identity"
	"github.com/gh4rib/pqpg/internal/phantom"
)

// Session is an unlocked identity: its private folder unpacked into a
// phantom RAM workspace on /dev/shm and its keyring decrypted. Close it when
// done; that wipes and removes the workspace.
type Session struct {
	privDir   string
	workspace *phantom.Workspace
	Keyring   *identity.Keyring
}

// Unlock unpacks the private folder privDir into a new RAM workspace and
// decrypts its keyring with passphrase. On error nothing stays unlocked.
func Unlock(privDir string, passphrase []byte) (*Session, error) {
	ws, err := phantom.NewWorkspace()
	if err != nil {
		return nil, fmt.Errorf("RAM workspace: %w", err)
	}
	if err := phantom.UnlockVaultToRAM(privDir, ws.MountPoint); err != nil {
		ws.Destroy()
		return nil, fmt.Errorf("unpack %s into RAM: %w", privDir, err)
	}
	kr, err := identity.LoadKeyring(ws.MountPoint, string(passphrase))
	if err != nil {
		ws.Destroy()
		return nil, &AccessDeniedError{Err: err}
	}
	return &Session{privDir: privDir, workspace: ws, Keyring: kr}, nil
}

// AccessDeniedError means the keyring could not be decrypted: usually a
// wrong passphrase.
type AccessDeniedError struct{ Err error }

func (e *AccessDeniedError) Error() string { return "access denied: " + e.Err.Error() }
func (e *AccessDeniedError) Unwrap() error { return e.Err }

// Close wipes and removes the RAM workspace. Changes not saved with Commit
// are lost.
func (s *Session) Close() { s.workspace.Destroy() }

// Profile returns the unlocked identity's public profile.
func (s *Session) Profile() *identity.Profile { return &s.Keyring.Profile }

// Stateful reports whether the identity signs with LMS or XMSS.
func (s *Session) Stateful() bool {
	info, ok := crypto.PubKeyByName(s.Keyring.Profile.DSASuite)
	if ok {
		return info.Stateful
	}
	// A name outside the registry: ask the registry's router.
	_, err := crypto.NewRegistry().GetStatefulDSA(s.Keyring.Profile.DSASuite)
	return err == nil
}

// openStore opens the identity's sessions.db (address book and replay
// cache) in the workspace. Its key is derived from the KEM private key.
func (s *Session) openStore() (*identity.SessionStore, error) {
	xof, err := crypto.NewRegistry().GetXOF(s.Keyring.Profile.XOFSuite)
	if err != nil {
		return nil, fmt.Errorf("session database key: %w", err)
	}
	if _, err := xof.Write([]byte("PQPG-BoltDB-MasterKey")); err != nil {
		return nil, err
	}
	if _, err := xof.Write(s.Keyring.KEMPrivKey); err != nil {
		return nil, err
	}
	key := xof.Derive(nil, 32)
	defer crypto.Wipe(key)
	store, err := identity.OpenSessionStore(s.workspace.MountPoint, key)
	if err != nil {
		return nil, fmt.Errorf("open the session database: %w", err)
	}
	return store, nil
}

// commit writes the workspace's changed state (sessions.db) back to the
// private folder.
func (s *Session) commit() error {
	return phantom.LockRAMToVault(s.workspace.MountPoint, s.privDir)
}

// Contacts lists the address book. Keys that do not verify are left out and
// reported in hidden.
func (s *Session) Contacts() (contacts []identity.Profile, hidden *identity.InvalidContactsError, err error) {
	store, err := s.openStore()
	if err != nil {
		return nil, nil, err
	}
	defer store.Close()
	contacts, err = store.ListContacts()
	if errors.As(err, &hidden) {
		err = nil
	}
	return contacts, hidden, err
}

// ImportContact adds the public key in the public folder pubDir to the
// address book and saves the address book to the private folder. The key's
// self-signatures are verified first. If the address book already holds the
// key, its revocations are merged in and none is ever dropped
// (identity.SessionStore.ImportContact). It returns the contact as stored
// and the number of revocations added.
func (s *Session) ImportContact(pubDir string) (*identity.Profile, int, error) {
	prof, err := identity.LoadProfile(pubDir)
	if err != nil {
		return nil, 0, fmt.Errorf("load the contact's public key: %w", err)
	}
	return s.ImportContactKey(prof)
}

// ImportContactKey adds a verified public key (from InspectKey or
// identity.ParseProfile) to the address book, as ImportContact does.
func (s *Session) ImportContactKey(prof *identity.Profile) (*identity.Profile, int, error) {
	store, err := s.openStore()
	if err != nil {
		return nil, 0, err
	}
	stored, added, err := store.ImportContact(prof)
	if cerr := store.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, 0, fmt.Errorf("save the contact: %w", err)
	}
	if err := s.commit(); err != nil {
		return nil, 0, &StateNotSavedError{Err: err}
	}
	return stored, added, nil
}

// StateNotSavedError means an operation succeeded but its change to the
// identity's state (address book or replay cache) could not be written back
// to the private folder.
type StateNotSavedError struct{ Err error }

func (e *StateNotSavedError) Error() string {
	return "the identity's state could not be saved: " + e.Err.Error()
}
func (e *StateNotSavedError) Unwrap() error { return e.Err }

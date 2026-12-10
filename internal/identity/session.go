package identity

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/gh4rib/pqpg/internal/pqkey"
	"go.etcd.io/bbolt"
	"golang.org/x/crypto/sha3"
)

// SessionStore is the encrypted per-identity database (sessions.db). It holds
// the address book and the anti-replay cache. Keys are blinded with an HMAC
// and values are sealed with AES-256-GCM under masterKey, which callers derive
// from the identity's private key.
type SessionStore struct {
	db        *bbolt.DB
	masterKey []byte
}

var (
	BucketReplayCache = []byte("AntiReplayCache")
	BucketAddressBook = []byte("AddressBook")
)

func OpenSessionStore(privateFolderPath string, localMasterKey []byte) (*SessionStore, error) {
	dbPath := filepath.Join(privateFolderPath, "sessions.db")

	db, err := bbolt.Open(dbPath, 0600, &bbolt.Options{Timeout: 1 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("failed to open session database: %w", err)
	}

	err = db.Update(func(tx *bbolt.Tx) error {
		if _, err := tx.CreateBucketIfNotExists(BucketReplayCache); err != nil {
			return err
		}
		if _, err := tx.CreateBucketIfNotExists(BucketAddressBook); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to initialize database buckets: %w", err)
	}

	return &SessionStore{
		db:        db,
		masterKey: localMasterKey,
	}, nil
}

func (s *SessionStore) Close() error {
	return s.db.Close()
}

// blindIndex hashes the plaintext identifiers so the database keys reveal zero metadata.
func (s *SessionStore) blindIndex(identifier []byte) []byte {
	mac := hmac.New(sha3.New256, s.masterKey)
	mac.Write([]byte("PQPG-Blind-Index-v1"))
	mac.Write(identifier)
	return mac.Sum(nil)
}

// ErrReplay is returned for a message ID that is already in the replay cache.
var ErrReplay = errors.New("CRITICAL REPLAY ATTACK: This exact transaction token has already been decrypted on this machine")

// CheckMessage returns ErrReplay if msgID is already in the replay cache. It
// does not record msgID: call RecordMessage once the message has been
// verified, so a forged or damaged copy cannot burn the ID of the real one.
func (s *SessionStore) CheckMessage(msgID []byte) error {
	if len(msgID) == 0 {
		return errors.New("envelope is missing an anti-replay token")
	}
	return s.db.View(func(tx *bbolt.Tx) error {
		if tx.Bucket(BucketReplayCache).Get(s.blindIndex(msgID)) != nil {
			return ErrReplay
		}
		return nil
	})
}

// RecordMessage adds msgID to the replay cache, or returns ErrReplay if it
// is already there. The check and the insert are one transaction.
func (s *SessionStore) RecordMessage(msgID []byte) error {
	if len(msgID) == 0 {
		return errors.New("envelope is missing an anti-replay token")
	}
	return s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(BucketReplayCache)
		key := s.blindIndex(msgID)
		if b.Get(key) != nil {
			return ErrReplay
		}
		return b.Put(key, []byte{1})
	})
}

// ErrContactConflict is returned when the address book already holds a
// different key (another user ID or encryption subkey) under the same
// primary key fingerprint. The stored key is kept.
var ErrContactConflict = errors.New("the address book holds a different key with this fingerprint")

func (s *SessionStore) gcm() (cipher.AEAD, error) {
	block, err := aes.NewCipher(s.masterKey)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// openContact decrypts and verifies one address book entry; nil means the
// entry is unreadable or does not verify.
func openContact(gcm cipher.AEAD, v []byte) (*pqkey.Key, *Profile) {
	if len(v) < gcm.NonceSize() {
		return nil, nil
	}
	plaintext, err := gcm.Open(nil, v[:gcm.NonceSize()], v[gcm.NonceSize():], nil)
	if err != nil {
		return nil, nil
	}
	key, err := pqkey.Parse(plaintext)
	if err != nil {
		return nil, nil
	}
	prof, err := ProfileFromKey(key)
	if err != nil {
		return key, nil
	}
	return key, prof
}

// ImportContact AES-GCM encrypts the profile's v2 key (binary) and stores
// it in the address book under its blinded fingerprint. The profile was
// verified when it was made (ProfileFromKey).
//
// Revocations are never lost: if the address book already holds this key,
// the stored copy is kept and the revocations of prof that verify against
// it are added (pqkey.Key.Merge), so importing an older copy of a revoked
// key leaves it revoked. ImportContact returns the profile as stored and
// the number of revocations added. A stored entry that does not decrypt or
// verify is replaced. A different key under the same fingerprint is
// refused (ErrContactConflict).
func (s *SessionStore) ImportContact(prof *Profile) (stored *Profile, added int, err error) {
	gcm, err := s.gcm()
	if err != nil {
		return nil, 0, err
	}
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(BucketAddressBook)
		// The blinded fingerprint is the database key.
		id := s.blindIndex([]byte(prof.Fingerprint))
		stored, added = prof, len(prof.Key.Revocations)
		if v := b.Get(id); v != nil {
			if have, haveProf := openContact(gcm, v); haveProf != nil {
				merged := *have
				merged.Revocations = append([]*pqkey.Signature(nil), have.Revocations...)
				merged.DirectSigs = append([]*pqkey.Signature(nil), have.DirectSigs...)
				n, err := merged.Merge(prof.Key)
				if err != nil {
					return fmt.Errorf("%w (%s): %w", ErrContactConflict, prof.Fingerprint, err)
				}
				if stored, err = ProfileFromKey(&merged); err != nil {
					return err
				}
				added = n
			}
		}
		nonce := make([]byte, gcm.NonceSize())
		if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
			return err
		}
		return b.Put(id, gcm.Seal(nonce, nonce, stored.Key.Encode(), nil))
	})
	if err != nil {
		return nil, 0, err
	}
	return stored, added, nil
}

// InvalidContactsError reports address book entries that ListContacts left
// out: entries that would not decrypt or parse, and keys that no longer
// verify.
type InvalidContactsError struct {
	Unreadable int
	Forged     []string // user IDs
}

func (e *InvalidContactsError) Error() string {
	return fmt.Sprintf("address book: %d unreadable entries, %d keys that do not verify (%s)",
		e.Unreadable, len(e.Forged), strings.Join(e.Forged, ", "))
}

// ListContacts decrypts the address book and returns the keys that
// verify. If any entry was left out it also returns an
// *InvalidContactsError, together with the valid contacts.
func (s *SessionStore) ListContacts() ([]Profile, error) {
	var contacts []Profile
	invalid := &InvalidContactsError{}

	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(BucketAddressBook)
		c := b.Cursor()

		gcm, err := s.gcm()
		if err != nil {
			return err
		}

		for k, v := c.First(); k != nil; k, v = c.Next() {
			key, prof := openContact(gcm, v)
			switch {
			case key == nil:
				invalid.Unreadable++
			case prof == nil:
				invalid.Forged = append(invalid.Forged, key.UserID)
			default:
				contacts = append(contacts, *prof)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if invalid.Unreadable > 0 || len(invalid.Forged) > 0 {
		return contacts, invalid
	}
	return contacts, nil
}

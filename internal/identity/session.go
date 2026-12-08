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
	BucketAddressBook = []byte("AddressBookV2")

	// legacyBuckets are deleted from older databases: Double Ratchet session
	// state, including ephemeral private keys (the ratchet was removed), and
	// the v1 address book of JSON profiles (v1 identities are not supported).
	legacyBuckets = [][]byte{[]byte("DoubleRatchetSessions"), []byte("AddressBook")}
)

func OpenSessionStore(privateFolderPath string, localMasterKey []byte) (*SessionStore, error) {
	dbPath := filepath.Join(privateFolderPath, "sessions.db")

	db, err := bbolt.Open(dbPath, 0600, &bbolt.Options{Timeout: 1 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("failed to open session database: %w", err)
	}

	err = db.Update(func(tx *bbolt.Tx) error {
		for _, name := range legacyBuckets {
			if tx.Bucket(name) != nil {
				if err := tx.DeleteBucket(name); err != nil {
					return err
				}
			}
		}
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

// ImportContact AES-GCM encrypts the profile's v2 key (binary) and stores
// it in the address book under its blinded fingerprint. The profile was
// verified when it was made (ProfileFromKey).
func (s *SessionStore) ImportContact(prof *Profile) error {
	plaintext := prof.Key.Encode()

	block, err := aes.NewCipher(s.masterKey)
	if err != nil {
		return err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return err
	}

	ciphertext := gcm.Seal(nonce, nonce, plaintext, nil)

	return s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(BucketAddressBook)
		// We use the blinded fingerprint as the database key
		return b.Put(s.blindIndex([]byte(prof.Fingerprint)), ciphertext)
	})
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

		block, err := aes.NewCipher(s.masterKey)
		if err != nil {
			return err
		}

		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return err
		}

		for k, v := c.First(); k != nil; k, v = c.Next() {
			if len(v) < gcm.NonceSize() {
				invalid.Unreadable++
				continue
			}
			nonce, actualCiphertext := v[:gcm.NonceSize()], v[gcm.NonceSize():]
			plaintext, err := gcm.Open(nil, nonce, actualCiphertext, nil)
			if err != nil {
				invalid.Unreadable++
				continue
			}

			key, err := pqkey.Parse(plaintext)
			if err != nil {
				invalid.Unreadable++
				continue
			}
			prof, err := ProfileFromKey(key)
			if err != nil {
				invalid.Forged = append(invalid.Forged, key.UserID)
				continue
			}
			contacts = append(contacts, *prof)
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

package identity

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"time"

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

	// legacyBucketRatchet held Double Ratchet session state, including
	// ephemeral private keys. The ratchet was removed; OpenSessionStore
	// deletes this bucket from older databases.
	legacyBucketRatchet = []byte("DoubleRatchetSessions")
)

func OpenSessionStore(privateFolderPath string, localMasterKey []byte) (*SessionStore, error) {
	dbPath := filepath.Join(privateFolderPath, "sessions.db")

	db, err := bbolt.Open(dbPath, 0600, &bbolt.Options{Timeout: 1 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("failed to open session database: %w", err)
	}

	err = db.Update(func(tx *bbolt.Tx) error {
		if tx.Bucket(legacyBucketRatchet) != nil {
			if err := tx.DeleteBucket(legacyBucketRatchet); err != nil {
				return err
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

func (s *SessionStore) CheckAndCacheMessage(msgID []byte) error {
	if len(msgID) == 0 {
		return errors.New("envelope is missing an anti-replay token")
	}

	return s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(BucketReplayCache)
		blindedMsgID := s.blindIndex(msgID)

		if b.Get(blindedMsgID) != nil {
			return errors.New("CRITICAL REPLAY ATTACK: This exact transaction token has already been decrypted on this machine")
		}
		return b.Put(blindedMsgID, []byte{1})
	})
}

// ImportContact AES-GCM encrypts a public profile and stores it in the Address Book bucket.
func (s *SessionStore) ImportContact(prof *Profile) error {
	plaintext, err := json.Marshal(prof)
	if err != nil {
		return err
	}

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

// ListContacts decrypts all profiles currently saved in the Address Book.
func (s *SessionStore) ListContacts() ([]Profile, error) {
	var contacts []Profile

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
				continue
			}
			nonce, actualCiphertext := v[:gcm.NonceSize()], v[gcm.NonceSize():]
			plaintext, err := gcm.Open(nil, nonce, actualCiphertext, nil)
			if err != nil {
				continue
			} // Skip corrupt entries silently

			var prof Profile
			if err := json.Unmarshal(plaintext, &prof); err == nil {
				contacts = append(contacts, prof)
			}
		}
		return nil
	})
	return contacts, err
}

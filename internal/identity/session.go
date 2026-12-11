package identity

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/gh4rib/pqpg/internal/pqkey"
	"go.etcd.io/bbolt"
	"golang.org/x/crypto/sha3"
)

// SessionStore is the encrypted per-identity database (sessions.db). It holds
// the address book and the anti-replay cache. Keys are blinded with an HMAC
// and values are sealed with AES-256-GCM under masterKey, which callers derive
// from the identity's private key. The store owns its copy of masterKey.
type SessionStore struct {
	db        *bbolt.DB
	masterKey []byte
}

var (
	BucketReplayCache = []byte("AntiReplayCache")
	BucketAddressBook = []byte("AddressBook")

	// bucketFormat marks a database whose entries are under its real
	// master key (see ErrLegacySessionStore).
	bucketFormat  = []byte("Format")
	formatKey     = []byte("version")
	formatVersion = []byte{2}
)

// masterKeySize is the length of a session store's master key.
const masterKeySize = 32

const sessionFile = "sessions.db"

// ErrLegacySessionStore means sessions.db was written by PQPG 2.0.0 or
// 2.1.0, which wiped the master key before using it: every entry is under
// an all-zero key, so anyone can read or forge it. UpgradeSessionStore
// converts it.
var ErrLegacySessionStore = errors.New("sessions.db was written by PQPG 2.0.0 or 2.1.0 without protection")

// OpenSessionStore opens or creates the sessions.db in privateFolderPath.
// It copies localMasterKey (32 octets), so the caller may wipe its own. A
// database of PQPG 2.0.0 or 2.1.0 is refused with ErrLegacySessionStore.
func OpenSessionStore(privateFolderPath string, localMasterKey []byte) (*SessionStore, error) {
	return openSessionFile(filepath.Join(privateFolderPath, sessionFile), localMasterKey)
}

func openSessionFile(dbPath string, localMasterKey []byte) (*SessionStore, error) {
	if len(localMasterKey) != masterKeySize || isZero(localMasterKey) {
		return nil, errors.New("invalid session database key")
	}
	db, err := bbolt.Open(dbPath, 0600, &bbolt.Options{Timeout: 1 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("failed to open session database: %w", err)
	}

	err = db.Update(func(tx *bbolt.Tx) error {
		format := tx.Bucket(bucketFormat)
		if format == nil {
			if tx.Bucket(BucketReplayCache) != nil || tx.Bucket(BucketAddressBook) != nil {
				return ErrLegacySessionStore
			}
			if format, err = tx.CreateBucket(bucketFormat); err != nil {
				return err
			}
			if err := format.Put(formatKey, formatVersion); err != nil {
				return err
			}
		}
		if v := format.Get(formatKey); !bytes.Equal(v, formatVersion) {
			return fmt.Errorf("unknown session database version %x", v)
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
		masterKey: bytes.Clone(localMasterKey),
	}, nil
}

// Close closes the database and wipes the store's copy of the master key.
func (s *SessionStore) Close() error {
	crypto.Wipe(s.masterKey)
	return s.db.Close()
}

func isZero(b []byte) bool {
	return subtle.ConstantTimeCompare(b, make([]byte, len(b))) == 1
}

// UpgradeSessionStore converts the legacy sessions.db in privateFolderPath
// (see ErrLegacySessionStore) to localMasterKey and returns the number of
// entries its address book has. The entries of a legacy database are not
// authenticated: whoever could write the file could add contacts, so the
// user should check their fingerprints. The new database is a new file, as
// bbolt leaves deleted entries in the old one. The replay cache is kept.
func UpgradeSessionStore(privateFolderPath string, localMasterKey []byte) (contacts int, err error) {
	path := filepath.Join(privateFolderPath, sessionFile)
	tmp := path + ".upgrade"
	if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	old, err := bbolt.Open(path, 0600, &bbolt.Options{Timeout: 1 * time.Second, ReadOnly: true})
	if err != nil {
		return 0, fmt.Errorf("failed to open session database: %w", err)
	}
	defer old.Close()
	s, err := openSessionFile(tmp, localMasterKey)
	if err != nil {
		return 0, err
	}
	defer func() {
		if err != nil {
			os.Remove(tmp)
		}
	}()
	err = old.View(func(from *bbolt.Tx) error {
		if from.Bucket(bucketFormat) != nil {
			return errors.New("sessions.db is already upgraded")
		}
		return s.db.Update(func(to *bbolt.Tx) (err error) {
			contacts, err = s.convert(from, to)
			return err
		})
	})
	if cerr := s.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return 0, err
	}
	return contacts, os.Rename(tmp, path)
}

// convert copies the entries of a legacy database to the store.
func (s *SessionStore) convert(from, to *bbolt.Tx) (contacts int, err error) {
	legacy := &SessionStore{masterKey: make([]byte, masterKeySize)}
	legacyGCM, err := legacy.gcm()
	if err != nil {
		return 0, err
	}
	gcm, err := s.gcm()
	if err != nil {
		return 0, err
	}
	if b := from.Bucket(BucketReplayCache); b != nil {
		// The message IDs are not known, only their blinded form; it is
		// blinded again, and seen() looks for that too.
		if err := b.ForEach(func(k, v []byte) error {
			return to.Bucket(BucketReplayCache).Put(s.blindIndex(k), v)
		}); err != nil {
			return 0, err
		}
	}
	b := from.Bucket(BucketAddressBook)
	if b == nil {
		return 0, nil
	}
	err = b.ForEach(func(k, v []byte) error {
		contacts++
		id, n := s.blindIndex(k), legacyGCM.NonceSize()
		if len(v) >= n {
			if plain, err := legacyGCM.Open(nil, v[:n], v[n:], nil); err == nil {
				if key, err := pqkey.Parse(plain); err == nil {
					if prof, err := ProfileFromKey(key); err == nil {
						id = s.blindIndex([]byte(prof.Fingerprint))
					}
				}
				nonce := make([]byte, gcm.NonceSize())
				if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
					return err
				}
				v = gcm.Seal(nonce, nonce, plain, nil)
			}
		}
		// An entry that does not decrypt is kept, so ListContacts still
		// reports it.
		return to.Bucket(BucketAddressBook).Put(id, v)
	})
	return contacts, err
}

// seen reports whether msgID is in the replay cache b, recorded by this
// version or carried over from a legacy database.
func (s *SessionStore) seen(b *bbolt.Bucket, msgID []byte) bool {
	legacy := &SessionStore{masterKey: make([]byte, masterKeySize)}
	return b.Get(s.blindIndex(msgID)) != nil || b.Get(s.blindIndex(legacy.blindIndex(msgID))) != nil
}

// blindIndex hashes an identifier under the master key, so the database keys
// do not show contacts' fingerprints or message IDs.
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
		if s.seen(tx.Bucket(BucketReplayCache), msgID) {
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
		if s.seen(b, msgID) {
			return ErrReplay
		}
		return b.Put(s.blindIndex(msgID), []byte{1})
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

// Package openpgp_pqc is PQPG's OpenPGP engine. It produces and reads
// standard OpenPGP v6 messages (RFC 9580) with the post-quantum composite
// algorithms of RFC 9980 (draft-ietf-openpgp-pqc), through ProtonMail's
// gopenpgp v3, so its files interoperate with other implementations of those
// standards.
//
// The engine is post-quantum only: every key it uses, for encryption,
// decryption, signing or verification, must consist solely of the RFC 9980
// algorithms (see RequirePostQuantum). Classical OpenPGP keys are refused.
package openpgp_pqc

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/ProtonMail/gopenpgp/v3/crypto"
	"github.com/ProtonMail/gopenpgp/v3/profile"
	"github.com/gh4rib/pqpg/internal/spool"
)

// MaxMessageSize is the largest decompressed message DecryptAndVerify accepts
// (8 GiB). Anyone can encrypt to a public key, and an OpenPGP message is
// decompressed before its signature can be checked, so without a limit a
// small forged message could fill the disk.
const MaxMessageSize int64 = 8 << 30

// The RFC 9980 algorithm IDs, by use.
var (
	pqSigningAlgorithms = map[packet.PublicKeyAlgorithm]string{
		packet.PubKeyAlgoMldsa65Ed25519:  "ML-DSA-65+Ed25519",
		packet.PubKeyAlgoMldsa87Ed448:    "ML-DSA-87+Ed448",
		packet.PubKeyAlgoSlhdsaShake128s: "SLH-DSA-SHAKE-128s",
		packet.PubKeyAlgoSlhdsaShake128f: "SLH-DSA-SHAKE-128f",
		packet.PubKeyAlgoSlhdsaShake256s: "SLH-DSA-SHAKE-256s",
	}
	pqEncryptionAlgorithms = map[packet.PublicKeyAlgorithm]string{
		packet.PubKeyAlgoMlkem768X25519: "ML-KEM-768+X25519",
		packet.PubKeyAlgoMlkem1024X448:  "ML-KEM-1024+X448",
	}
)

// ErrNotPostQuantum is returned for a key that contains a classical (not
// post-quantum) primary key or subkey.
var ErrNotPostQuantum = errors.New("key is not post-quantum: this engine accepts only RFC 9980 keys (ML-DSA/SLH-DSA signing key, ML-KEM encryption subkeys)")

// RequirePostQuantum returns ErrNotPostQuantum unless the primary key uses an
// RFC 9980 signature algorithm and every subkey uses an RFC 9980 signature or
// encryption algorithm. Expired and revoked subkeys are checked too, so a key
// is judged by everything it contains, not only by what is usable today.
func RequirePostQuantum(key *crypto.Key) error {
	entity := key.GetEntity()
	if entity == nil || entity.PrimaryKey == nil {
		return errors.New("invalid key: no primary key")
	}
	if _, ok := pqSigningAlgorithms[entity.PrimaryKey.PubKeyAlgo]; !ok {
		return fmt.Errorf("%w (primary key algorithm %d)", ErrNotPostQuantum, entity.PrimaryKey.PubKeyAlgo)
	}
	for _, sub := range entity.Subkeys {
		algo := sub.PublicKey.PubKeyAlgo
		if _, ok := pqSigningAlgorithms[algo]; ok {
			continue
		}
		if _, ok := pqEncryptionAlgorithms[algo]; ok {
			continue
		}
		return fmt.Errorf("%w (subkey algorithm %d)", ErrNotPostQuantum, algo)
	}
	return nil
}

// Algorithms describes the algorithms of a key, e.g.
// "ML-DSA-65+Ed25519 / ML-KEM-768+X25519". Unknown algorithms are shown by ID.
func Algorithms(key *crypto.Key) string {
	name := func(a packet.PublicKeyAlgorithm) string {
		if n, ok := pqSigningAlgorithms[a]; ok {
			return n
		}
		if n, ok := pqEncryptionAlgorithms[a]; ok {
			return n
		}
		return fmt.Sprintf("algorithm %d", a)
	}
	entity := key.GetEntity()
	if entity == nil || entity.PrimaryKey == nil {
		return "invalid key"
	}
	s := name(entity.PrimaryKey.PubKeyAlgo)
	for _, sub := range entity.Subkeys {
		s += " / " + name(sub.PublicKey.PubKeyAlgo)
	}
	return s
}

// OpenPGPEngine runs OpenPGP operations with Proton's PQC profile: v6 keys,
// AES-256 in AEAD (GCM) mode, Argon2 passphrase protection, SHA-512. It does
// not compress the messages it writes, as RFC 9580 advises; it still reads
// compressed messages, up to MaxMessageSize.
type OpenPGPEngine struct {
	pgp            *crypto.PGPHandle
	prof           *profile.Custom
	maxMessageSize int64
}

// NewEngine returns an engine using gopenpgp's PQC profile.
func NewEngine() *OpenPGPEngine {
	p := profile.PQC()
	return &OpenPGPEngine{pgp: crypto.PGPWithProfile(p), prof: p, maxMessageSize: MaxMessageSize}
}

// PublicKey parses an armored or binary public key (a private key is also
// accepted; only its public part is used) and checks that it is post-quantum.
func PublicKey(data []byte) (*crypto.Key, error) {
	key, err := crypto.NewKey(data)
	if err != nil {
		return nil, fmt.Errorf("cannot read public key: %w", err)
	}
	if err := RequirePostQuantum(key); err != nil {
		return nil, err
	}
	return key, nil
}

// privateKey parses and unlocks a private key and checks that it is
// post-quantum. The caller must call ClearPrivateParams on the result.
func privateKey(data, passphrase []byte) (*crypto.Key, error) {
	key, err := crypto.NewPrivateKeyFromArmored(string(data), passphrase)
	if err != nil {
		return nil, fmt.Errorf("cannot unlock private key (wrong passphrase or not a private key): %w", err)
	}
	if err := RequirePostQuantum(key); err != nil {
		key.ClearPrivateParams()
		return nil, err
	}
	return key, nil
}

// EncryptOptions selects who can read a message and who signs it.
type EncryptOptions struct {
	// Recipients are post-quantum public keys (armored or binary).
	Recipients [][]byte
	// Password, if set, also lets anyone who knows it decrypt (SKESK v6,
	// Argon2 and AES-256-GCM).
	Password []byte
	// SignerPriv signs the message when set; Passphrase unlocks it.
	SignerPriv, Passphrase []byte
	// EncryptToSigner adds the signer's own key as a recipient, so the
	// sender can read the message later.
	EncryptToSigner bool
}

// Encrypt writes an armored OpenPGP message with in's contents to out,
// readable by every recipient and by anyone with the password, and signed
// by the signer if one is given. Every key must be post-quantum and valid
// now (gopenpgp refuses expired and revoked keys). At least one recipient
// or a password is required.
func (e *OpenPGPEngine) Encrypt(in io.Reader, out io.Writer, opts EncryptOptions) error {
	var (
		ring *crypto.KeyRing
		err  error
	)
	add := func(k *crypto.Key) error {
		if ring == nil {
			ring, err = crypto.NewKeyRing(k)
			return err
		}
		return ring.AddKey(k)
	}
	for i, data := range opts.Recipients {
		k, err := PublicKey(data)
		if err != nil {
			return fmt.Errorf("recipient %d: %w", i+1, err)
		}
		if err := add(k); err != nil {
			return fmt.Errorf("recipient %d: %w", i+1, err)
		}
	}
	builder := e.pgp.Encryption()
	if opts.SignerPriv != nil {
		signer, err := privateKey(opts.SignerPriv, opts.Passphrase)
		if err != nil {
			return err
		}
		defer signer.ClearPrivateParams()
		if opts.EncryptToSigner {
			self, err := signer.ToPublic()
			if err != nil {
				return err
			}
			if err := add(self); err != nil {
				return err
			}
		}
		builder = builder.SigningKey(signer)
	} else if opts.EncryptToSigner {
		return errors.New("encrypt to signer: no signer given")
	}
	if ring == nil && len(opts.Password) == 0 {
		return errors.New("a recipient or a password is required")
	}
	if ring != nil {
		builder = builder.Recipients(ring)
	}
	if err := checkAES256Recipients(ring, time.Now()); err != nil {
		return err
	}
	if len(opts.Password) > 0 {
		// gopenpgp zeroes the password when the handle is cleared; give it
		// a copy so the caller's slice stays the caller's to wipe.
		builder = builder.Password(bytes.Clone(opts.Password))
	}
	enc, err := builder.New()
	if err != nil {
		return err
	}
	defer enc.ClearPrivateParams()
	w, err := enc.EncryptingWriter(out, crypto.Armor)
	if err != nil {
		return err
	}
	if _, err := io.Copy(w, in); err != nil {
		return err
	}
	return w.Close()
}

// EncryptAndSign encrypts in to the recipient's public key, signed with the
// sender's private key (see Encrypt).
func (e *OpenPGPEngine) EncryptAndSign(in io.Reader, out io.Writer, recipientPub, senderPriv, passphrase []byte) error {
	return e.Encrypt(in, out, EncryptOptions{Recipients: [][]byte{recipientPub}, SignerPriv: senderPriv, Passphrase: passphrase})
}

// DecryptOptions selects how a message is decrypted and whose signature it
// must carry.
type DecryptOptions struct {
	// PrivateKey and Passphrase decrypt a message encrypted to that key.
	PrivateKey, Passphrase []byte
	// Password decrypts a password-encrypted message instead.
	Password []byte
	// Senders are the public keys the signature must verify against; one
	// of them must have signed.
	Senders [][]byte
	// AllowUnsigned skips signature verification. It is accepted only
	// with Password and no Senders: the AEAD then proves only that the
	// message was made by someone who knows the password.
	AllowUnsigned bool
}

// ErrUnsignedNotAllowed is returned when AllowUnsigned is used other than
// with a password and no senders.
var ErrUnsignedNotAllowed = errors.New("an unsigned message can only be opened with a password, without sender keys")

// Decrypt decrypts an OpenPGP message (armored or binary) and, unless
// AllowUnsigned, checks that one of the senders signed it. Keys must be
// post-quantum.
//
// The plaintext is held in an encrypted spool until the whole message has
// been read, its integrity checked and its signature verified; out
// receives nothing if any of that fails. Messages that decompress to more
// than MaxMessageSize are refused.
func (e *OpenPGPEngine) Decrypt(in io.Reader, out io.Writer, opts DecryptOptions) error {
	if opts.AllowUnsigned && (len(opts.Password) == 0 || len(opts.Senders) > 0 || opts.PrivateKey != nil) {
		return ErrUnsignedNotAllowed
	}
	if !opts.AllowUnsigned && len(opts.Senders) == 0 {
		return errors.New("a sender key is required to verify the signature")
	}
	if (opts.PrivateKey == nil) == (len(opts.Password) == 0) {
		return errors.New("give either a private key or a password")
	}

	// RetrieveSessionKey makes gopenpgp report the cipher, so AES-128 is
	// refused before any plaintext is read (ErrAES128).
	builder := e.pgp.Decryption().MaxDecompressedMessageSize(e.maxMessageSize).RetrieveSessionKey()
	if len(opts.Senders) > 0 {
		var senders *crypto.KeyRing
		for i, data := range opts.Senders {
			k, err := PublicKey(data)
			if err != nil {
				return fmt.Errorf("sender %d: %w", i+1, err)
			}
			if senders == nil {
				senders, err = crypto.NewKeyRing(k)
			} else {
				err = senders.AddKey(k)
			}
			if err != nil {
				return err
			}
		}
		builder = builder.VerificationKeys(senders)
	}
	if opts.PrivateKey != nil {
		me, err := privateKey(opts.PrivateKey, opts.Passphrase)
		if err != nil {
			return err
		}
		defer me.ClearPrivateParams()
		builder = builder.DecryptionKey(me)
	} else {
		builder = builder.Password(bytes.Clone(opts.Password)) // cleared by dec.ClearPrivateParams
	}
	dec, err := builder.New()
	if err != nil {
		return err
	}
	defer dec.ClearPrivateParams()
	r, err := dec.DecryptingReader(in, crypto.Auto)
	if err != nil {
		return fmt.Errorf("decryption failed: %w", err)
	}
	if err := checkNotAES128(r.SessionKey()); err != nil {
		return err
	}

	held, err := spool.New()
	if err != nil {
		return err
	}
	defer held.Close()
	if _, err := io.Copy(held, r); err != nil {
		return fmt.Errorf("decryption failed: %w", err)
	}
	if !opts.AllowUnsigned {
		result, err := r.VerifySignature()
		if err != nil {
			return fmt.Errorf("signature verification failed: %w", err)
		}
		if sigErr := result.SignatureError(); sigErr != nil {
			return fmt.Errorf("signature verification failed: %w", sigErr)
		}
	}

	plain, err := held.Reader()
	if err != nil {
		return err
	}
	_, err = io.Copy(out, plain)
	return err
}

// DecryptAndVerify decrypts a message with the recipient's private key and
// checks that the sender signed it (see Decrypt).
func (e *OpenPGPEngine) DecryptAndVerify(in io.Reader, out io.Writer, myPriv, passphrase, senderPub []byte) error {
	return e.Decrypt(in, out, DecryptOptions{PrivateKey: myPriv, Passphrase: passphrase, Senders: [][]byte{senderPub}})
}

// SignCleartext returns an armored cleartext-signed message (RFC 9580
// section 7) over message, signed with a post-quantum private key.
func (e *OpenPGPEngine) SignCleartext(message, myPriv, passphrase []byte) ([]byte, error) {
	key, err := privateKey(myPriv, passphrase)
	if err != nil {
		return nil, err
	}
	defer key.ClearPrivateParams()
	signer, err := e.pgp.Sign().SigningKey(key).New()
	if err != nil {
		return nil, err
	}
	defer signer.ClearPrivateParams()
	return signer.SignCleartext(message)
}

const cleartextHeader = "-----BEGIN PGP SIGNED MESSAGE-----"

// VerifyCleartext checks a cleartext-signed message against the sender's
// public key and returns the text that was signed. Callers must show that
// text, not the input: anything outside the signed block is not covered by
// the signature. For the same reason input with text before the block, or
// after it, is refused.
func (e *OpenPGPEngine) VerifyCleartext(signedMessage, senderPub []byte) ([]byte, error) {
	if !bytes.HasPrefix(bytes.TrimLeft(signedMessage, " \t\r\n"), []byte(cleartextHeader)) {
		return nil, errors.New("not a cleartext-signed message, or it has unsigned text before the signed block")
	}
	sender, err := PublicKey(senderPub)
	if err != nil {
		return nil, fmt.Errorf("sender: %w", err)
	}
	verifier, err := e.pgp.Verify().VerificationKey(sender).New()
	if err != nil {
		return nil, err
	}
	result, err := verifier.VerifyCleartext(signedMessage)
	if err != nil {
		return nil, err
	}
	if sigErr := result.SignatureError(); sigErr != nil {
		return nil, fmt.Errorf("signature verification failed: %w", sigErr)
	}
	return result.Cleartext(), nil
}

// SignDetached reads data and writes an armored detached signature over it
// to out, signed with a post-quantum private key.
func (e *OpenPGPEngine) SignDetached(data io.Reader, out io.Writer, myPriv, passphrase []byte) error {
	key, err := privateKey(myPriv, passphrase)
	if err != nil {
		return err
	}
	defer key.ClearPrivateParams()
	signer, err := e.pgp.Sign().SigningKey(key).Detached().New()
	if err != nil {
		return err
	}
	defer signer.ClearPrivateParams()
	w, err := signer.SigningWriter(out, crypto.Armor)
	if err != nil {
		return err
	}
	if _, err := io.Copy(w, data); err != nil {
		return err
	}
	return w.Close()
}

// VerifyDetached reads data and checks the detached signature (armored or
// binary) over it against the sender's post-quantum public key.
func (e *OpenPGPEngine) VerifyDetached(data, signature io.Reader, senderPub []byte) error {
	sender, err := PublicKey(senderPub)
	if err != nil {
		return fmt.Errorf("sender: %w", err)
	}
	verifier, err := e.pgp.Verify().VerificationKey(sender).New()
	if err != nil {
		return err
	}
	r, err := verifier.VerifyingReader(data, signature, crypto.Auto)
	if err != nil {
		return fmt.Errorf("cannot read signature: %w", err)
	}
	result, err := r.DiscardAllAndVerifySignature()
	if err != nil {
		return fmt.Errorf("signature verification failed: %w", err)
	}
	if sigErr := result.SignatureError(); sigErr != nil {
		return fmt.Errorf("signature verification failed: %w", sigErr)
	}
	return nil
}

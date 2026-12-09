package packet

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/gh4rib/pqpg/internal/identity"
	"github.com/gh4rib/pqpg/internal/pqkey"
	"github.com/gh4rib/pqpg/internal/spool"
)

// Messages and vaults are format v4 (internal/pqkey/message.go): OpenPGP
// packets, armored as PQPG MESSAGE. Earlier envelopes (v3) and vaults (v3)
// are not read (clean break decided by the owner, 2026-12-10).

// ErrStatefulSigner is returned when an LMS or XMSS identity tries to sign a
// message: stateful keys only make stateful detached signatures, which keep
// their one-time index safe.
var ErrStatefulSigner = errors.New("stateful (LMS/XMSS) identities cannot sign messages; use stateful detached signatures")

// ErrUnknownSigner is returned when a message's signer is not among the
// known keys.
var ErrUnknownSigner = errors.New("the message is signed by a key you do not have: import the sender's public key first")

// compressionID maps a compression name ("None", "Gzip", "Zstd"; "" means
// none) to its registry ID.
func compressionID(name string) (crypto.CompressionAlgo, error) {
	if name == "" {
		name = "None"
	}
	c, ok := crypto.CompressionByName(name)
	if !ok || c.Status == crypto.Retired {
		return 0, fmt.Errorf("unsupported compression %q", name)
	}
	return c.ID, nil
}

// defaultAEAD is implicitly at the end of every key's AEAD preferences, as
// RFC 9580 (section 9.6) puts its mandatory algorithm at the end of every
// list: every PQPG build implements it, so senders can fall back to it
// when recipients share no preference.
func defaultAEAD() crypto.AEADAlgo {
	gcm, ok := crypto.AEADByName("AES-256-GCM")
	if !ok {
		panic("packet: AES-256-GCM missing from the AEAD registry")
	}
	return gcm.ID
}

// acceptedAEADs is a key's AEAD preferences with the implicit default.
func acceptedAEADs(p *identity.Profile) []crypto.AEADAlgo {
	list := slices.Clone(p.Info.AEAD)
	if !slices.Contains(list, defaultAEAD()) {
		list = append(list, defaultAEAD())
	}
	return list
}

// messageAEAD picks the AEAD of a message to recipients: the first of the
// first recipient's preferences that every recipient accepts (see
// acceptedAEADs), so a single recipient always gets its first preference.
func messageAEAD(recipients []*identity.Profile) crypto.AEADAlgo {
	for _, a := range acceptedAEADs(recipients[0]) {
		all := true
		for _, r := range recipients[1:] {
			all = all && slices.Contains(acceptedAEADs(r), a)
		}
		if all {
			return a
		}
	}
	return defaultAEAD()
}

// Seal encrypts in to every recipient and signs it with myKr, writing an
// armored PQPG MESSAGE to out. The signature (inside the encryption) covers
// the content and names every recipient, so no recipient can re-encrypt it
// to someone else; the recipients' encryption-subkey fingerprints are the
// only cleartext metadata. Neither the sender's nor any recipient's key may
// be revoked or expired, and stateful (LMS/XMSS) keys cannot sign messages.
func Seal(in io.Reader, out io.Writer, myKr *identity.Keyring, recipients []*identity.Profile, compression string) error {
	if len(recipients) == 0 {
		return errors.New("no recipient")
	}
	comp, err := compressionID(compression)
	if err != nil {
		return err
	}
	if err := checkUsable(&myKr.Profile, "your"); err != nil {
		return err
	}
	keys := make([]*pqkey.Key, len(recipients))
	for i, r := range recipients {
		if err := checkUsable(r, "the recipient's"); err != nil {
			return err
		}
		keys[i] = r.Key
	}
	dsa, err := crypto.NewRegistry().GetDSA(myKr.Profile.DSASuite)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrStatefulSigner, err)
	}
	w, err := pqkey.Encrypt(out, pqkey.EncryptParams{
		Recipients: keys, AEAD: messageAEAD(recipients), Compression: comp,
		Signer: myKr.Profile.Key.Primary,
		Sign:   func(m []byte) ([]byte, error) { return dsa.Sign(myKr.DSAPrivKey, m) },
		Armor:  true,
	})
	if err != nil {
		return err
	}
	if _, err := io.Copy(w, in); err != nil {
		return fmt.Errorf("reading input: %w", err)
	}
	return w.Close()
}

// Opened describes a verified message.
type Opened struct {
	Signer *identity.Profile
	At     time.Time // the signature's creation time
}

// Open decrypts and verifies a message to receiverKr and writes its content
// to out. The signer must be one of senders (receiverKr's own key counts
// too) and its key valid at the signed time (not expired, no revocation
// voiding it); the message must name receiverKr as a recipient and use an
// AEAD receiverKr's key accepts (its preferences or AES-256-GCM).
//
// Content is held in an encrypted spool until everything verified. The
// message ID is checked against sessionStore's replay cache before
// decryption and recorded only after the signature verified, immediately
// before out receives anything, so a forged copy cannot block the real one.
// Nothing is written to out unless Open returns nil, except when writing to
// out itself fails; callers must still discard out on any error.
func Open(in io.Reader, out io.Writer, sessionStore *identity.SessionStore, receiverKr *identity.Keyring, senders []*identity.Profile) (*Opened, error) {
	known := append([]*identity.Profile{&receiverKr.Profile}, senders...)
	var signer *identity.Profile
	payload, err := spool.New()
	if err != nil {
		return nil, err
	}
	defer payload.Close()
	info, err := pqkey.Decrypt(in, payload, pqkey.DecryptParams{
		Key: receiverKr.Profile.Key, Secret: receiverKr.KEMPrivKey, AEADs: acceptedAEADs(&receiverKr.Profile),
		CheckID: sessionStore.CheckMessage,
		Signer: func(fp pqkey.Fingerprint) (pqkey.PublicKey, error) {
			for _, p := range known {
				if p.Info.Fingerprint == fp {
					signer = p
					return p.Key.Primary, nil
				}
			}
			return pqkey.PublicKey{}, fmt.Errorf("%w (%s)", ErrUnknownSigner, fp)
		},
	})
	if err != nil {
		return nil, err
	}
	at := info.Signature.Created.Unix()
	if err := checkSignedAt(signer, at); err != nil {
		return nil, err
	}
	r, err := payload.Reader()
	if err != nil {
		return nil, err
	}
	if err := sessionStore.RecordMessage(info.ID); err != nil {
		return nil, err
	}
	if _, err := io.Copy(out, r); err != nil {
		return nil, err
	}
	return &Opened{Signer: signer, At: info.Signature.Created}, nil
}

// VaultSeal encrypts in for myKr alone, writing an armored vault to out: the
// session key is wrapped under a key derived from myKr's KEM private key
// (see pqkey.VaultKey), so only the same identity can open it. The vault
// uses the key's first AEAD preference.
func VaultSeal(in io.Reader, out io.Writer, myKr *identity.Keyring, compression string) error {
	comp, err := compressionID(compression)
	if err != nil {
		return err
	}
	if err := checkUsable(&myKr.Profile, "your"); err != nil {
		return err
	}
	w, err := pqkey.SealVault(out, myKr.Profile.Info.Fingerprint, myKr.KEMPrivKey, myKr.Profile.Info.AEAD[0], comp, true)
	if err != nil {
		return err
	}
	if _, err := io.Copy(w, in); err != nil {
		return fmt.Errorf("reading input: %w", err)
	}
	return w.Close()
}

// VaultOpen decrypts a vault sealed by myKr and writes its content to out.
// Output is written only after the whole vault authenticated; until then it
// is held in an encrypted spool. Decrypting with a revoked or expired key
// of your own still works.
func VaultOpen(in io.Reader, out io.Writer, myKr *identity.Keyring) error {
	payload, err := spool.New()
	if err != nil {
		return err
	}
	defer payload.Close()
	if err := pqkey.OpenVault(in, payload, myKr.Profile.Info.Fingerprint, myKr.KEMPrivKey, myKr.Profile.Info.AEAD, 0); err != nil {
		return err
	}
	r, err := payload.Reader()
	if err != nil {
		return err
	}
	_, err = io.Copy(out, r)
	return err
}

package openpgp_pqc

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/ProtonMail/gopenpgp/v3/constants"
	"github.com/ProtonMail/gopenpgp/v3/crypto"

	pqcrypto "github.com/gh4rib/pqpg/internal/crypto"
)

// AES-256 only (owner's decision, 2026-12-10). RFC 9580 makes AES-128 the
// cipher every implementation must support and treats it as tacitly
// accepted by every key, and go-crypto writes it into the preferences of
// every key it generates. PQPG uses AES-256 only:
//
//   - keys PQPG generates or re-signs list only AES-256 (aes256Only);
//   - PQPG encrypts only to keys that accept AES-256 with AEAD (SEIPD v2),
//     so go-crypto never falls back to AES-128 (checkAES256Recipients);
//   - PQPG refuses to decrypt messages encrypted with AES-128
//     (ErrAES128).

// ErrAES128 is returned for a message encrypted with AES-128.
var ErrAES128 = errors.New("the message is encrypted with AES-128, which PQPG does not accept; ask the sender to use AES-256")

// aes256Only removes AES-128 from a self-signature's symmetric and AEAD
// cipher suite preferences, keeping AES-256 first.
func aes256Only(sig *packet.Signature) {
	sig.PreferredSymmetric = slices.DeleteFunc(slices.Clone(sig.PreferredSymmetric), func(c uint8) bool {
		return c == uint8(packet.CipherAES128)
	})
	if !slices.Contains(sig.PreferredSymmetric, uint8(packet.CipherAES256)) {
		sig.PreferredSymmetric = slices.Insert(sig.PreferredSymmetric, 0, uint8(packet.CipherAES256))
	}
	sig.PreferredCipherSuites = slices.DeleteFunc(slices.Clone(sig.PreferredCipherSuites), func(s [2]uint8) bool {
		return s[0] == uint8(packet.CipherAES128)
	})
}

// resignWithoutAES128 replaces the direct-key self-signature of a key just
// generated (unlocked) by one without AES-128 in its preferences, made at
// the key's creation time with a fresh salt. It is only for new keys: an
// existing key gets a newer signature instead (SetExpiry).
func (e *OpenPGPEngine) resignWithoutAES128(key *crypto.Key) error {
	ent := key.GetEntity()
	if len(ent.DirectSignatures) != 1 {
		return errors.New("a new key must have exactly one direct-key signature")
	}
	old := ent.DirectSignatures[0].Packet
	created := ent.PrimaryKey.CreationTime
	var lifetime uint32
	if old.KeyLifetimeSecs != nil {
		lifetime = *old.KeyLifetimeSecs
	}
	sig := newSelfSignature(ent.PrimaryKey, packet.SigTypeDirectSignature, old, created, lifetime)
	if err := sig.SignDirectKeyBinding(ent.PrimaryKey, ent.PrivateKey, e.signConfig(created)); err != nil {
		return fmt.Errorf("sign the direct-key signature: %w", err)
	}
	ent.DirectSignatures = []*packet.VerifiableSignature{verified(sig)}
	return nil
}

// checkAES256Recipients refuses recipients whose keys would make go-crypto
// choose AES-128: every key must accept SEIPD v2 and, if it lists AEAD
// cipher suites, one with AES-256.
func checkAES256Recipients(ring *crypto.KeyRing, now time.Time) error {
	if ring == nil {
		return nil
	}
	for _, k := range ring.GetKeys() {
		ent := k.GetEntity()
		self, err := ent.PrimarySelfSignature(now, nil)
		if err != nil {
			return fmt.Errorf("recipient %s: %w", k.GetFingerprint(), err)
		}
		if !acceptsAES256(self) {
			return fmt.Errorf("recipient %s does not accept AES-256 with AEAD; PQPG does not encrypt with AES-128", k.GetFingerprint())
		}
	}
	return nil
}

func acceptsAES256(self *packet.Signature) bool {
	if !self.SEIPDv2 {
		return false
	}
	if len(self.PreferredCipherSuites) == 0 {
		return true // go-crypto then uses AES-256 with OCB for post-quantum keys
	}
	return slices.ContainsFunc(self.PreferredCipherSuites, func(s [2]uint8) bool { return s[0] == uint8(packet.CipherAES256) })
}

// checkNotAES128 refuses a message decrypted with AES-128. sk is the
// session key gopenpgp reports (RetrieveSessionKey); its key is wiped.
func checkNotAES128(sk *crypto.SessionKey) error {
	if sk == nil {
		return errors.New("cannot tell which cipher the message uses")
	}
	defer pqcrypto.Wipe(sk.Key)
	if sk.Algo == constants.AES128 || len(sk.Key) == 16 {
		return ErrAES128
	}
	return nil
}

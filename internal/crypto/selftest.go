package crypto

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
)

// SelfTest checks that the suite works on this machine, with throwaway
// keys that never leave memory (XMSS: the RAM workspace): the KEM agrees on
// a key and notices a changed ciphertext, the signature scheme verifies its
// own signature and refuses a changed message, the AEAD decrypts and
// refuses changed data, and the hash is consistent.
//
// skipSigning leaves out the signature scheme, for LMS/XMSS trees that take
// too long to build. A pass shows that the parts work, not that the
// algorithms are secure.
func (s Suite) SelfTest(skipSigning bool) error {
	kem, sig, aead, hash := s.Names()
	if err := NewRegistry().CheckSuite(kem, sig, aead, hash); err != nil {
		return err
	}
	if err := testKEM(s.KEM); err != nil {
		return fmt.Errorf("%s: %w", kem, err)
	}
	if !skipSigning {
		if err := testSignature(sig); err != nil {
			return fmt.Errorf("%s: %w", sig, err)
		}
	}
	if err := testAEAD(aead); err != nil {
		return fmt.Errorf("%s: %w", aead, err)
	}
	if err := testHash(hash); err != nil {
		return fmt.Errorf("%s: %w", hash, err)
	}
	return nil
}

func testKEM(id PubKeyAlgo) error {
	kem, err := kemByID(id)
	if err != nil {
		return err
	}
	pk, sk, err := kem.GenerateKeyPair()
	if err != nil {
		return err
	}
	defer Wipe(sk)
	ct, sent, err := KEMEncapsulate(id, pk)
	if err != nil {
		return err
	}
	defer Wipe(sent)
	got, err := KEMDecapsulate(id, ct, sk, pk)
	if err != nil {
		return err
	}
	defer Wipe(got)
	if subtle.ConstantTimeCompare(sent, got) != 1 {
		return errors.New("self-test failed: the two sides have different keys")
	}
	bad := flipped(ct)
	// An error and another key are both right: some KEMs reject silently.
	if other, err := KEMDecapsulate(id, bad, sk, pk); err == nil {
		defer Wipe(other)
		if subtle.ConstantTimeCompare(sent, other) == 1 {
			return errors.New("self-test failed: a changed ciphertext gave the same key")
		}
	}
	return nil
}

func testSignature(name string) error {
	msg := []byte("PQPG suite self-test")
	var (
		pub, sig []byte
		verify   func(pub, msg, sig []byte) bool
	)
	if info, _ := PubKeyByName(name); info.Stateful {
		dsa, err := NewRegistry().GetStatefulDSA(name)
		if err != nil {
			return err
		}
		pk, sk, err := dsa.GenerateKeyPair()
		if err != nil {
			return err
		}
		defer Wipe(sk)
		s, next, err := dsa.Sign(sk, msg, "")
		if err != nil {
			return err
		}
		defer Wipe(next)
		before, err := dsa.ExtractCounter(sk)
		if err != nil {
			return err
		}
		after, err := dsa.ExtractCounter(next)
		if err != nil {
			return err
		}
		if after <= before {
			return errors.New("self-test failed: signing did not use up a one-time key")
		}
		pub, sig, verify = pk, s, dsa.Verify
	} else {
		dsa, err := NewRegistry().GetDSA(name)
		if err != nil {
			return err
		}
		pk, sk, err := dsa.GenerateKeyPair()
		if err != nil {
			return err
		}
		defer Wipe(sk)
		s, err := dsa.Sign(sk, msg)
		if err != nil {
			return err
		}
		pub, sig, verify = pk, s, dsa.Verify
	}
	if !verify(pub, msg, sig) {
		return errors.New("self-test failed: its own signature does not verify")
	}
	if verify(pub, flipped(msg), sig) {
		return errors.New("self-test failed: a signature verified on a changed message")
	}
	return nil
}

func testAEAD(name string) error {
	a, err := GetAEAD(name)
	if err != nil {
		return err
	}
	key, nonce := make([]byte, a.KeySize()), make([]byte, a.NonceSize())
	if _, err := rand.Read(key); err != nil {
		return err
	}
	defer Wipe(key)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	msg, ad := []byte("PQPG suite self-test"), []byte("associated data")
	ct, err := a.Seal(key, nonce, msg, ad)
	if err != nil {
		return err
	}
	if got, err := a.Open(key, nonce, ct, ad); err != nil {
		return err
	} else if !bytes.Equal(got, msg) { // public test data
		return errors.New("self-test failed: decryption gave other data")
	}
	if _, err := a.Open(key, nonce, flipped(ct), ad); err == nil {
		return errors.New("self-test failed: changed data was decrypted")
	}
	if _, err := a.Open(key, nonce, ct, flipped(ad)); err == nil {
		return errors.New("self-test failed: changed associated data was accepted")
	}
	return nil
}

func testHash(name string) error {
	sum := func(in []byte) ([]byte, error) {
		x, err := NewRegistry().GetXOF(name)
		if err != nil {
			return nil, err
		}
		return x.Derive(in, 64), nil
	}
	msg := []byte("PQPG suite self-test")
	one, err := sum(msg)
	if err != nil {
		return err
	}
	two, err := sum(msg)
	if err != nil {
		return err
	}
	other, err := sum(flipped(msg))
	if err != nil {
		return err
	}
	if len(one) != 64 || !bytes.Equal(one, two) || bytes.Equal(one, other) { // public test data
		return errors.New("self-test failed: wrong digest")
	}
	return nil
}

// flipped returns a copy of b with one bit of its last octet changed.
func flipped(b []byte) []byte {
	out := append([]byte(nil), b...)
	out[len(out)-1] ^= 1
	return out
}

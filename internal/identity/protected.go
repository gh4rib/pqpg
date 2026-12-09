package identity

import (
	"fmt"

	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/gh4rib/pqpg/internal/pqkey"
)

// protectKeys encrypts an identity's private keys under passphrase with
// the AEAD aeadSuite (key protection v2, pqkey.ProtectSecretKeys): RFC 9580
// secret-key packets with an Argon2id S2K and AEAD, bound to the public key
// k. It returns a PQPG PRIVATE KEY BLOCK.
func protectKeys(k *pqkey.Key, kemPriv, dsaPriv []byte, passphrase, aeadSuite string) ([]byte, error) {
	a, ok := crypto.AEADByName(aeadSuite)
	if !ok {
		return nil, fmt.Errorf("invalid cipher suite for key protection: %s", aeadSuite)
	}
	pass := []byte(passphrase)
	defer crypto.Wipe(pass)
	return pqkey.ProtectSecretKeys(k, pqkey.SecretKeys{Sign: dsaPriv, KEM: kemPriv}, pass, a.ID)
}

// unprotectKeys decrypts a private key file of the verified public key k.
// Files from before key protection v2 return pqkey.ErrOldPrivateKey and a
// wrong passphrase pqkey.ErrWrongPassphrase.
func unprotectKeys(data []byte, k *pqkey.Key, passphrase string) (kemPriv, dsaPriv []byte, err error) {
	pass := []byte(passphrase)
	defer crypto.Wipe(pass)
	sk, err := pqkey.UnprotectSecretKeys(data, k, pass)
	if err != nil {
		return nil, nil, err
	}
	return sk.KEM, sk.Sign, nil
}

package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"errors"
)

// XAES-256-GCM (https://c2sp.org/XAES-256-GCM) is AES-256-GCM with a
// 192-bit nonce: the first half of the nonce and the key derive a key for
// AES-256-GCM (NIST SP 800-108r1, with CMAC), and the second half is its
// nonce.
const (
	XAESKeySize   = 32
	XAESNonceSize = 24
)

// xaesGCM returns the AES-256-GCM instance and the 12-octet nonce that
// XAES-256-GCM uses for key and nonce.
func xaesGCM(key, nonce []byte) (cipher.AEAD, []byte, error) {
	if len(key) != XAESKeySize {
		return nil, nil, errors.New("xaes256gcm: bad key length")
	}
	if len(nonce) != XAESNonceSize {
		return nil, nil, errors.New("xaes256gcm: bad nonce length")
	}
	c, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	// k1 is the first CMAC subkey: AES(0) shifted left by one bit, XORed
	// with 0b10000111 if the top bit was set.
	var k1 [aes.BlockSize]byte
	c.Encrypt(k1[:], k1[:])
	var msb byte
	for i := len(k1) - 1; i >= 0; i-- {
		msb, k1[i] = k1[i]>>7, k1[i]<<1|msb
	}
	k1[len(k1)-1] ^= msb * 0b10000111

	k := make([]byte, 0, 2*aes.BlockSize)
	for i := byte(1); i <= 2; i++ {
		k = append(k, 0, i, 'X', 0)
		k = append(k, nonce[:12]...)
	}
	defer Wipe(k)
	for _, b := range [][]byte{k[:aes.BlockSize], k[aes.BlockSize:]} {
		subtle.XORBytes(b, b, k1[:])
		c.Encrypt(b, b)
	}
	block, err := aes.NewCipher(k)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	return gcm, nonce[12:], nil
}

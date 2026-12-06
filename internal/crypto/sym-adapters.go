package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"unsafe"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/sha3"

	// Misuse-Resistant Packages
	sivNoAsm "github.com/gh4rib/pqpg/internal/aesgcmsiv-noasm"
	"github.com/oasisprotocol/deoxysii"
	sivAsm "github.com/secure-io/siv-go"

	// Custom EtM Targets
	"github.com/aead/camellia"
	"github.com/aead/serpent"

	// The Skein Wide-Block Engine
	"github.com/schultz-is/go-threefish"

	// NIST LWC Winner
	"github.com/cloudflare/circl/cipher/ascon"
)

// --- STANDARD AES-GCM (12-Byte Nonce) ---
type aesGCMAdapter struct{}

func (a *aesGCMAdapter) Name() string   { return "AES-256-GCM" }
func (a *aesGCMAdapter) KeySize() int   { return 32 }
func (a *aesGCMAdapter) NonceSize() int { return 12 }

func (a *aesGCMAdapter) Seal(key, nonce, plaintext, ad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, nonce, plaintext, ad), nil
}

func (a *aesGCMAdapter) Open(key, nonce, ciphertext, ad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ciphertext, ad)
}

// --- EXTENDED XAES-GCM (24-Byte Nonce) ---
type xaesGCMAdapter struct{}

func (a *xaesGCMAdapter) Name() string   { return "XAES-256-GCM" }
func (a *xaesGCMAdapter) KeySize() int   { return XAESKeySize }
func (a *xaesGCMAdapter) NonceSize() int { return XAESNonceSize }

func (a *xaesGCMAdapter) Seal(key, nonce, plaintext, ad []byte) ([]byte, error) {
	aead, err := NewXAES256GCM(key)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nonce, plaintext, ad), nil
}

func (a *xaesGCMAdapter) Open(key, nonce, ciphertext, ad []byte) ([]byte, error) {
	aead, err := NewXAES256GCM(key)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nonce, ciphertext, ad)
}

// --- MISUSE-RESISTANT AES-GCM-SIV (RFC 8452 - NO ASM) ---
type aesGCMSIVAdapter struct{}

func (a *aesGCMSIVAdapter) Name() string   { return "AES-256-GCM-SIV" }
func (a *aesGCMSIVAdapter) KeySize() int   { return 32 }
func (a *aesGCMSIVAdapter) NonceSize() int { return 12 }

func (a *aesGCMSIVAdapter) Seal(key, nonce, plaintext, ad []byte) ([]byte, error) {
	aead, err := sivNoAsm.New(key)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nonce, plaintext, ad), nil
}

func (a *aesGCMSIVAdapter) Open(key, nonce, ciphertext, ad []byte) ([]byte, error) {
	aead, err := sivNoAsm.New(key)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nonce, ciphertext, ad)
}

// --- DETERMINISTIC AES-SIV-CMAC (ASM ACCELERATED) ---
type aesSIVCMACAdapter struct{}

func (a *aesSIVCMACAdapter) Name() string   { return "AES-256-SIV-CMAC" }
func (a *aesSIVCMACAdapter) KeySize() int   { return 64 }
func (a *aesSIVCMACAdapter) NonceSize() int { return 16 }

// aligned16Copy returns a copy of b whose first byte sits on a 16-byte
// boundary.
//
// siv-go's amd64 CTR routine (aesCMacXORKeyStream) reads its source with
// legacy-SSE PXOR memory operands, which fault on addresses that are not
// 16-byte aligned. Go only guarantees 8-byte alignment for some allocation
// size classes (a 17-byte plaintext lands in the 24-byte class), so passing
// an arbitrary slice crashed the process with SIGSEGV. The routine advances
// its source pointer in 16-byte steps, so aligning the start keeps every load
// aligned. The output bytes are unchanged.
//
// The buffer escapes to the heap (it is passed through cipher.AEAD), and Go's
// heap allocator does not move objects, so the alignment holds for the call.
func aligned16Copy(b []byte) []byte {
	buf := make([]byte, len(b)+15)
	// #nosec G103 -- the address is only read to compute an alignment offset.
	off := int((16 - uintptr(unsafe.Pointer(unsafe.SliceData(buf)))%16) % 16)
	out := buf[off : off+len(b) : off+len(b)]
	copy(out, b)
	return out
}

// Seal encrypts with AES-SIV-CMAC (RFC 5297, 512-bit key) using the
// components S2V(ad, nonce, plaintext). SIV is deterministic: the same key,
// nonce, ad and plaintext always produce the same ciphertext. The plaintext
// is copied into an aligned buffer first; see aligned16Copy.
func (a *aesSIVCMACAdapter) Seal(key, nonce, plaintext, ad []byte) ([]byte, error) {
	aessiv, err := sivAsm.NewCMAC(key)
	if err != nil {
		return nil, err
	}
	src := aligned16Copy(plaintext)
	defer Wipe(src)
	return aessiv.Seal(nil, nonce, src, ad), nil
}

// Open verifies and decrypts an AES-SIV-CMAC ciphertext. siv-go decrypts
// ciphertext[16:] in place of its source, so the whole ciphertext is copied
// into an aligned buffer (16 + a multiple of 16 keeps the body aligned).
// On a tag mismatch siv-go zeroes its output buffer; Open then returns nil
// with the error so callers never receive a plaintext-shaped buffer.
func (a *aesSIVCMACAdapter) Open(key, nonce, ciphertext, ad []byte) ([]byte, error) {
	aessiv, err := sivAsm.NewCMAC(key)
	if err != nil {
		return nil, err
	}
	pt, err := aessiv.Open(nil, nonce, aligned16Copy(ciphertext), ad)
	if err != nil {
		return nil, err
	}
	return pt, nil
}

// --- CAESAR WINNER: DEOXYS-II (MISUSE-RESISTANT) ---
type deoxysIIAdapter struct{}

func (a *deoxysIIAdapter) Name() string   { return "Deoxys-II-256-128" }
func (a *deoxysIIAdapter) KeySize() int   { return 32 }
func (a *deoxysIIAdapter) NonceSize() int { return 15 }

func (a *deoxysIIAdapter) Seal(key, nonce, plaintext, ad []byte) ([]byte, error) {
	aead, err := deoxysii.New(key)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nonce, plaintext, ad), nil
}

func (a *deoxysIIAdapter) Open(key, nonce, ciphertext, ad []byte) ([]byte, error) {
	aead, err := deoxysii.New(key)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nonce, ciphertext, ad)
}

// --- STANDARD CHACHA20-POLY1305 (12-Byte Nonce) ---
type chachaAdapter struct{}

func (c *chachaAdapter) Name() string   { return "ChaCha20-Poly1305" }
func (c *chachaAdapter) KeySize() int   { return 32 }
func (c *chachaAdapter) NonceSize() int { return chacha20poly1305.NonceSize }

func (c *chachaAdapter) Seal(key, nonce, plaintext, ad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nonce, plaintext, ad), nil
}

func (c *chachaAdapter) Open(key, nonce, ciphertext, ad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nonce, ciphertext, ad)
}

// --- EXTENDED XCHACHA20-POLY1305 (24-Byte Nonce) ---
type xChachaAdapter struct{}

func (c *xChachaAdapter) Name() string   { return "XChaCha20-Poly1305" }
func (c *xChachaAdapter) KeySize() int   { return 32 }
func (c *xChachaAdapter) NonceSize() int { return chacha20poly1305.NonceSizeX }

func (c *xChachaAdapter) Seal(key, nonce, plaintext, ad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nonce, plaintext, ad), nil
}

func (c *xChachaAdapter) Open(key, nonce, ciphertext, ad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nonce, ciphertext, ad)
}

// --- ULTRA-SECURE ENCRYPT-THEN-MAC (EtM) WRAPPER ---
type etmCTRAdapter struct {
	name      string
	newCipher func([]byte) (cipher.Block, error)
}

func (a *etmCTRAdapter) Name() string   { return a.name }
func (a *etmCTRAdapter) KeySize() int   { return 64 } // 32 for Encryption (CTR), 32 for MAC
func (a *etmCTRAdapter) NonceSize() int { return 16 } // Block size for Camellia/Serpent is 16 bytes

func (a *etmCTRAdapter) Seal(key, nonce, plaintext, ad []byte) ([]byte, error) {
	if len(key) != 64 {
		return nil, fmt.Errorf("etm: invalid key size, expected 64 bytes")
	}
	if len(nonce) != 16 {
		return nil, fmt.Errorf("etm: invalid nonce size, expected 16 bytes")
	}
	encKey := key[:32]
	macKey := key[32:]

	block, err := a.newCipher(encKey)
	if err != nil {
		return nil, err
	}

	ciphertext := make([]byte, len(plaintext))
	stream := cipher.NewCTR(block, nonce)
	stream.XORKeyStream(ciphertext, plaintext)

	mac := hmac.New(sha3.New512, macKey)
	lenBuf := make([]byte, 8)
	binary.LittleEndian.PutUint64(lenBuf, uint64(len(ad)*8))
	mac.Write(lenBuf)
	mac.Write(ad)
	mac.Write(nonce)
	mac.Write(ciphertext)
	tag := mac.Sum(nil)

	return append(ciphertext, tag...), nil
}

func (a *etmCTRAdapter) Open(key, nonce, ciphertext, ad []byte) ([]byte, error) {
	if len(key) != 64 {
		return nil, fmt.Errorf("etm: invalid key size, expected 64 bytes")
	}
	if len(nonce) != 16 {
		return nil, fmt.Errorf("etm: invalid nonce size, expected 16 bytes")
	}
	encKey := key[:32]
	macKey := key[32:]

	if len(ciphertext) < 64 {
		return nil, fmt.Errorf("etm: ciphertext too short")
	}

	actualCiphertext := ciphertext[:len(ciphertext)-64]
	expectedTag := ciphertext[len(ciphertext)-64:]

	mac := hmac.New(sha3.New512, macKey)
	lenBuf := make([]byte, 8)
	binary.LittleEndian.PutUint64(lenBuf, uint64(len(ad)*8))
	mac.Write(lenBuf)
	mac.Write(ad)
	mac.Write(nonce)
	mac.Write(actualCiphertext)
	actualTag := mac.Sum(nil)

	if subtle.ConstantTimeCompare(expectedTag, actualTag) != 1 {
		return nil, fmt.Errorf("etm: message authentication failed")
	}

	block, err := a.newCipher(encKey)
	if err != nil {
		return nil, err
	}

	plaintext := make([]byte, len(actualCiphertext))
	stream := cipher.NewCTR(block, nonce)
	stream.XORKeyStream(plaintext, actualCiphertext)

	return plaintext, nil
}

// --- THREEFISH WIDE-BLOCK EtM WRAPPER ---
type threefishEtMAdapter struct {
	name      string
	tfKeySize int
	tfBlock   int
	newCipher func(key, tweak []byte) (cipher.Block, error)
}

func (a *threefishEtMAdapter) Name() string   { return a.name }
func (a *threefishEtMAdapter) KeySize() int   { return a.tfKeySize + 32 } // Core Key + 32-byte MAC Key
func (a *threefishEtMAdapter) NonceSize() int { return a.tfBlock }        // CTR mode demands Nonce == Block Size

func (a *threefishEtMAdapter) Seal(key, nonce, plaintext, ad []byte) ([]byte, error) {
	if len(key) != a.KeySize() {
		return nil, fmt.Errorf("threefish: invalid key size")
	}
	if len(nonce) != a.NonceSize() {
		return nil, fmt.Errorf("threefish: invalid nonce size")
	}

	encKey := key[:a.tfKeySize]
	macKey := key[a.tfKeySize:]

	// Use a static domain separator for the tweak
	tweak := []byte("PQPG-Threefish--")

	block, err := a.newCipher(encKey, tweak)
	if err != nil {
		return nil, err
	}

	ciphertext := make([]byte, len(plaintext))
	stream := cipher.NewCTR(block, nonce)
	stream.XORKeyStream(ciphertext, plaintext)

	mac := hmac.New(sha3.New512, macKey)
	lenBuf := make([]byte, 8)
	binary.LittleEndian.PutUint64(lenBuf, uint64(len(ad)*8))
	mac.Write(lenBuf)
	mac.Write(ad)
	mac.Write(nonce)
	mac.Write(ciphertext)
	tag := mac.Sum(nil)

	return append(ciphertext, tag...), nil
}

func (a *threefishEtMAdapter) Open(key, nonce, ciphertext, ad []byte) ([]byte, error) {
	if len(key) != a.KeySize() {
		return nil, fmt.Errorf("threefish: invalid key size")
	}
	if len(nonce) != a.NonceSize() {
		return nil, fmt.Errorf("threefish: invalid nonce size")
	}
	if len(ciphertext) < 64 {
		return nil, fmt.Errorf("threefish: ciphertext too short")
	}

	encKey := key[:a.tfKeySize]
	macKey := key[a.tfKeySize:]

	actualCiphertext := ciphertext[:len(ciphertext)-64]
	expectedTag := ciphertext[len(ciphertext)-64:]

	mac := hmac.New(sha3.New512, macKey)
	lenBuf := make([]byte, 8)
	binary.LittleEndian.PutUint64(lenBuf, uint64(len(ad)*8))
	mac.Write(lenBuf)
	mac.Write(ad)
	mac.Write(nonce)
	mac.Write(actualCiphertext)
	actualTag := mac.Sum(nil)

	if subtle.ConstantTimeCompare(expectedTag, actualTag) != 1 {
		return nil, fmt.Errorf("threefish: message authentication failed")
	}

	tweak := []byte("PQPG-Threefish--")
	block, err := a.newCipher(encKey, tweak)
	if err != nil {
		return nil, err
	}

	plaintext := make([]byte, len(actualCiphertext))
	stream := cipher.NewCTR(block, nonce)
	stream.XORKeyStream(plaintext, actualCiphertext)

	return plaintext, nil
}

// --- ASCON (FULLY IMPLEMENTED AEAD VIA CIRCL) ---
type asconAdapter struct {
	variant string
}

func (a *asconAdapter) Name() string { return a.variant }

func (a *asconAdapter) KeySize() int {
	// Ascon-80pq uses a 160-bit (20-byte) key for Grover's quantum resistance
	if a.variant == "Ascon-80pq" {
		return 20
	}
	// Ascon-128 and Ascon-128a use standard 128-bit (16-byte) keys
	return 16
}

func (a *asconAdapter) NonceSize() int { return 16 }

func (a *asconAdapter) Seal(key, nonce, plaintext, ad []byte) ([]byte, error) {
	if len(key) != a.KeySize() {
		return nil, fmt.Errorf("ascon: invalid key size, expected %d bytes", a.KeySize())
	}
	if len(nonce) != 16 {
		return nil, fmt.Errorf("ascon: invalid nonce size, expected 16 bytes")
	}

	var aead cipher.AEAD
	var err error

	switch a.variant {
	case "Ascon-128a":
		aead, err = ascon.New(key, ascon.Ascon128a)
	case "Ascon-80pq":
		aead, err = ascon.New(key, ascon.Ascon80pq)
	default:
		aead, err = ascon.New(key, ascon.Ascon128)
	}

	if err != nil {
		return nil, err
	}

	return aead.Seal(nil, nonce, plaintext, ad), nil
}

func (a *asconAdapter) Open(key, nonce, ciphertext, ad []byte) ([]byte, error) {
	if len(key) != a.KeySize() {
		return nil, fmt.Errorf("ascon: invalid key size, expected %d bytes", a.KeySize())
	}
	if len(nonce) != 16 {
		return nil, fmt.Errorf("ascon: invalid nonce size, expected 16 bytes")
	}

	var aead cipher.AEAD
	var err error

	switch a.variant {
	case "Ascon-128a":
		aead, err = ascon.New(key, ascon.Ascon128a)
	case "Ascon-80pq":
		aead, err = ascon.New(key, ascon.Ascon80pq)
	default:
		aead, err = ascon.New(key, ascon.Ascon128)
	}

	if err != nil {
		return nil, err
	}

	return aead.Open(nil, nonce, ciphertext, ad)
}

// --- FACTORY ENGINE ---

// GetAEAD returns the AEAD named name. Every AEAD it returns rejects a key
// or nonce of the wrong length with an error: several underlying ciphers
// (crypto/cipher GCM, chacha20poly1305, Deoxys-II) panic instead, and nonces
// come from file headers that are parsed before anything is authenticated.
func GetAEAD(name string) (AEAD, error) {
	a, err := newAEAD(name)
	if err != nil {
		return nil, err
	}
	return lengthCheckedAEAD{a}, nil
}

// lengthCheckedAEAD validates key and nonce lengths before calling the
// wrapped AEAD.
type lengthCheckedAEAD struct{ AEAD }

func (l lengthCheckedAEAD) check(key, nonce []byte) error {
	if len(key) != l.KeySize() {
		return fmt.Errorf("%s: key must be %d bytes, got %d", l.Name(), l.KeySize(), len(key))
	}
	if len(nonce) != l.NonceSize() {
		return fmt.Errorf("%s: nonce must be %d bytes, got %d", l.Name(), l.NonceSize(), len(nonce))
	}
	return nil
}

func (l lengthCheckedAEAD) Seal(key, nonce, plaintext, ad []byte) ([]byte, error) {
	if err := l.check(key, nonce); err != nil {
		return nil, err
	}
	return l.AEAD.Seal(key, nonce, plaintext, ad)
}

func (l lengthCheckedAEAD) Open(key, nonce, ciphertext, ad []byte) ([]byte, error) {
	if err := l.check(key, nonce); err != nil {
		return nil, err
	}
	return l.AEAD.Open(key, nonce, ciphertext, ad)
}

func newAEAD(name string) (AEAD, error) {
	switch name {
	case "AES-256-GCM":
		return &aesGCMAdapter{}, nil
	case "XAES-256-GCM":
		return &xaesGCMAdapter{}, nil
	case "AES-256-GCM-SIV":
		return &aesGCMSIVAdapter{}, nil
	case "AES-256-SIV-CMAC":
		return &aesSIVCMACAdapter{}, nil
	case "Deoxys-II-256-128":
		return &deoxysIIAdapter{}, nil
	case "ChaCha20-Poly1305":
		return &chachaAdapter{}, nil
	case "XChaCha20-Poly1305":
		return &xChachaAdapter{}, nil
	case "Camellia-256-EtM":
		return &etmCTRAdapter{
			name:      "Camellia-256-EtM",
			newCipher: camellia.NewCipher,
		}, nil
	case "Serpent-256-EtM":
		return &etmCTRAdapter{
			name:      "Serpent-256-EtM",
			newCipher: serpent.NewCipher,
		}, nil
	case "Threefish-256-EtM":
		return &threefishEtMAdapter{
			name:      "Threefish-256-EtM",
			tfKeySize: 32,
			tfBlock:   32,
			newCipher: threefish.New256,
		}, nil
	case "Threefish-512-EtM":
		return &threefishEtMAdapter{
			name:      "Threefish-512-EtM",
			tfKeySize: 64,
			tfBlock:   64,
			newCipher: threefish.New512,
		}, nil
	case "Threefish-1024-EtM":
		return &threefishEtMAdapter{
			name:      "Threefish-1024-EtM",
			tfKeySize: 128,
			tfBlock:   128,
			newCipher: threefish.New1024,
		}, nil
	case "Ascon-128a":
		return &asconAdapter{variant: "Ascon-128a"}, nil
	case "Ascon-128":
		return &asconAdapter{variant: "Ascon-128"}, nil
	case "Ascon-80pq": // <<< NEW ASCON-80pq INTEGRATION
		return &asconAdapter{variant: "Ascon-80pq"}, nil
	default:
		return nil, fmt.Errorf("unsupported AEAD cipher: %s", name)
	}
}

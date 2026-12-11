package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"testing"

	aesgcmsiv "github.com/gh4rib/pqpg/internal/aesgcmsiv-noasm"
)

var allAEADs = []string{
	"AES-256-GCM", "XAES-256-GCM", "Tink-AES-256-GCM-SIV", "Tink-AES-256-CTR-HMAC-SHA256", "Tink-AES-256-SIV",
	"Deoxys-II-256-128", "ChaCha20-Poly1305", "XChaCha20-Poly1305",
	"Camellia-256-EtM", "Serpent-256-EtM",
	"Threefish-256-EtM", "Threefish-512-EtM", "Threefish-1024-EtM",
	"Ascon-128a", "Ascon-128", "Ascon-80pq",
}

// misaligned returns a copy of b that starts off bytes past a fresh
// allocation, so callers see every possible address alignment.
func misaligned(b []byte, off int) []byte {
	buf := make([]byte, off+len(b))
	copy(buf[off:], b)
	return buf[off:]
}

// TestAEADRoundTripAlignment seals and opens every AEAD at lengths that cross
// block and batch boundaries, with input slices at every offset mod 16.
// AES-256-SIV-CMAC used to crash (SIGSEGV) on unaligned inputs longer than
// 16 bytes; see aligned16Copy.
func TestAEADRoundTripAlignment(t *testing.T) {
	lengths := []int{0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 1000, 4097}
	for _, name := range allAEADs {
		t.Run(name, func(t *testing.T) {
			ae, err := GetAEAD(name)
			if err != nil {
				t.Fatal(err)
			}
			key := bytes.Repeat([]byte{0x42}, ae.KeySize())
			nonce := bytes.Repeat([]byte{0x24}, ae.NonceSize())
			ad := []byte("pqpg-ad")
			for _, n := range lengths {
				pt := make([]byte, n)
				for i := range pt {
					pt[i] = byte(i * 7)
				}
				for off := 0; off < 16; off++ {
					ct, err := ae.Seal(key, nonce, misaligned(pt, off), ad)
					if err != nil {
						t.Fatalf("len %d off %d: Seal: %v", n, off, err)
					}
					back, err := ae.Open(key, nonce, misaligned(ct, (off+5)%16), ad)
					if err != nil || !bytes.Equal(back, pt) {
						t.Fatalf("len %d off %d: round trip failed (err=%v)", n, off, err)
					}
				}
			}
		})
	}
}

// TestAEADRejectsTampering flips one bit in the ciphertext, the AD and the
// nonce in turn; Open must fail and must not return plaintext.
func TestAEADRejectsTampering(t *testing.T) {
	for _, name := range allAEADs {
		t.Run(name, func(t *testing.T) {
			ae, err := GetAEAD(name)
			if err != nil {
				t.Fatal(err)
			}
			key := bytes.Repeat([]byte{0x42}, ae.KeySize())
			nonce := bytes.Repeat([]byte{0x24}, ae.NonceSize())
			ad := []byte("pqpg-ad")
			pt := bytes.Repeat([]byte{0xA5}, 77)
			ct, err := ae.Seal(key, nonce, pt, ad)
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < len(ct); i += 13 {
				bad := bytes.Clone(ct)
				bad[i] ^= 0x01
				if out, err := ae.Open(key, nonce, bad, ad); err == nil {
					t.Fatalf("ciphertext byte %d flipped: accepted", i)
				} else if len(out) != 0 {
					t.Fatalf("ciphertext byte %d flipped: returned plaintext with error", i)
				}
			}
			badAD := bytes.Clone(ad)
			badAD[0] ^= 0x01
			if _, err := ae.Open(key, nonce, ct, badAD); err == nil {
				t.Fatal("modified AD accepted")
			}
			badNonce := bytes.Clone(nonce)
			badNonce[0] ^= 0x01
			if _, err := ae.Open(key, badNonce, ct, ad); err == nil {
				t.Fatal("modified nonce accepted")
			}
		})
	}
}

// TestTinkGCMSIVIsRFC8452: PQPG's own RFC 8452 code (internal/aesgcmsiv-noasm)
// opens what the Tink adapter seals: Tink's random nonce, then ciphertext
// and tag, with PQPG's nonce prefixed to the associated data.
func TestTinkGCMSIVIsRFC8452(t *testing.T) {
	ae, err := GetAEAD("Tink-AES-256-GCM-SIV")
	if err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{0x42}, 32)
	nonce := bytes.Repeat([]byte{0x24}, 12)
	ad, pt := []byte("pqpg-ad"), []byte("plaintext for RFC 8452")
	ct, err := ae.Seal(key, nonce, pt, ad)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := aesgcmsiv.New(key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ref.Open(nil, ct[:12], ct[12:], append(bytes.Clone(nonce), ad...))
	if err != nil || !bytes.Equal(got, pt) {
		t.Fatalf("RFC 8452 reference: %q, %v", got, err)
	}
	again, _ := ae.Seal(key, nonce, pt, ad)
	if bytes.Equal(again, ct) {
		t.Error("two encryptions are identical: Tink's nonce is not random")
	}
}

// TestTinkCTRHMACConstruction recomputes Tink's AES-256-CTR-HMAC-SHA256
// with the standard library: IV (16) || AES-256-CTR ciphertext || tag, the
// tag being HMAC-SHA-256 over ad || IV || ciphertext || bit length of ad
// (8 octets, big-endian), where ad is PQPG's nonce followed by the
// associated data.
func TestTinkCTRHMACConstruction(t *testing.T) {
	ae, err := GetAEAD("Tink-AES-256-CTR-HMAC-SHA256")
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 64)
	for i := range key {
		key[i] = byte(i)
	}
	nonce := bytes.Repeat([]byte{0x24}, 12)
	ad, pt := []byte("pqpg-ad"), bytes.Repeat([]byte("ctr-hmac "), 9)
	ct, err := ae.Seal(key, nonce, pt, ad)
	if err != nil {
		t.Fatal(err)
	}
	if len(ct) != 16+len(pt)+32 {
		t.Fatalf("ciphertext length %d", len(ct))
	}
	iv, body, tag := ct[:16], ct[16:len(ct)-32], ct[len(ct)-32:]
	fullAD := append(bytes.Clone(nonce), ad...)
	m := hmac.New(sha256.New, key[32:])
	m.Write(fullAD)
	m.Write(iv)
	m.Write(body)
	m.Write(binary.BigEndian.AppendUint64(nil, uint64(len(fullAD))*8))
	if !hmac.Equal(m.Sum(nil), tag) {
		t.Fatal("the tag is not HMAC-SHA-256 over ad || IV || ciphertext || len(ad)")
	}
	block, _ := aes.NewCipher(key[:32])
	got := make([]byte, len(body))
	cipher.NewCTR(block, iv).XORKeyStream(got, body)
	if !bytes.Equal(got, pt) {
		t.Fatal("the ciphertext is not AES-256-CTR under the first half of the key")
	}
}

// TestTinkAESSIVKnownAnswers: Tink-AES-256-SIV is RFC 5297 AES-SIV with a
// 64-octet key and one associated-data component, PQPG's nonce followed by
// the associated data. The expected values come from an independent
// implementation (Python cryptography 51, AESSIV).
func TestTinkAESSIVKnownAnswers(t *testing.T) {
	want := map[int]string{
		0:   "8a87f8acd09c085d5f66b245ab762106",
		1:   "68e7fffd2d915eb5a41eecc8bf17e78bb8",
		17:  "b5489708253bb6401797f81788804bfcd59382550e68cba29d4625d6bc99cabfbc",
		100: "63a5930511a74b3b1c796240561e2a258a998466a01f94003c3d6fc389e6297ee3ba1036a0cea2f37fcaf215e802a99bbffb8f389ba06732f9e132ca67815b1b3f419fac5f24a9a7e7f5ffffa1fbc863c6f553c340308c591291d32b542d19cda24a5fb675327318e3b8555313889e900208af67",
	}
	ae, err := GetAEAD("Tink-AES-256-SIV")
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 64)
	for i := range key {
		key[i] = byte(i)
	}
	nonce := bytes.Repeat([]byte{0x24}, 16)
	for n, w := range want {
		pt := make([]byte, n)
		for i := range pt {
			pt[i] = byte(i * 7)
		}
		ct, err := ae.Seal(key, nonce, pt, []byte("pqpg-ad"))
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(ct); got != w {
			t.Errorf("len %d: %s, want %s", n, got, w)
		}
	}
}

// TestRetiredAEADsRefused: the two AEADs Tink replaced are refused.
func TestRetiredAEADsRefused(t *testing.T) {
	for _, name := range []string{"AES-256-GCM-SIV", "AES-256-SIV-CMAC"} {
		if _, err := GetAEAD(name); !errors.Is(err, ErrRetired) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestAEADRejectsWrongLengths: a key or nonce of the wrong length must be an
// error for every suite. Nonces come from file headers parsed before
// authentication, and GCM, ChaCha20-Poly1305 and Deoxys-II panic on them.
func TestAEADRejectsWrongLengths(t *testing.T) {
	for _, name := range allAEADs {
		t.Run(name, func(t *testing.T) {
			a, err := GetAEAD(name)
			if err != nil {
				t.Fatal(err)
			}
			key := make([]byte, a.KeySize())
			nonce := make([]byte, a.NonceSize())
			ct, err := a.Seal(key, nonce, []byte("m"), nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, n := range []int{0, 1, a.NonceSize() - 1, a.NonceSize() + 1} {
				if _, err := a.Open(key, make([]byte, n), ct, nil); err == nil {
					t.Errorf("Open with a %d-byte nonce succeeded", n)
				}
				if _, err := a.Seal(key, make([]byte, n), []byte("m"), nil); err == nil {
					t.Errorf("Seal with a %d-byte nonce succeeded", n)
				}
			}
			for _, n := range []int{0, a.KeySize() - 1, a.KeySize() + 1} {
				if _, err := a.Open(make([]byte, n), nonce, ct, nil); err == nil {
					t.Errorf("Open with a %d-byte key succeeded", n)
				}
			}
		})
	}
}

// TestAEADShortCiphertexts: ciphertexts come from files, so every AEAD must
// refuse garbage of any length, including shorter than its overhead,
// without panicking.
func TestAEADShortCiphertexts(t *testing.T) {
	for _, name := range allAEADs {
		t.Run(name, func(t *testing.T) {
			a, err := GetAEAD(name)
			if err != nil {
				t.Fatal(err)
			}
			key, nonce := make([]byte, a.KeySize()), make([]byte, a.NonceSize())
			for n := 0; n <= 80; n++ {
				if out, err := a.Open(key, nonce, bytes.Repeat([]byte{0x5A}, n), nil); err == nil || len(out) != 0 {
					t.Fatalf("%d garbage bytes: accepted (%d bytes out)", n, len(out))
				}
			}
		})
	}
}

// TestXAESKnownAnswers: the test vectors of c2sp.org/XAES-256-GCM, whose
// keys take both branches of the CMAC subkey derivation.
func TestXAESKnownAnswers(t *testing.T) {
	aead, err := GetAEAD("XAES-256-GCM")
	if err != nil {
		t.Fatal(err)
	}
	nonce, plain := []byte("ABCDEFGHIJKLMNOPQRSTUVWX"), []byte("XAES-256-GCM")
	for _, c := range []struct {
		key    byte
		ad, ct string
	}{
		{1, "", "ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271"},
		{3, "c2sp.org/XAES-256-GCM", "986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d"},
	} {
		key := bytes.Repeat([]byte{c.key}, 32)
		ct, err := aead.Seal(key, nonce, plain, []byte(c.ad))
		if err != nil || hex.EncodeToString(ct) != c.ct {
			t.Errorf("key %d: %x, %v", c.key, ct, err)
		}
		if pt, err := aead.Open(key, nonce, ct, []byte(c.ad)); err != nil || !bytes.Equal(pt, plain) {
			t.Errorf("key %d: open: %q, %v", c.key, pt, err)
		}
	}
}

func TestIDConstants(t *testing.T) {
	if a, _ := AEADByName("AES-256-GCM"); a.ID != AES256GCM {
		t.Error("AES256GCM", a.ID)
	}
	if h, _ := HashByName("SHA3-512"); h.ID != SHA3_512 {
		t.Error("SHA3_512", h.ID)
	}
}

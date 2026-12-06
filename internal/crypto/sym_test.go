package crypto

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

var allAEADs = []string{
	"AES-256-GCM", "XAES-256-GCM", "AES-256-GCM-SIV", "AES-256-SIV-CMAC",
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

// TestAESSIVCMACKnownAnswers pins SHA-256 digests of AES-256-SIV-CMAC
// ciphertexts. The values come from siv-go's portable (non-assembly) code
// path, built for GOARCH=386, and match the outputs PQPG produced before
// the alignment fix for every length it could handle (0, 1 and 16 bytes).
func TestAESSIVCMACKnownAnswers(t *testing.T) {
	want := map[int]string{
		0:    "2aad5cb599b378fb4e3209b5264ff8fa136f403eb2163a36536617320bf5d6e2",
		1:    "89236392fa0daaf1c82f0ed96c125be0b3a6d64c93afe08fb88af1b753d80b64",
		16:   "5cf8daecd9c3d0e9939d894613191564f0fbc8b87d90cacffe6537381701db4c",
		17:   "5bceee34f953e115e1aca3723c205af2daaaa0689b4651ea9de0d251b28d1cfd",
		31:   "dd715f56371a8648c5a6de6962bbac4743002e0cce976d59d0bdac3d86313678",
		64:   "c1540856da62381cb1d02a54f99cbe222be541c06292aadda82d45685fd853d3",
		100:  "1a1e9aff51c956903a9739decf89241833ded3b851f9c05e1736cc09e7eb435c",
		129:  "69215dfc95dcb39378ff2bd2d6e5ddb62d554c8550a9e4c02d4d6edb3a5290e8",
		4096: "64f218a9c9c7d188d9bab2f5f4642537e937ee85ac19907f15806e3f3ed97097",
	}
	ae, err := GetAEAD("AES-256-SIV-CMAC")
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 64)
	for i := range key {
		key[i] = byte(i)
	}
	nonce := bytes.Repeat([]byte{0x24}, 16)
	for n, digest := range want {
		pt := make([]byte, n)
		for i := range pt {
			pt[i] = byte(i * 7)
		}
		for _, off := range []int{0, 3, 8} {
			ct, err := ae.Seal(key, nonce, misaligned(pt, off), []byte("pqpg-ad"))
			if err != nil {
				t.Fatal(err)
			}
			s := sha256.Sum256(ct)
			if got := hex.EncodeToString(s[:]); got != digest {
				t.Fatalf("len %d off %d: ciphertext digest %s, want %s", n, off, got, digest)
			}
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

package pqkey

import (
	"errors"
	"testing"

	"github.com/gh4rib/pqpg/internal/crypto"
)

// TestRetiredKeyRefused: a key whose algorithm liboqs 0.17.0 changed is
// refused as retired, not as malformed data, so that the message tells the
// user to generate a new one.
func TestRetiredKeyRefused(t *testing.T) {
	for name, kind := range map[string]crypto.Kind{
		"Hybrid-Oqs-HQC-5+X448":                    crypto.KindKEM,
		"Hybrid-Oqs-MAYO-5+Ed448":                  crypto.KindSignature,
		"Hybrid-Oqs-mqom2_cat5_gf16_fast_r5+Ed448": crypto.KindSignature,
	} {
		err := checkMaterial(PublicKey{Algorithm: algo(t, name), Material: make([]byte, 64)}, kind)
		if !errors.Is(err, crypto.ErrRetired) || errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

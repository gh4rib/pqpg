package packet

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/gh4rib/pqpg/internal/identity"
	"github.com/gh4rib/pqpg/internal/pqkey"
)

// revoked returns kr and pub with a revocation made at `at` added to the
// key, signed by kr's own key.
func revoked(t *testing.T, kr *identity.Keyring, reason pqkey.RevocationReason, at time.Time) (*identity.Keyring, *identity.Profile) {
	t.Helper()
	dsa, err := crypto.NewRegistry().GetDSA(kr.Profile.DSASuite)
	if err != nil {
		t.Fatal(err)
	}
	k := *kr.Profile.Key
	k.Revocations = nil
	if _, err := k.Revoke(reason, "", at, func(m []byte) ([]byte, error) { return dsa.Sign(kr.DSAPrivKey, m) }); err != nil {
		t.Fatal(err)
	}
	p, err := identity.ProfileFromKey(&k)
	if err != nil {
		t.Fatal(err)
	}
	out := *kr
	out.Profile = *p
	return &out, p
}

func expired(p identity.Profile) *identity.Profile {
	p.Info.Expires = time.Now().Add(-time.Minute)
	return &p
}

func TestSealersRefuseUnusableKeys(t *testing.T) {
	alice, _ := loadTestIdentity(t, "alice")
	bob, bobPub := loadTestIdentity(t, "bob")
	revAlice, _ := revoked(t, alice, pqkey.ReasonRetired, time.Now())
	_, revBobPub := revoked(t, bob, pqkey.ReasonSuperseded, time.Now())
	expAlice := *alice
	expAlice.Profile = *expired(alice.Profile)

	var out bytes.Buffer
	cases := map[string]error{
		"to a revoked recipient":    Seal(bytes.NewReader(nil), &out, alice, []*identity.Profile{revBobPub}, "None"),
		"to an expired recipient":   Seal(bytes.NewReader(nil), &out, alice, []*identity.Profile{expired(*bobPub)}, "None"),
		"from a revoked sender":     Seal(bytes.NewReader(nil), &out, revAlice, []*identity.Profile{bobPub}, "None"),
		"from an expired sender":    Seal(bytes.NewReader(nil), &out, &expAlice, []*identity.Profile{bobPub}, "None"),
		"vault with a revoked key":  VaultSeal(bytes.NewReader(nil), &out, revAlice, "None"),
		"vault with an expired key": VaultSeal(bytes.NewReader(nil), &out, &expAlice, "None"),
	}
	_, err := SignDetached(bytes.NewReader(nil), revAlice)
	cases["detached signature by a revoked key"] = err
	for name, err := range cases {
		if !errors.Is(err, pqkey.ErrRevoked) && !errors.Is(err, pqkey.ErrExpired) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if out.Len() != 0 {
		t.Errorf("refused operations wrote %d bytes", out.Len())
	}
}

// TestOpenChecksSignerStateAtSigningTime: a soft revocation after a
// signature leaves it valid; a hard one, or a soft one before it, voids it.
// Decrypting with a revoked key of your own still works.
func TestOpenChecksSignerStateAtSigningTime(t *testing.T) {
	alice, alicePub := loadTestIdentity(t, "alice")
	bob, bobPub := loadTestIdentity(t, "bob")
	data := []byte("signed before the revocation")
	env := seal(t, alice, data, "None", bobPub)
	sig, err := SignDetached(bytes.NewReader(data), alice)
	if err != nil {
		t.Fatal(err)
	}
	later, earlier := time.Now().Add(time.Hour), time.Now().Add(-time.Hour)

	for name, c := range map[string]struct {
		reason pqkey.RevocationReason
		at     time.Time
		valid  bool
	}{
		"soft, after":  {pqkey.ReasonSuperseded, later, true},
		"soft, before": {pqkey.ReasonRetired, earlier, false},
		"hard, after":  {pqkey.ReasonCompromised, later, false},
		"no reason":    {pqkey.ReasonNone, later, false},
	} {
		t.Run(name, func(t *testing.T) {
			_, sender := revoked(t, alice, c.reason, c.at)
			got, _, err := open(newTestStore(t), bob, env, sender)
			if c.valid != (err == nil) {
				t.Errorf("envelope: err = %v, want valid %v", err, c.valid)
			}
			if err != nil && len(got) != 0 {
				t.Error("a refused envelope released output")
			}
			if _, err := VerifyDetached(bytes.NewReader(data), []byte(sig), sender); c.valid != (err == nil) {
				t.Errorf("detached signature: err = %v, want valid %v", err, c.valid)
			}
		})
	}

	// A signature dated after the signer's key expired is refused.
	if _, _, err := open(newTestStore(t), bob, env, expiredAt(*alicePub, time.Now().Add(-time.Hour))); !errors.Is(err, pqkey.ErrExpired) {
		t.Errorf("signature after expiry: %v", err)
	}

	// Detached signatures v3 sign their creation time: one made before the
	// key expired still verifies after it, one dated at the expiry does not.
	info, err := VerifyDetached(bytes.NewReader(data), []byte(sig), alicePub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyDetached(bytes.NewReader(data), []byte(sig), expiredAt(*alicePub, time.Now())); err != nil {
		t.Errorf("signature made before the key expired: %v", err)
	}
	if _, err := VerifyDetached(bytes.NewReader(data), []byte(sig), expiredAt(*alicePub, info.Created)); !errors.Is(err, pqkey.ErrExpired) {
		t.Errorf("signature made when the key expired: %v", err)
	}

	// The recipient's own key is revoked: decrypting still works.
	revBob, _ := revoked(t, bob, pqkey.ReasonCompromised, earlier)
	if got, _, err := open(newTestStore(t), revBob, env, alicePub); err != nil || !bytes.Equal(got, data) {
		t.Errorf("decrypt with a revoked key of your own: %v", err)
	}
}

func expiredAt(p identity.Profile, at time.Time) *identity.Profile {
	p.Info.Expires = at
	return &p
}

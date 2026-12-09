package packet

import (
	"fmt"
	"time"

	"github.com/gh4rib/pqpg/internal/identity"
)

// checkUsable refuses a key that is revoked or expired now: PQPG neither
// encrypts to such a key nor signs or seals with it (decrypting with it is
// still allowed). whose names the key in the error ("your", "the
// recipient's").
func checkUsable(p *identity.Profile, whose string) error {
	if err := p.Info.UsableNow(time.Now()); err != nil {
		return fmt.Errorf("%s key %s (%s): %w", whose, p.Fingerprint, p.UserID(), err)
	}
	return nil
}

// checkSignedAt refuses a signature the key made at unix time ts (a signed
// time: an envelope's inner header, a signature v3's creation time) if the
// key did not exist or had expired then, or a revocation voids it (any
// hard revocation, or a soft one made at or before ts; see
// pqkey.Info.Revoked).
func checkSignedAt(p *identity.Profile, ts int64) error {
	if err := p.Info.ValidAt(time.Unix(ts, 0)); err != nil {
		return fmt.Errorf("signature by %s (%s), made %s: %w", p.Fingerprint, p.UserID(), time.Unix(ts, 0).UTC().Format(time.RFC3339), err)
	}
	return nil
}

package pqkey

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func TestSetExpiry(t *testing.T) {
	for _, alg := range []string{"ML-DSA-65", "LMS_H5_W4"} {
		t.Run(alg, func(t *testing.T) {
			k, sign := build(t, alg, "ML-KEM-768")
			old := reparse(t, k) // a contact's copy from before the change
			calls := 0
			counted := func(m []byte) ([]byte, error) { calls++; return sign(m) }

			// Longer: three years from creation.
			if _, err := k.SetExpiry(t0.Add(3*365*24*time.Hour), t0.Add(time.Hour), counted); err != nil {
				t.Fatal(err)
			}
			if calls != 1 {
				t.Errorf("signed %d times, want once", calls)
			}
			info, err := reparse(t, k).Verify()
			if err != nil {
				t.Fatal(err)
			}
			if !info.Expires.Equal(t0.Add(3 * 365 * 24 * time.Hour)) {
				t.Errorf("expires %v", info.Expires)
			}
			want, _ := old.Verify()
			if !equalPrefs(info, want) {
				t.Error("the preferences changed")
			}

			// Never, then a shorter expiry: the newest signature decides.
			if _, err := k.SetExpiry(time.Time{}, t0.Add(2*time.Hour), sign); err != nil {
				t.Fatal(err)
			}
			if info, _ := reparse(t, k).Verify(); !info.Expires.IsZero() {
				t.Errorf("expires %v, want never", info.Expires)
			}
			if _, err := k.SetExpiry(t0.Add(24*time.Hour), t0.Add(3*time.Hour), sign); err != nil {
				t.Fatal(err)
			}
			if info, _ := reparse(t, k).Verify(); !info.Expires.Equal(t0.Add(24 * time.Hour)) {
				t.Errorf("expires %v, want one day after creation", info.Expires)
			}

			// Every signature has its own salt.
			salts := map[string]bool{}
			for _, s := range k.DirectSigs {
				if salts[string(s.salt)] {
					t.Error("salt reused")
				}
				salts[string(s.salt)] = true
			}

			// A contact's old copy takes the new signatures; an old copy
			// merged into the new one changes nothing.
			if _, err := old.Merge(k); err != nil {
				t.Fatal(err)
			}
			if info, _ := reparse(t, old).Verify(); !info.Expires.Equal(t0.Add(24 * time.Hour)) {
				t.Errorf("merged copy expires %v", info.Expires)
			}
			stale := reparse(t, k)
			stale.DirectSigs = stale.DirectSigs[:1]
			if _, err := k.Merge(stale); err != nil {
				t.Fatal(err)
			}
			if info, _ := k.Verify(); !info.Expires.Equal(t0.Add(24 * time.Hour)) {
				t.Errorf("an older copy changed the expiry to %v", info.Expires)
			}
		})
	}
}

func equalPrefs(a, b Info) bool {
	return bytes.Equal(ids(a.AEAD), ids(b.AEAD)) && bytes.Equal(ids(a.Hash), ids(b.Hash)) && bytes.Equal(ids(a.Compression), ids(b.Compression))
}

func TestSetExpiryRefuses(t *testing.T) {
	k, sign := build(t, "ML-DSA-65", "ML-KEM-768")
	_, otherSign := build(t, "ML-DSA-65", "ML-KEM-768")
	n := len(k.DirectSigs)
	for name, c := range map[string]struct {
		expires, at time.Time
		sign        SignFunc
		want        error
	}{
		"same second as the current one": {t0.Add(48 * time.Hour), t0.Add(500 * time.Millisecond), sign, ErrNotNewer},
		"before it":                      {t0.Add(48 * time.Hour), t0.Add(-time.Hour), sign, ErrNotNewer},
		"expiry before the signature":    {t0.Add(time.Hour), t0.Add(2 * time.Hour), sign, ErrBadExpiry},
		"expiry out of range":            {t0.Add(MaxLifetime + time.Hour), t0.Add(time.Hour), sign, ErrBadExpiry},
		"another key's signer":           {t0.Add(48 * time.Hour), t0.Add(time.Hour), otherSign, nil},
	} {
		_, err := k.SetExpiry(c.expires, c.at, c.sign)
		if err == nil || (c.want != nil && !errors.Is(err, c.want)) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(k.DirectSigs) != n {
		t.Error("a refused change was added to the key")
	}
}

// TestSetExpiryTamper: changing any octet of the new self-signature never
// yields a valid key with another expiry.
func TestSetExpiryTamper(t *testing.T) {
	k, sign := build(t, "ML-DSA-65", "ML-KEM-768")
	s, err := k.SetExpiry(t0.Add(10*365*24*time.Hour), t0.Add(time.Hour), sign)
	if err != nil {
		t.Fatal(err)
	}
	enc, body := k.Encode(), s.body()
	at := bytes.Index(enc, body)
	if at < 0 {
		t.Fatal("signature not found in the encoded key")
	}
	want, _ := k.Verify()
	for i := range body {
		bad := bytes.Clone(enc)
		bad[at+i] ^= 0x01
		pk, err := Parse(bad)
		if err != nil {
			continue
		}
		if info, err := pk.Verify(); err == nil && !info.Expires.Equal(want.Expires) {
			t.Fatalf("octet %d: a changed signature gives expiry %v", i, info.Expires)
		}
	}
}

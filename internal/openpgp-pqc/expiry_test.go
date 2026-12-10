package openpgp_pqc

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/ProtonMail/gopenpgp/v3/crypto"
)

// allSignatures returns every signature packet of an armored key.
func allSignatures(t *testing.T, armored []byte) []*packet.Signature {
	t.Helper()
	k := mustKey(t, armored)
	defer k.ClearPrivateParams()
	ent := k.GetEntity()
	var sigs []*packet.Signature
	add := func(vs []*packet.VerifiableSignature) {
		for _, v := range vs {
			sigs = append(sigs, v.Packet)
		}
	}
	add(ent.DirectSignatures)
	add(ent.Revocations)
	for _, id := range ent.Identities {
		add(id.SelfCertifications)
	}
	for _, sk := range ent.Subkeys {
		add(sk.Bindings)
		for _, b := range sk.Bindings {
			if b.Packet.EmbeddedSignature != nil {
				sigs = append(sigs, b.Packet.EmbeddedSignature)
			}
		}
	}
	return sigs
}

// TestSetExpiry revives an expired key, shortens it, and removes its expiry.
func TestSetExpiry(t *testing.T) {
	e := NewEngine()
	alice, _ := testKeys(t, false)
	created := time.Now().Add(-48 * time.Hour).Truncate(time.Second)
	k := generate(t, KeyOptions{Lifetime: 24 * time.Hour, Created: created})
	if !inspect(t, k.pub).Expired {
		t.Fatal("test key not expired")
	}

	u, err := e.SetExpiry(k.priv, passphrase, 365*24*time.Hour, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string][]byte{"public": u.Public, "private": u.Private} {
		info := inspect(t, key)
		if info.Expired || !info.Expires.Equal(u.Expires) || time.Until(info.Expires) < 364*24*time.Hour {
			t.Errorf("%s key: expires %v (expired %v), want %v", name, info.Expires, info.Expired, u.Expires)
		}
		if info.Fingerprint != inspect(t, k.pub).Fingerprint || !info.Created.Equal(created) {
			t.Errorf("%s key: another key came back", name)
		}
	}
	if inspect(t, u.Public).Private || !inspect(t, u.Private).Private {
		t.Error("public and private outputs mixed up")
	}

	// The revived key works, and the private key is still protected by the
	// same passphrase.
	var msg, out bytes.Buffer
	if err := e.Encrypt(strings.NewReader("revived"), &msg, EncryptOptions{Recipients: [][]byte{u.Public}, SignerPriv: alice.priv, Passphrase: passphrase}); err != nil {
		t.Fatalf("encrypt to the revived key: %v", err)
	}
	if err := e.Decrypt(&msg, &out, DecryptOptions{PrivateKey: u.Private, Passphrase: passphrase, Senders: [][]byte{alice.pub}}); err != nil || out.String() != "revived" {
		t.Fatalf("decrypt with the revived key: %q, %v", out.String(), err)
	}
	if _, err := crypto.NewPrivateKeyFromArmored(string(u.Private), []byte("wrong")); err == nil {
		t.Error("the private key opens with a wrong passphrase")
	}
	if locked := mustKey(t, u.Private); func() bool { l, _ := locked.IsLocked(); return !l }() {
		t.Error("the private key was written unprotected")
	}
	var sig bytes.Buffer
	if err := e.SignDetached(strings.NewReader("x"), &sig, u.Private, passphrase); err != nil {
		t.Errorf("sign with the revived key: %v", err)
	}

	// Every v6 signature has its own salt (RFC 9580 section 5.2.4).
	salts := map[string]bool{}
	for _, s := range allSignatures(t, u.Private) {
		if salts[string(s.Salt())] {
			t.Errorf("salt reused by a %v signature", s.SigType)
		}
		salts[string(s.Salt())] = true
	}

	// Shorter, then never.
	later := time.Now().Add(2 * time.Second)
	short, err := e.SetExpiry(u.Private, passphrase, time.Hour, later)
	if err != nil {
		t.Fatal(err)
	}
	if info, _ := InspectKey(short.Public, nil, later.Add(2*time.Hour)); !info.Expired {
		t.Error("shortened expiry not in effect")
	}
	never, err := e.SetExpiry(short.Private, passphrase, 0, later.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if info, _ := InspectKey(never.Public, nil, later.Add(2*time.Second)); !info.Expires.IsZero() || !never.Expires.IsZero() {
		t.Errorf("key still expires at %v", info.Expires)
	}
}

func TestSetExpiryRefuses(t *testing.T) {
	e := NewEngine()
	k := generate(t, KeyOptions{Lifetime: 24 * time.Hour})
	if _, err := e.SetExpiry(k.priv, []byte("wrong"), time.Hour, time.Time{}); err == nil {
		t.Error("wrong passphrase accepted")
	}
	if _, err := e.SetExpiry(k.pub, passphrase, time.Hour, time.Time{}); err == nil {
		t.Error("a public key was changed")
	}
	for _, bad := range []time.Duration{-time.Second, time.Millisecond, MaxLifetime + time.Second} {
		if _, err := e.SetExpiry(k.priv, passphrase, bad, time.Time{}); err == nil {
			t.Errorf("lifetime %v accepted", bad)
		}
	}
	// Signatures older than the current ones would not take effect.
	if _, err := e.SetExpiry(k.priv, passphrase, time.Hour, time.Now().Add(-time.Hour)); err == nil {
		t.Error("a signature older than the key's self-signature was made")
	}
	revoked := mustApply(t, k.priv, k.rev)
	if _, err := e.SetExpiry(revoked, passphrase, time.Hour, time.Time{}); !errors.Is(err, ErrKeyRevoked) {
		t.Errorf("revoked key: %v", err)
	}
	if _, err := e.SetExpiry(classicalKey(t).priv, passphrase, time.Hour, time.Time{}); err == nil {
		t.Error("a classical key was accepted")
	}
}

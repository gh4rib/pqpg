package openpgp_pqc

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

func generate(t *testing.T, opts KeyOptions) keyPair {
	t.Helper()
	if opts.Name == "" {
		opts.Name, opts.Email = "Carol", "carol@example.org"
	}
	if opts.Passphrase == nil {
		opts.Passphrase = passphrase
	}
	k, err := NewEngine().GenerateKey(opts)
	if err != nil {
		t.Fatal(err)
	}
	return keyPair{k.Public, k.Private, k.Revocation}
}

func inspect(t *testing.T, key []byte, known ...[]byte) KeyInfo {
	t.Helper()
	info, err := InspectKey(key, known, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func TestKeyLifetime(t *testing.T) {
	created := time.Now().Add(-time.Hour).Truncate(time.Second)
	k := generate(t, KeyOptions{Lifetime: 24 * time.Hour, Created: created})
	info := inspect(t, k.pub)
	if !info.Expires.Equal(created.Add(24*time.Hour)) || info.Expired {
		t.Fatalf("expires %v (expired %v), want %v", info.Expires, info.Expired, created.Add(24*time.Hour))
	}
	if !info.Created.Equal(created) {
		t.Errorf("created %v, want %v", info.Created, created)
	}
	if never := inspect(t, generate(t, KeyOptions{}).pub); !never.Expires.IsZero() {
		t.Errorf("a key without lifetime expires at %v", never.Expires)
	}
	for _, bad := range []time.Duration{-time.Second, time.Millisecond, MaxLifetime + time.Second} {
		if _, err := NewEngine().GenerateKey(KeyOptions{Name: "X", Lifetime: bad}); err == nil {
			t.Errorf("lifetime %v accepted", bad)
		}
	}
}

func TestExpiredKeyIsRefused(t *testing.T) {
	e := NewEngine()
	alice, _ := testKeys(t, false)
	old := generate(t, KeyOptions{Lifetime: 24 * time.Hour, Created: time.Now().Add(-48 * time.Hour)})
	if !inspect(t, old.pub).Expired {
		t.Fatal("key not reported as expired")
	}
	var out bytes.Buffer
	err := e.Encrypt(strings.NewReader("x"), &out, EncryptOptions{Recipients: [][]byte{old.pub}, SignerPriv: alice.priv, Passphrase: passphrase})
	if err == nil {
		t.Error("encrypted to an expired key")
	}
	if err := e.SignDetached(strings.NewReader("x"), &out, old.priv, passphrase); err == nil {
		t.Error("signed with an expired key")
	}
}

func TestRevocation(t *testing.T) {
	e := NewEngine()
	k := generate(t, KeyOptions{})
	other := generate(t, KeyOptions{Name: "Dave", Email: "dave@example.org"})

	// A signature made before the revocation.
	var sig bytes.Buffer
	if err := e.SignDetached(strings.NewReader("data"), &sig, k.priv, passphrase); err != nil {
		t.Fatal(err)
	}

	if inspect(t, k.rev).Private {
		t.Fatal("the revocation certificate holds private key material")
	}
	// The certificate made at generation revokes the key, with no reason.
	revoked, err := ApplyRevocation(k.pub, k.rev)
	if err != nil {
		t.Fatal(err)
	}
	info := inspect(t, revoked)
	if !info.Revoked || len(info.Revocations) != 1 || info.Revocations[0].Reason != ReasonNone {
		t.Fatalf("after the generated certificate: %+v", info.Revocations)
	}
	if inspect(t, k.pub).Revoked {
		t.Fatal("the generated public key is already revoked")
	}
	// Applying it again adds nothing.
	again, err := ApplyRevocation(revoked, k.rev)
	if err != nil || len(inspect(t, again).Revocations) != 1 {
		t.Fatalf("second apply: %v, %d revocations", err, len(inspect(t, again).Revocations))
	}

	// A revocation with a reason, made with the private key.
	cert, err := e.Revoke(k.priv, passphrase, ReasonCompromised, "laptop stolen")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Revoke(k.priv, []byte("wrong"), ReasonCompromised, ""); err == nil {
		t.Error("revoked with a wrong passphrase")
	}
	if _, err := e.Revoke(k.priv, passphrase, RevocationReason(99), ""); err == nil {
		t.Error("unknown reason accepted")
	}
	revoked, err = ApplyRevocation(k.pub, cert)
	if err != nil {
		t.Fatal(err)
	}
	info = inspect(t, revoked)
	if len(info.Revocations) != 1 || info.Revocations[0].Reason != ReasonCompromised || info.Revocations[0].Text != "laptop stolen" {
		t.Fatalf("revocations: %+v", info.Revocations)
	}

	// The locked private key can take the revocation too, and stays locked.
	revokedPriv, err := ApplyRevocation(k.priv, cert)
	if err != nil {
		t.Fatal(err)
	}
	if pk := mustKey(t, revokedPriv); !pk.IsPrivate() {
		t.Fatal("private key became public")
	} else if locked, _ := pk.IsLocked(); !locked {
		t.Fatal("private key was unlocked")
	}

	// A revoked key cannot receive, sign or verify.
	var out bytes.Buffer
	if err := e.Encrypt(strings.NewReader("x"), &out, EncryptOptions{Recipients: [][]byte{revoked}, Password: []byte("pw")}); err == nil {
		t.Error("encrypted to a revoked key")
	}
	if err := e.SignDetached(strings.NewReader("x"), &out, revokedPriv, passphrase); err == nil {
		t.Error("signed with a revoked key")
	}
	if err := e.VerifyDetached(strings.NewReader("data"), bytes.NewReader(sig.Bytes()), revoked); err == nil {
		t.Error("a revoked key still verifies")
	}

	// A lone revocation signature (GnuPG's certificate shape) works too.
	var bare bytes.Buffer
	if err := mustKey(t, cert).GetEntity().Revocations[0].Packet.Serialize(&bare); err != nil {
		t.Fatal(err)
	}
	if !inspect(t, mustApply(t, k.pub, bare.Bytes())).Revoked {
		t.Error("bare revocation signature not applied")
	}

	// Another key's certificate, or a damaged one, is refused.
	if _, err := ApplyRevocation(k.pub, other.rev); !errors.Is(err, ErrNoValidRevocation) {
		t.Errorf("other key's certificate: %v", err)
	}
	if _, err := ApplyRevocation(k.pub, k.pub); !errors.Is(err, ErrNoValidRevocation) {
		t.Errorf("a key without revocation as certificate: %v", err)
	}
	if _, err := ApplyRevocation(k.pub, tamperArmored(t, cert)); err == nil {
		t.Error("damaged certificate accepted")
	}
}

// tamperArmored returns the certificate in binary with one bit of its key
// revocation signature flipped.
func tamperArmored(t *testing.T, armored []byte) []byte {
	t.Helper()
	k := mustKey(t, armored)
	raw, err := k.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	var sig bytes.Buffer
	if err := k.GetEntity().Revocations[0].Packet.Serialize(&sig); err != nil {
		t.Fatal(err)
	}
	i := bytes.Index(raw, sig.Bytes())
	if i < 0 {
		t.Fatal("revocation signature not found in the certificate")
	}
	raw[i+sig.Len()-10] ^= 1
	return raw
}

func TestCertify(t *testing.T) {
	e := NewEngine()
	alice, bob := testKeys(t, false)

	certified, err := e.Certify(alice.pub, "", bob.priv, passphrase)
	if err != nil {
		t.Fatal(err)
	}
	info := inspect(t, certified, bob.pub, alice.pub)
	if len(info.UserIDs) != 1 || info.UserIDs[0].ID != "Alice <alice@example.org>" {
		t.Fatalf("user IDs: %+v", info.UserIDs)
	}
	certs := info.UserIDs[0].Certifications
	if len(certs) != 1 || !certs[0].Verified || certs[0].Signer != "Bob <bob@example.org>" {
		t.Fatalf("certifications: %+v", certs)
	}
	bobFP := mustKey(t, bob.pub).GetFingerprint()
	if certs[0].Issuer != bobFP {
		t.Errorf("issuer %s, want %s", certs[0].Issuer, bobFP)
	}

	// Without Bob's key the certification is listed but not verified.
	if c := inspect(t, certified, alice.pub).UserIDs[0].Certifications; len(c) != 1 || c[0].Verified {
		t.Errorf("without the certifier's key: %+v", c)
	}
	// A private key as target yields only the public key.
	fromPriv, err := e.Certify(alice.priv, "Alice <alice@example.org>", bob.priv, passphrase)
	if err != nil {
		t.Fatal(err)
	}
	if inspect(t, fromPriv).Private {
		t.Error("certify returned private key material")
	}
	if _, err := e.Certify(alice.pub, "", alice.priv, passphrase); err == nil {
		t.Error("a key certified itself")
	}
	if _, err := e.Certify(alice.pub, "Mallory <m@example.org>", bob.priv, passphrase); err == nil {
		t.Error("certified a user ID the key does not have")
	}
	if _, err := e.Certify(alice.pub, "", bob.priv, []byte("wrong")); err == nil {
		t.Error("certified with a wrong passphrase")
	}
	expired := generate(t, KeyOptions{Lifetime: time.Hour, Created: time.Now().Add(-2 * time.Hour)})
	if _, err := e.Certify(alice.pub, "", expired.priv, passphrase); err == nil {
		t.Error("an expired key certified")
	}
}

func TestMultipleRecipients(t *testing.T) {
	e := NewEngine()
	alice, bob := testKeys(t, false)
	carol := generate(t, KeyOptions{})
	_, outsider := testKeys(t, true)

	var msg bytes.Buffer
	err := e.Encrypt(strings.NewReader("for three"), &msg, EncryptOptions{
		Recipients: [][]byte{bob.pub, carol.pub}, SignerPriv: alice.priv, Passphrase: passphrase, EncryptToSigner: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, k := range map[string]keyPair{"alice": alice, "bob": bob, "carol": carol} {
		var out bytes.Buffer
		err := e.Decrypt(bytes.NewReader(msg.Bytes()), &out, DecryptOptions{PrivateKey: k.priv, Passphrase: passphrase, Senders: [][]byte{carol.pub, alice.pub}})
		if err != nil || out.String() != "for three" {
			t.Errorf("%s: %q, %v", name, out.String(), err)
		}
	}
	var out bytes.Buffer
	if err := e.Decrypt(bytes.NewReader(msg.Bytes()), &out, DecryptOptions{PrivateKey: outsider.priv, Passphrase: passphrase, Senders: [][]byte{alice.pub}}); err == nil || out.Len() > 0 {
		t.Errorf("outsider decrypted: %v", err)
	}
	// The wrong sender list fails and releases nothing.
	if err := e.Decrypt(bytes.NewReader(msg.Bytes()), &out, DecryptOptions{PrivateKey: bob.priv, Passphrase: passphrase, Senders: [][]byte{carol.pub}}); err == nil || out.Len() > 0 {
		t.Errorf("verified against the wrong sender: %v", err)
	}
	if err := e.Encrypt(strings.NewReader("x"), &out, EncryptOptions{SignerPriv: alice.priv, Passphrase: passphrase}); err == nil {
		t.Error("encrypted to nobody")
	}
}

func TestPasswordEncryption(t *testing.T) {
	e := NewEngine()
	alice, bob := testKeys(t, false)
	pw := []byte("a long shared password")

	seal := func(opts EncryptOptions) []byte {
		t.Helper()
		var msg bytes.Buffer
		if err := e.Encrypt(strings.NewReader("secret"), &msg, opts); err != nil {
			t.Fatal(err)
		}
		return msg.Bytes()
	}
	open := func(msg []byte, opts DecryptOptions) (string, error) {
		var out bytes.Buffer
		err := e.Decrypt(bytes.NewReader(msg), &out, opts)
		if err != nil && out.Len() > 0 {
			t.Fatalf("failed decryption released %d bytes", out.Len())
		}
		return out.String(), err
	}

	signed := seal(EncryptOptions{Password: pw, SignerPriv: alice.priv, Passphrase: passphrase})
	if string(pw) != "a long shared password" {
		t.Fatal("Encrypt wiped the caller's password")
	}
	if got, err := open(signed, DecryptOptions{Password: pw, Senders: [][]byte{alice.pub}}); err != nil || got != "secret" {
		t.Fatalf("signed password message: %q, %v", got, err)
	}
	if _, err := open(signed, DecryptOptions{Password: []byte("wrong password"), Senders: [][]byte{alice.pub}}); err == nil {
		t.Error("wrong password accepted")
	}
	if _, err := open(signed, DecryptOptions{Password: pw, Senders: [][]byte{bob.pub}}); err == nil {
		t.Error("verified against the wrong sender")
	}

	unsigned := seal(EncryptOptions{Password: pw})
	if _, err := open(unsigned, DecryptOptions{Password: pw, Senders: [][]byte{alice.pub}}); err == nil {
		t.Error("unsigned message verified")
	}
	if got, err := open(unsigned, DecryptOptions{Password: pw, AllowUnsigned: true}); err != nil || got != "secret" {
		t.Fatalf("unsigned password message: %q, %v", got, err)
	}
	if _, err := open(unsigned, DecryptOptions{Password: []byte("nope"), AllowUnsigned: true}); err == nil {
		t.Error("unsigned message opened with a wrong password")
	}
	if _, err := open(unsigned, DecryptOptions{Password: pw}); err == nil {
		t.Error("no sender and no AllowUnsigned accepted")
	}

	// AllowUnsigned needs a password and no sender keys.
	both := seal(EncryptOptions{Recipients: [][]byte{bob.pub}, Password: pw, SignerPriv: alice.priv, Passphrase: passphrase})
	for _, opts := range []DecryptOptions{
		{PrivateKey: bob.priv, Passphrase: passphrase, AllowUnsigned: true},
		{Password: pw, Senders: [][]byte{alice.pub}, AllowUnsigned: true},
	} {
		if _, err := open(both, opts); !errors.Is(err, ErrUnsignedNotAllowed) {
			t.Errorf("%+v: %v", opts.AllowUnsigned, err)
		}
	}
	// A message for a key and a password opens either way.
	if got, err := open(both, DecryptOptions{PrivateKey: bob.priv, Passphrase: passphrase, Senders: [][]byte{alice.pub}}); err != nil || got != "secret" {
		t.Errorf("by key: %q, %v", got, err)
	}
	if got, err := open(both, DecryptOptions{Password: pw, Senders: [][]byte{alice.pub}}); err != nil || got != "secret" {
		t.Errorf("by password: %q, %v", got, err)
	}
	if _, err := open(both, DecryptOptions{PrivateKey: bob.priv, Passphrase: passphrase, Password: pw, Senders: [][]byte{alice.pub}}); err == nil {
		t.Error("key and password together accepted")
	}
}

package packet

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// TestDetachedSignatureV3: a hybrid key signs and verifies; a signature in
// the old JSON format (detached v2, or the unversioned stateful one) is
// refused with ErrOldSignatureFormat.
func TestDetachedSignatureV3(t *testing.T) {
	bob, bobPub := loadTestIdentity(t, "bob") // hybrid DSA
	msg := []byte("signed data")
	sig, err := SignDetached(bytes.NewReader(msg), bob)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(sig, "-----BEGIN PQPG SIGNATURE-----") {
		t.Fatalf("armor %.40q", sig)
	}
	if _, err := VerifyDetached(bytes.NewReader(msg), []byte(sig), bobPub); err != nil {
		t.Fatalf("current signature: %v", err)
	}
	old := "-----BEGIN PQPG DETACHED SIGNATURE-----\n" + b64(`{"v":2,"sender_name":"bob","timestamp":1,"dsa_suite":"x","hash_suite":"SHAKE256","signature":""}`) + "\n-----END PQPG DETACHED SIGNATURE-----\n"
	if _, err := VerifyDetached(bytes.NewReader(msg), []byte(old), bobPub); !errors.Is(err, ErrOldSignatureFormat) {
		t.Errorf("old format: %v", err)
	}
}

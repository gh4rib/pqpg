package packet

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

// editHeaderLine returns lines with the base64 JSON header after boundary
// replaced by edit(header). The edit works on the raw JSON text, so a test
// can keep every other byte unchanged.
func editHeaderLine(t *testing.T, lines []string, boundary string, edit func(string) string) []string {
	t.Helper()
	out := append([]string(nil), lines...)
	i := envelopeLine(t, out, boundary, 0)
	raw, err := base64.StdEncoding.DecodeString(out[i])
	if err != nil {
		t.Fatal(err)
	}
	edited := edit(string(raw))
	if edited == string(raw) {
		t.Fatalf("edit changed nothing in %s", raw)
	}
	out[i] = base64.StdEncoding.EncodeToString([]byte(edited))
	return out
}

// truncations returns copies of a chunked file with chunks removed from the
// end, keeping the end marker: the attack that versions without a final flag
// accepted whenever the new last chunk ended in valid-looking padding.
func truncations(lines []string, start, end int) map[string][]string {
	out := map[string][]string{}
	for drop := 1; drop < end-start; drop++ {
		c := append(append([]string(nil), lines[:end-drop]...), lines[end:]...)
		out[strings.Repeat("-", drop)] = c
	}
	out["all chunks"] = append(append([]string(nil), lines[:start]...), lines[end:]...)
	return out
}

func chunkRange(t *testing.T, lines []string, payloadBoundary, endBoundary string) (int, int) {
	t.Helper()
	start := envelopeLine(t, lines, payloadBoundary, 0)
	end := start
	for lines[end] != endBoundary {
		end++
	}
	return start, end
}

func TestVaultV3RejectsTruncation(t *testing.T) {
	alice, _ := loadTestIdentity(t, "alice")
	// 3 full chunks of data: the 4th chunk is only padding, and the data
	// chunks end in random bytes, so plain padding checks often pass.
	for _, size := range []int{3 * ChunkSize, 3*ChunkSize + 100} {
		vault := sealVault(t, alice, randomBytes(t, size), "None")
		lines := strings.Split(string(vault), "\n")
		start, end := chunkRange(t, lines, VaultPayloadBoundary, VaultEndBoundary)
		for name, c := range truncations(lines, start, end) {
			if got, _, err := openVault(alice, []byte(strings.Join(c, "\n"))); err == nil || len(got) != 0 {
				t.Errorf("size %d, truncated %s: err=%v, %d bytes", size, name, err, len(got))
			}
		}
	}
}

// TestFullChunkCanLookPadded documents why vault v3 exists: a v2
// vault of full chunks, cut after a chunk that happens to end in a valid
// padding length, opens with an error-free short result.
func TestFullChunkCanLookPadded(t *testing.T) {
	// Not exercised on random data (it needs ~16 tries); the property is
	// checked directly: a ChunkSize chunk whose last two bytes are 2..4096
	// passes stripFinalPadding.
	chunk := make([]byte, ChunkSize)
	chunk[ChunkSize-2] = 100
	if _, ok := stripFinalPadding(chunk); !ok {
		t.Fatal("expected a full data chunk to look like a padded last chunk")
	}
}

func TestVaultV3AuthenticatesHeader(t *testing.T) {
	alice, _ := loadTestIdentity(t, "alice")
	data := randomBytes(t, 5000)
	vault := sealVault(t, alice, data, "None")
	lines := strings.Split(string(vault), "\n")
	for name, edit := range map[string]func(string) string{
		"compression None to empty": func(h string) string { return strings.Replace(h, `"compression":"None"`, `"compression":""`, 1) },
		"extra field":               func(h string) string { return strings.Replace(h, "{", `{"x":1,`, 1) },
		"downgrade to v2":           func(h string) string { return strings.Replace(h, `"v":3`, `"v":2`, 1) },
		"downgrade to v1":           func(h string) string { return strings.Replace(h, `"v":3,`, ``, 1) },
	} {
		c := editHeaderLine(t, lines, VaultHeaderBoundary, edit)
		if got, _, err := openVault(alice, []byte(strings.Join(c, "\n"))); err == nil || len(got) != 0 {
			t.Errorf("%s: err=%v, %d bytes", name, err, len(got))
		}
	}
	if got, _, err := openVault(alice, vault); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("unchanged vault: %v", err)
	}
}

func TestSharedVaultV2RejectsTruncationAndHeaderChanges(t *testing.T) {
	var v bytes.Buffer
	data := randomBytes(t, 2*ChunkSize)
	shares, err := SharedVaultLock(bytes.NewReader(data), &v, "AES-256-GCM", "SHAKE256", "None", 3, 2)
	if err != nil {
		t.Fatal(err)
	}
	unlock := func(lines []string) ([]byte, error) {
		var out bytes.Buffer
		err := SharedVaultUnlock(strings.NewReader(strings.Join(lines, "\n")), &out, shares[:2])
		return out.Bytes(), err
	}
	lines := strings.Split(v.String(), "\n")
	if got, err := unlock(lines); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("unchanged vault: %v", err)
	}
	if !strings.Contains(string(mustB64(t, lines[envelopeLine(t, lines, SharedHeaderBoundary, 0)])), `"v":2`) {
		t.Fatal("shared vault header has no \"v\":2")
	}

	start, end := chunkRange(t, lines, SharedPayloadBoundary, SharedEndBoundary)
	for name, c := range truncations(lines, start, end) {
		if got, err := unlock(c); err == nil || len(got) != 0 {
			t.Errorf("truncated %s: err=%v, %d bytes", name, err, len(got))
		}
	}
	for name, edit := range map[string]func(string) string{
		"compression": func(h string) string { return strings.Replace(h, `"compression":"None"`, `"compression":""`, 1) },
		"downgrade":   func(h string) string { return strings.Replace(h, `"v":2,`, ``, 1) },
	} {
		if got, err := unlock(editHeaderLine(t, lines, SharedHeaderBoundary, edit)); err == nil || len(got) != 0 {
			t.Errorf("%s: err=%v, %d bytes", name, err, len(got))
		}
	}
}

func mustB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestDetachedSignatureVersions: new signatures carry "v":2 and use the
// domain-separated hybrid form; relabelling one as version 1 (to have it
// checked in the legacy form) fails, and so does an unknown version.
func TestDetachedSignatureVersions(t *testing.T) {
	bob, bobPub := loadTestIdentity(t, "bob") // hybrid DSA
	msg := []byte("signed data")
	sig, err := SignCleartextStream(bytes.NewReader(msg), bob, "SHAKE256")
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyCleartextStream(bytes.NewReader(msg), sig, bobPub); err != nil {
		t.Fatalf("current signature: %v", err)
	}
	relabel := func(edit func(string) string) string {
		lines := strings.Split(sig, "\n")
		var b64Body string
		for _, l := range lines[1:] {
			if l == DetachedFooter {
				break
			}
			b64Body += l
		}
		raw := string(mustB64(t, b64Body))
		edited := edit(raw)
		if edited == raw {
			t.Fatalf("edit changed nothing in %s", raw)
		}
		return DetachedHeader + "\n" + base64.StdEncoding.EncodeToString([]byte(edited)) + "\n" + DetachedFooter + "\n"
	}
	for name, edit := range map[string]func(string) string{
		"as version 1":   func(s string) string { return strings.Replace(s, `"v": 2,`, ``, 1) },
		"future version": func(s string) string { return strings.Replace(s, `"v": 2,`, `"v": 3,`, 1) },
	} {
		if err := VerifyCleartextStream(bytes.NewReader(msg), relabel(edit), bobPub); err == nil {
			t.Errorf("signature relabelled %s verified", name)
		}
	}
}

// TestHybridSenderEnvelopeV3: Bob signs with a hybrid scheme; a v3 envelope
// verifies only in the domain-separated form.
func TestHybridSenderEnvelopeV3(t *testing.T) {
	alice, alicePub := loadTestIdentity(t, "alice")
	bob, bobPub := loadTestIdentity(t, "bob")
	data := randomBytes(t, 1000)
	env := sealStateless(t, bob, alicePub, data, "Zstd")
	got, info, err := openStatelessInfo(newTestStore(t), alice, bobPub, env)
	if err != nil || info.Version != EnvelopeVersion || !bytes.Equal(got, data) {
		t.Fatalf("err=%v, version=%d", err, info.Version)
	}
}

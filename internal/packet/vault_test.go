package packet

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/gh4rib/pqpg/internal/identity"
)

func sealVault(t *testing.T, kr *identity.Keyring, data []byte, compression string) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := VaultSeal(bytes.NewReader(data), &out, kr, compression); err != nil {
		t.Fatalf("VaultSeal: %v", err)
	}
	return out.Bytes()
}

func openVault(kr *identity.Keyring, vault []byte) ([]byte, VaultInfo, error) {
	var out bytes.Buffer
	info, err := VaultOpen(bytes.NewReader(vault), &out, kr)
	return out.Bytes(), info, err
}

// TestVaultRoundTrip covers the sizes that version 1 got wrong: empty data
// and exact multiples of ChunkSize.
func TestVaultRoundTrip(t *testing.T) {
	alice, _ := loadTestIdentity(t, "alice")
	for _, comp := range compressions {
		for _, n := range payloadSizes {
			t.Run(fmt.Sprintf("%s/%d", comp, n), func(t *testing.T) {
				data := randomBytes(t, n)
				got, info, err := openVault(alice, sealVault(t, alice, data, comp))
				if err != nil {
					t.Fatalf("VaultOpen: %v", err)
				}
				if !bytes.Equal(got, data) {
					t.Fatalf("round trip mismatch: got %d bytes, want %d", len(got), n)
				}
				if info.Version != VaultVersion || info.RecoveredEnd || info.AmbiguousEnd {
					t.Fatalf("info = %+v", info)
				}
			})
		}
	}
}

// TestVaultFinalChunkSizes walks every data size whose padded final chunk
// lands on or next to ChunkSize, where the padding rules are tightest.
func TestVaultFinalChunkSizes(t *testing.T) {
	alice, _ := loadTestIdentity(t, "alice")
	for n := ChunkSize - 4100; n <= ChunkSize+3; n += 1 {
		if n > ChunkSize-4090 && n < ChunkSize-6 {
			n = ChunkSize - 6
		}
		data := randomBytes(t, n)
		got, _, err := openVault(alice, sealVault(t, alice, data, "None"))
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("n=%d: err=%v, got %d bytes", n, err, len(got))
		}
	}
}

func TestFinalPadding(t *testing.T) {
	for n := 0; n < 3*4096; n++ {
		p := finalPadLen(n)
		if p < 2 || (n+p)%4096 != 0 {
			t.Fatalf("finalPadLen(%d) = %d", n, p)
		}
		chunk := make([]byte, n+p)
		chunk[len(chunk)-2], chunk[len(chunk)-1] = byte(p), byte(p>>8)
		data, ok := stripFinalPadding(chunk)
		if !ok || len(data) != n {
			t.Fatalf("stripFinalPadding for n=%d: ok=%v len=%d", n, ok, len(data))
		}
	}
	for _, bad := range [][]byte{nil, {1}, {0, 0}, {1, 0}, {0xff, 0xff}, append(make([]byte, 98), 100, 0)} {
		if _, ok := stripFinalPadding(bad); ok {
			t.Errorf("stripFinalPadding accepted %v", bad)
		}
	}
}

// vaultChunks returns the vault's lines and the index range of its chunks.
func vaultChunks(t *testing.T, vault []byte) ([]string, int, int) {
	t.Helper()
	lines := strings.Split(string(vault), "\n")
	start := envelopeLine(t, lines, VaultPayloadBoundary, 0)
	end := start
	for lines[end] != VaultEndBoundary {
		end++
	}
	return lines, start, end
}

func TestVaultRejectsTampering(t *testing.T) {
	alice, _ := loadTestIdentity(t, "alice")
	bob, _ := loadTestIdentity(t, "bob")
	vault := sealVault(t, alice, randomBytes(t, 2*ChunkSize+10), "None")
	lines, start, end := vaultChunks(t, vault)

	for _, i := range []int{start, end - 1} {
		tampered := append([]string(nil), lines...)
		tampered[i] = flipBase64Line(t, tampered[i], 3)
		if got, _, err := openVault(alice, []byte(strings.Join(tampered, "\n"))); err == nil || len(got) != 0 {
			t.Errorf("chunk %d tampered: err=%v, %d bytes of output", i-start, err, len(got))
		}
	}

	swapped := append([]string(nil), lines...)
	swapped[start], swapped[start+1] = swapped[start+1], swapped[start]
	if got, _, err := openVault(alice, []byte(strings.Join(swapped, "\n"))); err == nil || len(got) != 0 {
		t.Errorf("reordered chunks: err=%v, %d bytes of output", err, len(got))
	}

	if got, _, err := openVault(bob, vault); err == nil || len(got) != 0 {
		t.Errorf("another identity opened the vault: err=%v", err)
	}

	future := bytes.Replace(vault, []byte(lines[start-2]), []byte(retagVault(t, lines[start-2], VaultVersion+1)), 1)
	if _, _, err := openVault(alice, future); err == nil {
		t.Errorf("vault version %d accepted", VaultVersion+1)
	}
}

func retagVault(t *testing.T, metaLine string, version int) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(metaLine)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m["v"] = version
	raw, _ = json.Marshal(m)
	return base64.StdEncoding.EncodeToString(raw)
}

// TestVaultOpensVersion1Fixtures opens vaults written by PQPG before the
// version 2 format (testdata/legacy-v1, see testdata/README.md). The 64 KiB
// and 128 KiB vaults are the ones that older versions opened truncated.
func TestVaultOpensVersion1Fixtures(t *testing.T) {
	alice, _ := loadTestIdentity(t, "alice")
	cases := []struct {
		name      string
		size      int
		recovered bool
	}{
		{"vault-alice-none-0.vault", 0, false},
		{"vault-alice-none-1000.vault", 1000, false},
		{"vault-alice-gzip-5000.vault", 5000, false},
		{"vault-alice-none-65536.vault", ChunkSize, true},
		{"vault-alice-none-131072.vault", 2 * ChunkSize, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, info, err := openVault(alice, readFixture(t, "legacy-v1/"+c.name))
			if err != nil {
				t.Fatalf("VaultOpen: %v", err)
			}
			if !bytes.Equal(got, fixturePlaintext(c.size)) {
				t.Fatalf("got %d bytes, want %d", len(got), c.size)
			}
			if info.Version != 1 || info.RecoveredEnd != c.recovered || info.AmbiguousEnd {
				t.Fatalf("info = %+v", info)
			}
		})
	}
}

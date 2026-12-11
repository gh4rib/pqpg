package crypto

import "fmt"

// Algorithm registries for engines 1 and 2 (Core and OQS), modelled on the
// OpenPGP v6 registries of RFC 9580 section 9:
//
//   - one public-key registry for KEMs and signature schemes (section 9.1),
//     with one ID per composite, as RFC 9980 gives ML-KEM-768+X25519 its own ID;
//   - an AEAD registry, one ID per complete construction (cipher and mode),
//     because ChaCha20-Poly1305, Ascon or Deoxys-II have no separate cipher;
//   - a hash registry (section 9.5) and a compression registry (section 9.4).
//
// These are PQPG numbers, not IANA OpenPGP numbers: our hybrid combiners
// differ from RFC 9980's, so sharing its numbers would claim an
// interoperability that does not exist. ID 0 is invalid in every registry,
// the experimental ranges are never assigned, and an ID is never reused or
// renumbered, even after its algorithm is retired.
//
// Step 2 of the engines 1/2 plan adds the registries only: files and keys
// still carry algorithm names, which IDByName-style lookups map to IDs.

// PubKeyAlgo identifies a KEM or signature scheme. Public-key IDs are two
// octets (RFC 9580 uses one), because about 200 are in use already and IDs
// are never reused.
type PubKeyAlgo uint16

// AEADAlgo identifies an authenticated-encryption construction.
type AEADAlgo uint8

// HashAlgo identifies a hash function or XOF.
type HashAlgo uint8

// CompressionAlgo identifies a compression codec.
type CompressionAlgo uint8

// Experimental ranges, reserved for private use like RFC 9580's 100-110 and
// never assigned in a table.
const (
	PubKeyExperimentalFirst PubKeyAlgo = 0xFF00
	PubKeyExperimentalLast  PubKeyAlgo = 0xFFFF
	OctetExperimentalFirst             = 100 // AEAD, hash and compression
	OctetExperimentalLast              = 110
)

// Status says what an algorithm or suite may be used for.
type Status uint8

const (
	// Active algorithms may be chosen for new keys and files.
	Active Status = iota + 1
	// Deprecated algorithms still work for new keys, with a warning.
	Deprecated
	// Retired algorithms are no longer supported: the registry refuses them
	// for new and existing keys. Their IDs stay reserved and are never
	// reused, as OpenPGP never reassigns a code point.
	Retired
)

func (s Status) String() string {
	switch s {
	case Active:
		return "active"
	case Deprecated:
		return "deprecated"
	case Retired:
		return "retired"
	}
	return fmt.Sprintf("Status(%d)", uint8(s))
}

// Kind tells KEMs from signature schemes in the public-key registry.
type Kind uint8

const (
	KindKEM Kind = iota + 1
	KindSignature
)

func (k Kind) String() string {
	switch k {
	case KindKEM:
		return "KEM"
	case KindSignature:
		return "signature"
	}
	return fmt.Sprintf("Kind(%d)", uint8(k))
}

// Usage holds key-usage flags, as in the OpenPGP key flags subpacket
// (RFC 9580 section 5.2.3.29).
type Usage uint8

const (
	UsageCertify Usage = 1 << iota // sign other keys and user IDs
	UsageSign                      // sign data
	UsageEncrypt                   // receive encrypted data
)

// Library is the implementation an algorithm comes from.
type Library uint8

const (
	LibCIRCL  Library = iota + 1 // Cloudflare CIRCL, pure Go
	LibHPQC                      // Katzenpost hpqc
	LibOQS                       // liboqs through internal/oqs
	LibLMS                       // trailofbits/lms-go
	LibXMSS                      // bwesterb/go-xmssmt
	LibFalcon                    // algorand/falcon
)

func (l Library) String() string {
	switch l {
	case LibCIRCL:
		return "CIRCL"
	case LibHPQC:
		return "hpqc"
	case LibOQS:
		return "liboqs"
	case LibLMS:
		return "lms-go"
	case LibXMSS:
		return "go-xmssmt"
	case LibFalcon:
		return "algorand/falcon"
	}
	return fmt.Sprintf("Library(%d)", uint8(l))
}

// Standardization is how far the post-quantum part of an algorithm is
// standardized. The hybrid combiners themselves are PQPG constructions.
type Standardization uint8

const (
	StdStandard    Standardization = iota + 1 // final FIPS, SP or RFC
	StdSelected                               // chosen by NIST, standard not final
	StdCandidate                              // a candidate or alternate in a NIST process, or an IETF draft
	StdPreStandard                            // a pre-standard version of a standardized algorithm
	StdNonStandard                            // a parameter set no standard defines
)

func (s Standardization) String() string {
	switch s {
	case StdStandard:
		return "standard"
	case StdSelected:
		return "selected"
	case StdCandidate:
		return "candidate"
	case StdPreStandard:
		return "pre-standard"
	case StdNonStandard:
		return "non-standard"
	}
	return fmt.Sprintf("Standardization(%d)", uint8(s))
}

// PubKeyInfo describes one entry of the public-key registry.
type PubKeyInfo struct {
	ID   PubKeyAlgo
	Name string // the name stored in profiles and file headers
	Kind Kind
	// Library is the implementation of the post-quantum part.
	Library Library
	// Category is the NIST security category (1-5) of the post-quantum part,
	// as claimed by its specification. The classical half of a hybrid adds
	// no post-quantum security.
	Category  int
	Standard  Standardization
	Reference string
	// Stateful marks LMS and XMSS: every signature uses up a one-time key.
	Stateful bool
	Status   Status
}

// Usage returns the key usages the algorithm allows. A stateful signature
// key signs data but does not certify: each certification would use up a
// one-time key that the key holder cannot plan for.
func (p PubKeyInfo) Usage() Usage {
	switch {
	case p.Kind == KindKEM:
		return UsageEncrypt
	case p.Stateful:
		return UsageSign
	default:
		return UsageCertify | UsageSign
	}
}

// RequiredStrength is the security strength, in bits, that the hash used
// with a signature scheme, or the AEAD used with a KEM, must reach: 128 for
// categories 1 and 2, 192 for 3 and 4, 256 for 5. This follows RFC 9580's
// rule that the digest must match the signature algorithm (section 5.2.4)
// and RFC 9980's hash requirements for ML-DSA composites.
func (p PubKeyInfo) RequiredStrength() int {
	switch {
	case p.Category >= 5:
		return 256
	case p.Category >= 3:
		return 192
	default:
		return 128
	}
}

// AEADInfo describes one entry of the AEAD registry.
type AEADInfo struct {
	ID   AEADAlgo
	Name string
	// Strength is the security strength in bits, capped at 256.
	Strength  int
	Reference string
	Status    Status
}

// HashInfo describes one entry of the hash registry.
type HashInfo struct {
	ID   HashAlgo
	Name string
	// Strength is the collision-resistance strength in bits, which is what
	// signature digests and fingerprints rely on, capped at 256.
	Strength  int
	Reference string
	Status    Status
}

// CompressionInfo describes one entry of the compression registry.
type CompressionInfo struct {
	ID     CompressionAlgo
	Name   string
	Status Status
}

// aeadAlgos is the AEAD registry. EtM is PQPG's encrypt-then-MAC
// construction around a block cipher (see sym-adapters.go); Tink- names
// are Google Tink's AEADs (see tink-adapters.go).
var aeadAlgos = []AEADInfo{
	{ID: AES256GCM, Name: "AES-256-GCM", Strength: 256, Reference: "NIST SP 800-38D", Status: Active},
	{ID: 2, Name: "XAES-256-GCM", Strength: 256, Reference: "C2SP XAES-256-GCM", Status: Active},
	{ID: 3, Name: "AES-256-GCM-SIV", Strength: 256, Reference: "RFC 8452 (PQPG's own code; replaced by Tink-AES-256-GCM-SIV)", Status: Retired},
	{ID: 4, Name: "AES-256-SIV-CMAC", Strength: 256, Reference: "RFC 5297 (siv-go, unmaintained; replaced by Tink-AES-256-SIV)", Status: Retired},
	{ID: 5, Name: "ChaCha20-Poly1305", Strength: 256, Reference: "RFC 8439", Status: Active},
	{ID: 6, Name: "XChaCha20-Poly1305", Strength: 256, Reference: "draft-irtf-cfrg-xchacha", Status: Active},
	{ID: 7, Name: "Deoxys-II-256-128", Strength: 256, Reference: "CAESAR final portfolio", Status: Active},
	{ID: 8, Name: "Ascon-128", Strength: 128, Reference: "Ascon v1.2 (CAESAR)", Status: Active},
	{ID: 9, Name: "Ascon-128a", Strength: 128, Reference: "Ascon v1.2 (CAESAR)", Status: Active},
	{ID: 10, Name: "Ascon-80pq", Strength: 160, Reference: "Ascon v1.2, 160-bit key", Status: Active},
	{ID: 11, Name: "Camellia-256-EtM", Strength: 256, Reference: "Camellia (RFC 3713), PQPG EtM", Status: Active},
	{ID: 12, Name: "Serpent-256-EtM", Strength: 256, Reference: "Serpent, PQPG EtM", Status: Active},
	{ID: 13, Name: "Threefish-256-EtM", Strength: 256, Reference: "Threefish, PQPG EtM", Status: Active},
	{ID: 14, Name: "Threefish-512-EtM", Strength: 256, Reference: "Threefish, PQPG EtM", Status: Active},
	{ID: 15, Name: "Threefish-1024-EtM", Strength: 256, Reference: "Threefish, PQPG EtM", Status: Active},
	{ID: 16, Name: "Tink-AES-256-GCM-SIV", Strength: 256, Reference: "RFC 8452 via Tink, random 12-octet nonce per chunk", Status: Active},
	{ID: 17, Name: "Tink-AES-256-CTR-HMAC-SHA256", Strength: 256, Reference: "Tink AES256_CTR_HMAC_SHA256: AES-256-CTR, HMAC-SHA-256, 32-octet tag", Status: Active},
	{ID: 18, Name: "Tink-AES-256-SIV", Strength: 256, Reference: "RFC 5297 via Tink (deterministic AEAD, 64-octet key)", Status: Active},
}

// hashAlgos is the hash registry. Strength is collision resistance: half the
// output for fixed-length hashes, the capacity bound for XOFs, 128 bits for
// KangarooTwelve and BLAKE3 by design, and at most 256.
var hashAlgos = []HashInfo{
	{ID: 1, Name: "SHA-512", Strength: 256, Reference: "FIPS 180-4", Status: Active},
	{ID: 2, Name: "SHA3-256", Strength: 128, Reference: "FIPS 202", Status: Active},
	{ID: 3, Name: "SHA3-384", Strength: 192, Reference: "FIPS 202", Status: Active},
	{ID: SHA3_512, Name: "SHA3-512", Strength: 256, Reference: "FIPS 202", Status: Active},
	{ID: 5, Name: "SHAKE128", Strength: 128, Reference: "FIPS 202", Status: Active},
	{ID: 6, Name: "SHAKE256", Strength: 256, Reference: "FIPS 202", Status: Active},
	{ID: 7, Name: "KangarooTwelve", Strength: 128, Reference: "RFC 9861", Status: Active},
	{ID: 8, Name: "BLAKE3-512", Strength: 128, Reference: "BLAKE3", Status: Active},
	{ID: 9, Name: "Skein-256", Strength: 128, Reference: "Skein 1.3", Status: Active},
	{ID: 10, Name: "Skein-512", Strength: 256, Reference: "Skein 1.3", Status: Active},
	{ID: 11, Name: "Skein-1024", Strength: 256, Reference: "Skein 1.3", Status: Active},
}

// compressionAlgos is the compression registry. Unlike RFC 9580, where
// Uncompressed is 0, ID 0 stays invalid here like in every other registry.
var compressionAlgos = []CompressionInfo{
	{ID: 1, Name: "None", Status: Active},
	{ID: 2, Name: "Gzip", Status: Active},
	{ID: 3, Name: "Zstd", Status: Active},
}

type registryIndex[I comparable, T any] struct {
	byID   map[I]T
	byName map[string]T
}

func newIndex[I comparable, T any](rows []T, key func(T) (I, string)) registryIndex[I, T] {
	x := registryIndex[I, T]{byID: make(map[I]T, len(rows)), byName: make(map[string]T, len(rows))}
	for _, r := range rows {
		id, name := key(r)
		x.byID[id] = r
		x.byName[name] = r
	}
	return x
}

var (
	pubKeyIndex = newIndex(pubKeyAlgos, func(r PubKeyInfo) (PubKeyAlgo, string) { return r.ID, r.Name })
	aeadIndex   = newIndex(aeadAlgos, func(r AEADInfo) (AEADAlgo, string) { return r.ID, r.Name })
	hashIndex   = newIndex(hashAlgos, func(r HashInfo) (HashAlgo, string) { return r.ID, r.Name })
	compIndex   = newIndex(compressionAlgos, func(r CompressionInfo) (CompressionAlgo, string) { return r.ID, r.Name })
)

// PubKeyByID returns the public-key registry entry with the given ID.
// Unknown IDs, including 0, return false: callers must refuse them.
func PubKeyByID(id PubKeyAlgo) (PubKeyInfo, bool) { v, ok := pubKeyIndex.byID[id]; return v, ok }

// PubKeyByName returns the public-key registry entry for a profile or
// header name. The match is exact.
func PubKeyByName(name string) (PubKeyInfo, bool) { v, ok := pubKeyIndex.byName[name]; return v, ok }

// AEADByID returns the AEAD registry entry with the given ID.
func AEADByID(id AEADAlgo) (AEADInfo, bool) { v, ok := aeadIndex.byID[id]; return v, ok }

// AEADByName returns the AEAD registry entry for a name.
func AEADByName(name string) (AEADInfo, bool) { v, ok := aeadIndex.byName[name]; return v, ok }

// HashByID returns the hash registry entry with the given ID.
func HashByID(id HashAlgo) (HashInfo, bool) { v, ok := hashIndex.byID[id]; return v, ok }

// HashByName returns the hash registry entry for a name.
func HashByName(name string) (HashInfo, bool) { v, ok := hashIndex.byName[name]; return v, ok }

// CompressionByID returns the compression registry entry with the given ID.
func CompressionByID(id CompressionAlgo) (CompressionInfo, bool) {
	v, ok := compIndex.byID[id]
	return v, ok
}

// CompressionByName returns the compression registry entry for a name. The
// empty name, written by the oldest headers, means None.
func CompressionByName(name string) (CompressionInfo, bool) {
	if name == "" {
		name = "None"
	}
	v, ok := compIndex.byName[name]
	return v, ok
}

// PubKeyAlgos returns a copy of the public-key registry in ID order.
func PubKeyAlgos() []PubKeyInfo { return append([]PubKeyInfo(nil), pubKeyAlgos...) }

// AEADAlgos returns a copy of the AEAD registry in ID order.
func AEADAlgos() []AEADInfo { return append([]AEADInfo(nil), aeadAlgos...) }

// HashAlgos returns a copy of the hash registry in ID order.
func HashAlgos() []HashInfo { return append([]HashInfo(nil), hashAlgos...) }

// CompressionAlgos returns a copy of the compression registry in ID order.
func CompressionAlgos() []CompressionInfo {
	return append([]CompressionInfo(nil), compressionAlgos...)
}

// IDs that the formats use by themselves, whatever a key's suite: the AEAD
// every key accepts, and the hash of key and document signatures.
const (
	AES256GCM AEADAlgo = 1
	SHA3_512  HashAlgo = 4
)

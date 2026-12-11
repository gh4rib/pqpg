package crypto

// A Recommendation is a suite the menus show first. The list covers every
// algorithm family of both engines; none of its suites has warnings.
type Recommendation struct {
	ID    SuiteID
	Level string // menu heading
	Note  string // what sets the suite apart
}

// Levels of the recommended list. A suite's NIST category is that of the
// weaker of its KEM and signature scheme.
const (
	LevelBasic        = "Basic: NIST category 1-2"
	LevelStrong       = "Strong: NIST category 3"
	LevelMaximum      = "Maximum: NIST category 5"
	LevelRelease      = "Release signing: LMS/XMSS, can receive files but not send them"
	LevelExperimental = "Experimental: signatures NIST is still evaluating, combined with Ed25519/Ed448"
)

// DefaultSuite is the suite new identities use unless told otherwise.
const DefaultSuite SuiteID = 2

var recommended = []Recommendation{
	{327, LevelBasic, "FrodoKEM (plain lattices), compact Falcon signatures"},
	{328, LevelBasic, "NTRU Prime, hash-based signatures, Threefish"},
	{329, LevelBasic, "code-based HQC, hash-based signatures, Camellia"},
	{330, LevelStrong, "NIST standards; fast and widely reviewed"},
	{331, LevelStrong, "X-Wing with ChaCha20-Poly1305, fast without AES hardware"},
	{332, LevelStrong, "no lattices: code-based HQC, hash-based signatures"},
	{333, LevelStrong, "Classic McEliece; public key about 0.5 MB"},
	{DefaultSuite, LevelMaximum, "NIST standards; the default"},
	{334, LevelMaximum, "ML-KEM with Falcon-1024"},
	{335, LevelMaximum, "code-based HQC, nonce-misuse-resistant cipher"},
	{336, LevelMaximum, "most conservative: McEliece, hash-based signatures, Serpent; public key about 1 MB"},
	{337, LevelMaximum, "ML-KEM with hash-based signatures, Deoxys-II"},
	{36, LevelRelease, "LMS: about 1,000 signatures"},
	{338, LevelRelease, "XMSS^MT: practically unlimited signatures"},
	{339, LevelStrong, "NIST standards, by liboqs"},
	{340, LevelExperimental, "NTRU Prime, MQOM signatures (category 1)"},
	{341, LevelExperimental, "NTRU, SNOVA signatures (category 3)"},
	{342, LevelExperimental, "NTRU, MAYO signatures (category 5)"},
	{343, LevelExperimental, "HQC, UOV signatures (category 5)"},
	{344, LevelExperimental, "FrodoKEM, CROSS signatures (category 5)"},
}

// Recommended returns the recommended suites of an engine, or of both
// engines if e is 0, in menu order.
func Recommended(e Engine) []Recommendation {
	var out []Recommendation
	for _, r := range recommended {
		if s, ok := SuiteByID(r.ID); ok && (e == 0 || s.Engine == e) {
			out = append(out, r)
		}
	}
	return out
}

// IsCustom reports whether the suite was put together by the user: it has
// no ID and is not in the suite table.
func (s Suite) IsCustom() bool { return s.ID == 0 }

// CustomSuite puts a suite together from four component names. If the suite
// table has the same suite, that one is returned. The result is checked
// (Registry.CheckSuite) but not tested; see SelfTest.
func CustomSuite(kem, sig, aead, hash string) (Suite, error) {
	if s, ok := SuiteFor(kem, sig, aead, hash); ok {
		return s, nil
	}
	if err := NewRegistry().CheckSuite(kem, sig, aead, hash); err != nil {
		return Suite{}, err
	}
	k, _ := PubKeyByName(kem)
	g, _ := PubKeyByName(sig)
	a, _ := AEADByName(aead)
	h, _ := HashByName(hash)
	s := Suite{Engine: EngineCore, Group: "Custom", KEM: k.ID, Signature: g.ID, AEAD: a.ID, Hash: h.ID}
	if k.Library == LibOQS || g.Library == LibOQS {
		s.Engine = EngineOQS
	}
	return s, nil
}

// PubKeys returns the algorithms of one kind that can be used in new keys.
func PubKeys(kind Kind) []PubKeyInfo {
	var out []PubKeyInfo
	for _, p := range pubKeyAlgos {
		if p.Kind == kind && p.Status == Active {
			out = append(out, p)
		}
	}
	return out
}

// AEADs returns the AEADs that can be used in new keys.
func AEADs() []AEADInfo {
	var out []AEADInfo
	for _, a := range aeadAlgos {
		if a.Status == Active {
			out = append(out, a)
		}
	}
	return out
}

// Hashes returns the hashes that can be used in new keys.
func Hashes() []HashInfo {
	var out []HashInfo
	for _, h := range hashAlgos {
		if h.Status == Active {
			out = append(out, h)
		}
	}
	return out
}

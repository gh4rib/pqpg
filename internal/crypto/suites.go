package crypto

import (
	"fmt"
	"strings"
)

// A suite is a template for a new identity, in the way OpenPGP v6 keys are
// generated from a profile (compare SOP's generate-key --profile): a
// signature algorithm for the primary key, a KEM for the encryption key, and
// the AEAD and hash the identity prefers. OpenPGP puts no suite on the wire,
// and neither does PQPG: keys and files carry the component algorithms, which
// are authoritative. A SuiteID only names a menu choice.

// SuiteID identifies a suite. Suite IDs are permanent, like algorithm IDs.
type SuiteID uint16

// Engine is the engine whose menu offers a suite.
type Engine uint8

const (
	EngineCore Engine = iota + 1 // CIRCL, hpqc, LMS/XMSS and Falcon in pure Go or CGO
	EngineOQS                    // liboqs
)

func (e Engine) String() string {
	switch e {
	case EngineCore:
		return "core"
	case EngineOQS:
		return "oqs"
	}
	return fmt.Sprintf("Engine(%d)", uint8(e))
}

// Suite is one entry of the suite table.
type Suite struct {
	ID        SuiteID
	Engine    Engine
	Group     string // menu heading
	KEM       PubKeyAlgo
	Signature PubKeyAlgo
	AEAD      AEADAlgo
	Hash      HashAlgo
}

// suiteRow is how suites_table.go spells a suite: by component name.
type suiteRow struct {
	id     SuiteID
	engine Engine
	group  string
	kem    string
	sig    string
	aead   string
	hash   string
}

// suites is suiteTable resolved to IDs. A name missing from a registry
// resolves to ID 0, which Check reports and the tests refuse.
var suites, suiteIndex, suiteNameIndex = resolveSuites(suiteTable)

func resolveSuites(rows []suiteRow) ([]Suite, map[SuiteID]Suite, map[string]Suite) {
	list := make([]Suite, 0, len(rows))
	byID := make(map[SuiteID]Suite, len(rows))
	byName := make(map[string]Suite, len(rows))
	for _, r := range rows {
		k, _ := PubKeyByName(r.kem)
		s, _ := PubKeyByName(r.sig)
		a, _ := AEADByName(r.aead)
		h, _ := HashByName(r.hash)
		st := Suite{ID: r.id, Engine: r.engine, Group: r.group, KEM: k.ID, Signature: s.ID, AEAD: a.ID, Hash: h.ID}
		list = append(list, st)
		byID[st.ID] = st
		byName[st.Name()] = st
	}
	return list, byID, byName
}

// SuiteByID returns the suite with the given ID.
func SuiteByID(id SuiteID) (Suite, bool) { s, ok := suiteIndex[id]; return s, ok }

// SuiteByName returns the suite with the given profile name (see Suite.Name).
func SuiteByName(name string) (Suite, bool) { s, ok := suiteNameIndex[name]; return s, ok }

// SuiteFor returns the suite made of exactly these four components, if any.
// It identifies the suite of an existing profile.
func SuiteFor(kem, sig, aead, hash string) (Suite, bool) {
	for _, s := range suites {
		k, g, a, h := s.Names()
		if k == kem && g == sig && a == aead && h == hash {
			return s, true
		}
	}
	return Suite{}, false
}

// Suites returns the suites an engine offers, in ID order.
func Suites(e Engine) []Suite {
	var out []Suite
	for _, s := range suites {
		if s.Engine == e {
			out = append(out, s)
		}
	}
	return out
}

// AllSuites returns every suite in ID order.
func AllSuites() []Suite { return append([]Suite(nil), suites...) }

// Names returns the registry names of the four components, as profiles
// store them. A component that did not resolve gives "".
func (s Suite) Names() (kem, sig, aead, hash string) {
	k, _ := PubKeyByID(s.KEM)
	g, _ := PubKeyByID(s.Signature)
	a, _ := AEADByID(s.AEAD)
	h, _ := HashByID(s.Hash)
	return k.Name, g.Name, a.Name, h.Name
}

// Name is the suite's stable profile name: the four component names in
// lower case with every run of other characters turned into "-", joined by
// "_", e.g. hybrid-ml-kem-768-x448_hybrid-ml-dsa-65-ed448_aes-256-gcm_shake256.
func (s Suite) Name() string {
	k, g, a, h := s.Names()
	return slug(k) + "_" + slug(g) + "_" + slug(a) + "_" + slug(h)
}

func slug(name string) string {
	var b strings.Builder
	dash := false
	for _, c := range strings.ToLower(name) {
		if ('a' <= c && c <= 'z') || ('0' <= c && c <= '9') {
			if dash && b.Len() > 0 {
				b.WriteByte('-')
			}
			b.WriteRune(c)
			dash = false
		} else {
			dash = true
		}
	}
	return b.String()
}

// Check reports whether the suite is well formed: every component exists,
// the KEM can encrypt, the signature scheme can sign, and no component is
// decode-only.
func (s Suite) Check() error {
	k, g, a, h := s.Names()
	return checkComponents(k, g, a, h)
}

// Warnings lists where the suite falls short of the OpenPGP v6 rules that
// PQPG follows. They are advice: every suite stays usable.
//
//   - The hash must be as strong as the signature scheme's category needs
//     (PubKeyInfo.RequiredStrength), as RFC 9580 section 5.2.4 and RFC 9980
//     require for signature digests.
//   - The AEAD must be as strong as the KEM's category needs.
//   - Deprecated, pre-standard and non-standard components are named.
func (s Suite) Warnings() []string {
	k, _ := PubKeyByID(s.KEM)
	g, _ := PubKeyByID(s.Signature)
	a, _ := AEADByID(s.AEAD)
	h, _ := HashByID(s.Hash)
	var w []string
	if h.Strength < g.RequiredStrength() {
		w = append(w, fmt.Sprintf("hash %s (%d-bit) is weaker than %s needs (%d-bit, category %d)",
			h.Name, h.Strength, g.Name, g.RequiredStrength(), g.Category))
	}
	if a.Strength < k.RequiredStrength() {
		w = append(w, fmt.Sprintf("AEAD %s (%d-bit) is weaker than %s needs (%d-bit, category %d)",
			a.Name, a.Strength, k.Name, k.RequiredStrength(), k.Category))
	}
	for _, p := range []PubKeyInfo{k, g} {
		switch p.Standard {
		case StdPreStandard:
			w = append(w, fmt.Sprintf("%s is pre-standard (%s)", p.Name, p.Reference))
		case StdNonStandard:
			w = append(w, fmt.Sprintf("%s is not standardized (%s)", p.Name, p.Reference))
		}
		if p.Status == Deprecated {
			w = append(w, p.Name+" is deprecated")
		}
	}
	if a.Status == Deprecated {
		w = append(w, a.Name+" is deprecated")
	}
	if h.Status == Deprecated {
		w = append(w, h.Name+" is deprecated")
	}
	return w
}

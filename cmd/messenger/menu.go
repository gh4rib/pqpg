package main

import (
	"bufio"
	"fmt"

	"github.com/gh4rib/pqpg/internal/app"
	"github.com/gh4rib/pqpg/internal/crypto"
	openpgp_pqc "github.com/gh4rib/pqpg/internal/openpgp-pqc"
)

// Options of the Core/OQS menus that messages refer to. The menu uses the
// same constants, so a message never names the wrong option.
const (
	optImportContact   = "6"
	optApplyRevocation = "8"
	optSend            = "9"
	optReceive         = "10"
	optSign            = "13"
	optVerify          = "14"
	optStatefulSign    = "15"
)

// mainMenu chooses an engine. Each engine entry shows how many suites it
// offers and how many local identities use it.
func mainMenu() menu {
	return menu{
		title: "PQPG: POST-QUANTUM PRIVACY GUARD",
		notes: []string{"OpenPGP keys and files work only with the OpenPGP engine; the other two share theirs."},
		sections: []menuSection{
			{title: "ENGINES", items: []menuItem{
				{key: "1", label: engineLabel(crypto.EngineCore, "CIRCL/HPQC engine     [default]"),
					run: func(r *bufio.Reader) { runMenu(r, engineMenu(crypto.EngineCore)) }, ownLoop: true},
				{key: "2", label: engineLabel(crypto.EngineOQS, "Open Quantum Safe     [liboqs, Linux]"),
					run:         func(r *bufio.Reader) { runMenu(r, engineMenu(crypto.EngineOQS)) },
					unavailable: oqsUnavailable, ownLoop: true},
				{key: "3", label: "OpenPGP engine        [RFC 9580 + RFC 9980, interoperable]",
					run: func(r *bufio.Reader) { runMenu(r, openPGPMenu()) }, ownLoop: true},
			}},
			{title: "REFERENCE", items: []menuItem{
				{key: "4", label: "Browse suites, or build your own",
					run: func(r *bufio.Reader) { browseSuites(r, 0) }, ownLoop: true},
				{key: "5", label: "Cryptographic encyclopedia (algorithm standards and origins)", run: showEncyclopedia, ownLoop: true},
			}},
		},
		backKey: "99", back: "Exit",
		rebuild: mainMenu,
	}
}

// engineLabel appends the engine's suite count and local identity count.
func engineLabel(e crypto.Engine, label string) string {
	n := 0
	if ids, err := app.ListIdentities("."); err == nil {
		for _, id := range ids {
			if id.Suite.Engine == e {
				n++
			}
		}
	}
	return fmt.Sprintf("%s  %d suites, %d local keys", label, len(crypto.Suites(e)), n)
}

// engineMenu is the operations menu of the Core and OQS engines. Both
// engines share the file formats; they differ in the suites offered. An
// operation has the same number in both menus.
func engineMenu(e crypto.Engine) menu {
	title := "CIRCL/HPQC ENGINE"
	if e == crypto.EngineOQS {
		title = "OPEN QUANTUM SAFE ENGINE (liboqs 0.17.0)"
	}
	m := menu{
		title: title,
		notes: []string{"Keys are picked from the keys_* folders here; you can also type a path."},
		sections: []menuSection{
			{title: "IDENTITIES AND KEYS", items: []menuItem{
				{key: "1", label: "Generate an identity (choose a suite and a lifetime)",
					run: func(r *bufio.Reader) { generateIdentity(r, e) }, unavailable: needsRAMWorkspace},
				{key: "2", label: "List local identities (expiry and revocation status)", run: func(*bufio.Reader) { handleViewKeyrings() }},
				{key: "3", label: "Inspect a public key (fingerprint, expiry, revocations)", run: handleInspectKey},
				{key: "4", label: "Change your identity's expiry", run: handleSetExpiry},
				{key: "5", label: "Browse this engine's suites, or build your own", run: func(r *bufio.Reader) { browseSuites(r, e) }, ownLoop: true},
				{key: optImportContact, label: "Import a contact into your address book", run: handleImportContact, unavailable: needsRAMWorkspace},
				{key: "7", label: "Revoke your identity", run: handleRevokeIdentity},
				{key: optApplyRevocation, label: "Apply a revocation certificate", run: handleApplyRevocation},
				{key: "19", label: "Change your identity's passphrase", run: handleChangePassphrase},
			}},
			{title: "FILES (ONE-SHOT, SEALED SENDER)", items: []menuItem{
				{key: optSend, label: "Encrypt and sign a file or folder (send)", run: handleStatelessSend, unavailable: needsRAMWorkspace},
				{key: optReceive, label: "Decrypt and verify a file (receive)", run: handleStatelessReceive, unavailable: needsRAMWorkspace},
			}},
			{title: "PERSONAL VAULT", items: []menuItem{
				{key: "11", label: "Lock a file or folder", run: handleVaultLock, unavailable: needsRAMWorkspace},
				{key: "12", label: "Unlock a vault", run: handleVaultUnlock, unavailable: needsRAMWorkspace},
			}},
			{title: "DETACHED SIGNATURES", items: []menuItem{
				{key: optSign, label: "Sign a file (.pqc_sig)", run: handleDetachedSign, unavailable: needsRAMWorkspace},
				{key: optVerify, label: "Verify a signature", run: handleDetachedVerify},
			}},
			{title: "STATEFUL SIGNATURES (LMS/XMSS, SP 800-208)", items: []menuItem{
				{key: optStatefulSign, label: "Sign a release artifact (.lms_sig / .xmss_sig)", run: handleStatefulDetachedSign},
				{key: "16", label: "Verify a release signature", run: handleStatefulDetachedVerify},
			}},
			{title: "STEGANOGRAPHY", items: []menuItem{
				{key: "17", label: "Hide a file in an image or audio carrier", run: handleStegoInject},
				{key: "18", label: "Extract a file from a carrier", run: handleStegoExtract},
			}},
		},
		backKey: "99", back: "Back to the engine chooser",
	}
	if e == crypto.EngineOQS {
		m.sections = append(m.sections, menuSection{title: "DIAGNOSTICS", items: []menuItem{
			{key: "98", label: "List the liboqs algorithms compiled in", run: func(*bufio.Reader) { handleOQSDiagnostics() }},
		}})
	}
	return m
}

// openPGPMenu is the menu of the interoperable OpenPGP engine.
func openPGPMenu() menu {
	engine := openpgp_pqc.NewEngine()
	with := func(f func(*bufio.Reader, *openpgp_pqc.OpenPGPEngine)) func(*bufio.Reader) {
		return func(r *bufio.Reader) { f(r, engine) }
	}
	return menu{
		title: "OPENPGP POST-QUANTUM ENGINE (RFC 9580 + RFC 9980, gopenpgp v3)",
		notes: []string{"Post-quantum v6 keys only; classical and mixed keys are refused."},
		sections: []menuSection{
			{title: "KEYS", items: []menuItem{
				{key: "1", label: "Generate a key (with expiry and a revocation certificate)", run: with(handlePGPGenerateKey)},
				{key: "2", label: "Inspect a key (fingerprint, expiry, revocation, certifications)", run: with(handlePGPInspect)},
				{key: "3", label: "Certify someone's key", run: with(handlePGPCertify)},
				{key: "4", label: "Change your key's expiry", run: with(handlePGPSetExpiry)},
				{key: "5", label: "Revoke your key", run: with(handlePGPRevoke)},
				{key: "6", label: "Apply a revocation certificate", run: with(handlePGPApplyRevocation)},
			}},
			{title: "MESSAGES", items: []menuItem{
				{key: "7", label: "Encrypt a file (to keys and/or a password) and sign it", run: with(handlePGPEncryptSign)},
				{key: "8", label: "Decrypt and verify a file", run: with(handlePGPDecryptVerify)},
			}},
			{title: "SIGNATURES", items: []menuItem{
				{key: "9", label: "Create a cleartext signed message", run: with(handlePGPCleartextSign)},
				{key: "10", label: "Verify a cleartext signed message", run: with(handlePGPCleartextVerify)},
				{key: "11", label: "Create a detached signature (.sig)", run: with(handlePGPDetachedSign)},
				{key: "12", label: "Verify a detached signature", run: with(handlePGPDetachedVerify)},
			}},
		},
		backKey: "99", back: "Back to the engine chooser",
	}
}

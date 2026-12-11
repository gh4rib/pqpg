package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/gh4rib/pqpg/internal/app"
	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/gh4rib/pqpg/internal/identity"
	openpgp_pqc "github.com/gh4rib/pqpg/internal/openpgp-pqc"
	"github.com/gh4rib/pqpg/internal/pqkey"
)

// More commands of the command-line front end: revocation and steganography
// for the Core/OQS identities, and the OpenPGP engine (pgp-*).

var moreCommands = []command{
	{"revoke", "[-k ID] --reason compromised|superseded|retired|none [--text T] --yes", "revoke your identity for good (updates both copies of its public key)", cmdRevoke},
	{"apply-revocation", "KEY CERTIFICATE", "apply a revocation certificate to a key file, folder or identity", cmdApplyRevocation},
	{"stego-hide", "[-o OUT] PAYLOAD CARRIER", "hide PAYLOAD in an image (OUT .png or .bmp) or audio file (OUT .wav or .aiff)", cmdStegoHide},
	{"stego-extract", "[-o OUT] CARRIER", "recover a hidden payload (output stdout)", cmdStegoExtract},

	{"pgp-gen-key", "--name NAME --email EMAIL [--high] [--lifetime 3y] [--unprotected]", "generate an OpenPGP key in <name>_openpgp_keys", cmdPGPGenKey},
	{"pgp-list-keys", "", "list the OpenPGP keys (*_openpgp_keys folders) here", cmdPGPListKeys},
	{"pgp-export", "[-k KEY]", "print an OpenPGP public key", cmdPGPExport},
	{"pgp-inspect", "KEY", "show an OpenPGP key with its expiry, revocations and certifications", cmdPGPInspect},
	{"pgp-encrypt", "[-k KEY] [-r KEY]... [--password-file F] [--unsigned] [--no-self] [-o OUT] [FILE]", "encrypt and sign FILE to keys and/or a password (FILE.pgp)", cmdPGPEncrypt},
	{"pgp-decrypt", "[-k KEY | --password-file F] --signer KEY... [-o OUT] [FILE]", "verify and decrypt (output stdout); --unsigned instead of --signer for an unsigned password message", cmdPGPDecrypt},
	{"pgp-sign", "[-k KEY] [-o OUT] FILE", "make a detached OpenPGP signature (FILE.sig)", cmdPGPSign},
	{"pgp-verify", "--signer KEY SIGNATURE [FILE]", "check a detached OpenPGP signature", cmdPGPVerify},
	{"pgp-clearsign", "[-k KEY] [-o OUT] [FILE]", "make a cleartext signed message (output stdout)", cmdPGPClearsign},
	{"pgp-verify-clear", "--signer KEY [-o OUT] [FILE]", "check a cleartext signed message and print the signed text", cmdPGPVerifyClear},
	{"pgp-certify", "[-k KEY] [--user-id ID] [--yes] KEY", "certify someone's public key file, after checking its fingerprint with them", cmdPGPCertify},
	{"pgp-set-expiry", "[-k KEY] --lifetime 2y|0", "give your OpenPGP key a new expiry, counted from now (0: never)", cmdPGPSetExpiry},
	{"pgp-revoke", "[-k KEY] --reason compromised|superseded|retired|none [--text T] --yes", "revoke your OpenPGP key for good", cmdPGPRevoke},
	{"pgp-apply-revocation", "KEY CERTIFICATE", "apply a revocation certificate to an OpenPGP key file or folder", cmdPGPApplyRevocation},
}

func init() { commands = append(commands, moreCommands...) }

// printable replaces control and formatting characters, so text from
// someone else's key cannot send escape sequences to the terminal.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '�'
	}, s)
}

// reportUpdate tells which key files an operation replaced.
func (c *cli) reportUpdate(u app.KeyUpdate) {
	for i, f := range u.Updated {
		fmt.Fprintf(c.stderr, "updated %s (previous version: %s)\n", f, u.Backups[i])
	}
}

// revocationFlags are the options of revoke and pgp-revoke. The returned
// function checks them after parsing.
func revocationFlags(fs *flag.FlagSet) (text *string, check func() (pqkey.RevocationReason, error)) {
	reason := fs.String("reason", "", "compromised, superseded, retired or none")
	text = fs.String("text", "", "a short explanation, published with the revocation")
	yes := fs.Bool("yes", false, "confirm: a revocation cannot be undone")
	return text, func() (pqkey.RevocationReason, error) {
		r, ok := map[string]pqkey.RevocationReason{
			"compromised": pqkey.ReasonCompromised, "superseded": pqkey.ReasonSuperseded,
			"retired": pqkey.ReasonRetired, "none": pqkey.ReasonNone,
		}[*reason]
		if !ok {
			return 0, usageError{"--reason must be compromised, superseded, retired or none"}
		}
		if !*yes {
			return 0, usageError{"a revocation cannot be undone; add --yes to confirm"}
		}
		return r, nil
	}
}

func cmdRevoke(c *cli, fs *flag.FlagSet, args []string) error {
	key := fs.String("k", "", "your identity")
	accept := fs.Bool("accept-missing-canary", false, "LMS/XMSS: sign although the key's anti-rollback canary is missing (only for the newest copy of the key)")
	text, check := revocationFlags(fs)
	if _, err := parse(fs, args, 0, 0); err != nil {
		return err
	}
	reason, err := check()
	if err != nil {
		return err
	}
	dir, err := identityDir(*key)
	if err != nil {
		return err
	}
	if filepath.Base(filepath.Clean(dir)) != "private" {
		return fmt.Errorf("%s is not the private folder of an identity folder (keys_<name>)", dir)
	}
	pass, err := c.passphrase("Passphrase for "+dir+": ", false)
	if err != nil {
		return err
	}
	defer crypto.Wipe(pass)
	warnSlowSigningKey(c.stderr, dir)
	u, err := app.RevokeIdentity(filepath.Dir(filepath.Clean(dir)), pass, reason, *text, *accept)
	c.reportUpdate(u)
	if errors.Is(err, identity.ErrCanaryMissing) {
		return fmt.Errorf("%w; if this is the newest copy of the key, add --accept-missing-canary", err)
	}
	if err != nil {
		return err
	}
	fmt.Fprintln(c.stderr, "revoked; give the updated public key to your contacts")
	return nil
}

func cmdSetExpiry(c *cli, fs *flag.FlagSet, args []string) error {
	key := fs.String("k", "", "your identity")
	lifetime := fs.String("lifetime", "", "how long the key stays valid from now: 1y, 18m, 90d, or 0 for never")
	accept := fs.Bool("accept-missing-canary", false, "LMS/XMSS: sign although the key's anti-rollback canary is missing (only for the newest copy of the key)")
	if _, err := parse(fs, args, 0, 0); err != nil {
		return err
	}
	if strings.TrimSpace(*lifetime) == "" {
		return usageError{"--lifetime is required"}
	}
	life, err := parseLifetime(*lifetime)
	if err != nil {
		return usageError{err.Error()}
	}
	dir, err := identityDir(*key)
	if err != nil {
		return err
	}
	if filepath.Base(filepath.Clean(dir)) != "private" {
		return fmt.Errorf("%s is not the private folder of an identity folder (keys_<name>)", dir)
	}
	pass, err := c.passphrase("Passphrase for "+dir+": ", false)
	if err != nil {
		return err
	}
	defer crypto.Wipe(pass)
	warnSlowSigningKey(c.stderr, dir)
	u, expires, err := app.SetIdentityExpiry(filepath.Dir(filepath.Clean(dir)), pass, life, *accept)
	c.reportUpdate(u)
	if errors.Is(err, identity.ErrCanaryMissing) {
		return fmt.Errorf("%w; if this is the newest copy of the key, add --accept-missing-canary", err)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(c.stderr, "the identity now %s; give the updated public key to your contacts\n", expiryText(expires))
	return nil
}

func cmdChangePassphrase(c *cli, fs *flag.FlagSet, args []string) error {
	key := fs.String("k", "", "your identity")
	var src secretSource
	src.addFlags(fs, "new-passphrase")
	if _, err := parse(fs, args, 0, 0); err != nil {
		return err
	}
	dir, err := identityDir(*key)
	if err != nil {
		return err
	}
	old, err := c.passphrase("Passphrase for "+dir+": ", false)
	if err != nil {
		return err
	}
	defer crypto.Wipe(old)
	pass, err := c.secret(src, "new-passphrase", "New passphrase: ", true)
	if err != nil {
		return err
	}
	defer crypto.Wipe(pass)
	if err := app.ChangePassphrase(dir, old, pass); err != nil {
		return err
	}
	fmt.Fprintln(c.stderr, passphraseChanged)
	return nil
}

// passphraseChanged is shown after a passphrase change.
const passphraseChanged = "the passphrase is changed; older copies of the private key (backups) still open with the old one"

func cmdApplyRevocation(c *cli, fs *flag.FlagSet, args []string) error {
	pos, err := parse(fs, args, 2, 2)
	if err != nil {
		return err
	}
	path := pos[0]
	if dir := localIdentity(path); dir != "" {
		path = dir
	}
	u, p, err := app.ApplyRevocation(path, pos[1])
	c.reportUpdate(u)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.stderr, "%s (%s) is now revoked\n", p.UserID(), p.Fingerprint)
	return nil
}

func cmdStegoHide(c *cli, fs *flag.FlagSet, args []string) error {
	out := fs.String("o", "", "output file; its extension chooses the format (default CARRIER_stego.png or .wav)")
	pos, err := parse(fs, args, 2, 2)
	if err != nil {
		return err
	}
	dst := *out
	if dst == "" {
		ext := ".png"
		if app.IsAudioCarrier(pos[1]) {
			ext = ".wav"
		}
		dst = strings.TrimSuffix(pos[1], filepath.Ext(pos[1])) + "_stego" + ext
	}
	format := strings.ToLower(strings.TrimPrefix(filepath.Ext(dst), "."))
	if format == "aif" {
		format = "aiff"
	}
	if err := app.HideInCarrierFile(pos[0], pos[1], format, dst); err != nil {
		return err
	}
	fmt.Fprintf(c.stderr, "wrote %s\n", dst)
	return nil
}

func cmdStegoExtract(c *cli, fs *flag.FlagSet, args []string) error {
	out := fs.String("o", "", "output file (default stdout)")
	pos, err := parse(fs, args, 1, 1)
	if err != nil {
		return err
	}
	_, err = c.writeOut(*out, "", func(w io.Writer) error { return app.ExtractStream(pos[0], w) })
	return err
}

// pgpKey resolves a KEY argument to the key file for use: the name of a
// local key (Alice -> Alice_openpgp_keys), a key folder, or a key file.
// Without one, the only key folder here is used.
func pgpKey(arg string, use pgpUse) (string, error) {
	if arg == "" {
		keys, err := app.ListPGPKeys(".")
		if err != nil {
			return "", err
		}
		var usable []app.PGPLocalKey
		for _, k := range keys {
			if pgpUnusable(k, use) == "" {
				usable = append(usable, k)
			}
		}
		if len(usable) != 1 {
			return "", usageError{fmt.Sprintf("%d OpenPGP keys here fit; choose one with -k", len(usable))}
		}
		arg = usable[0].Dir
	} else if !strings.ContainsRune(arg, os.PathSeparator) {
		if dir := app.PGPKeyDir(arg); dir != arg {
			if fi, err := os.Stat(dir); err == nil && fi.IsDir() { // #nosec G703 -- a path the user named
				arg = dir
			}
		}
	}
	path := resolvePGPPath(arg, use)
	if _, err := os.Stat(path); err != nil { // #nosec G703 -- a path the user named
		return "", fmt.Errorf("no OpenPGP key %q (a local name, a key folder or a key file): %w", arg, err)
	}
	return path, nil
}

// pgpPrivate resolves -k, reads the key file and asks for its passphrase.
// The caller wipes both.
func (c *cli) pgpPrivate(arg string, use pgpUse) (path string, priv, pass []byte, err error) {
	if path, err = pgpKey(arg, use); err != nil {
		return "", nil, nil, err
	}
	if priv, err = app.ReadKeyFile(path); err != nil {
		return "", nil, nil, err
	}
	if pass, err = c.passphrase("Passphrase for "+path+" (empty if unprotected): ", false); err != nil {
		crypto.Wipe(priv)
		return "", nil, nil, err
	}
	return path, priv, pass, nil
}

// pgpPublic resolves and reads a public key and reports its fingerprint.
func (c *cli) pgpPublic(arg string, use pgpUse) (path string, pub []byte, err error) {
	if arg == "" {
		return "", nil, usageError{"--signer is required"}
	}
	if path, err = pgpKey(arg, use); err != nil {
		return "", nil, err
	}
	pub, err = app.ReadKeyFile(path)
	return path, pub, err
}

// describePGP names a key for a status line.
func describePGP(pub []byte) string {
	info, err := openpgp_pqc.InspectKey(pub, nil, time.Now())
	if err != nil {
		return "unknown key"
	}
	return fmt.Sprintf("%s (%s, %s)", primaryUserID(info), info.Fingerprint, keyStatus(info))
}

func cmdPGPGenKey(c *cli, fs *flag.FlagSet, args []string) error {
	name := fs.String("name", "", "your name")
	email := fs.String("email", "", "your email address")
	high := fs.Bool("high", false, "ML-DSA-87+Ed448 with ML-KEM-1024+X448 instead of ML-DSA-65+Ed25519 with ML-KEM-768+X25519")
	lifetime := fs.String("lifetime", "3y", "how long the key is valid: 1y, 18m, 90d, or 0 for never")
	unprotected := fs.Bool("unprotected", false, "store the private key without a passphrase")
	if _, err := parse(fs, args, 0, 0); err != nil {
		return err
	}
	if *name == "" || *email == "" {
		return usageError{"--name and --email are required"}
	}
	life, err := parseLifetime(*lifetime)
	if err != nil {
		return usageError{err.Error()}
	}
	if err := app.CheckNewKeyDir(app.PGPKeyDir(*name)); err != nil {
		return err
	}
	var pass []byte
	if !*unprotected {
		if pass, err = c.passphrase("Passphrase for the new key: ", true); err != nil {
			return err
		}
		defer crypto.Wipe(pass)
		if len(pass) == 0 {
			return errors.New("an empty passphrase needs --unprotected: the private key is then stored unencrypted")
		}
	}
	kp, err := app.GeneratePGPKey(openpgp_pqc.NewEngine(), app.NewPGPKey{Name: *name, Email: *email, Passphrase: pass, High: *high, Lifetime: life})
	if err != nil {
		return err
	}
	fmt.Fprintf(c.stderr, "Generated %s\n  %s, %s\n  folder %s\n  revocation certificate %s\n",
		primaryUserID(kp.Info), kp.Info.Algorithms, keyStatus(kp.Info), kp.Dir, kp.RevocationPath)
	fmt.Fprintln(c.stdout, kp.Info.Fingerprint)
	return nil
}

func cmdPGPListKeys(c *cli, fs *flag.FlagSet, args []string) error {
	if _, err := parse(fs, args, 0, 0); err != nil {
		return err
	}
	keys, err := app.ListPGPKeys(".")
	if err != nil {
		return err
	}
	for _, k := range keys {
		fmt.Fprintf(c.stdout, "%s  %s  %s  [%s]\n", k.Info.Fingerprint, k.Dir, primaryUserID(k.Info), keyStatus(k.Info))
	}
	return nil
}

func cmdPGPExport(c *cli, fs *flag.FlagSet, args []string) error {
	key := fs.String("k", "", "OpenPGP key (name, folder or file)")
	if _, err := parse(fs, args, 0, 0); err != nil {
		return err
	}
	path, err := pgpKey(*key, pgpAnyKey)
	if err != nil {
		return err
	}
	pub, err := app.ReadKeyFile(path)
	if err != nil {
		return err
	}
	// Whatever the file, never print a private key.
	info, err := openpgp_pqc.InspectKey(pub, nil, time.Now())
	if err != nil {
		return err
	}
	if info.Private {
		crypto.Wipe(pub)
		return errors.New("this file holds a private key; give the key folder or the public key file")
	}
	_, err = c.stdout.Write(pub)
	return err
}

func cmdPGPInspect(c *cli, fs *flag.FlagSet, args []string) error {
	pos, err := parse(fs, args, 1, 1)
	if err != nil {
		return err
	}
	path, err := pgpKey(pos[0], pgpAnyKey)
	if err != nil {
		return err
	}
	info, err := app.PGPInspect(path, ".")
	if err != nil {
		return err
	}
	printKeyInfo(c.stdout, info)
	return nil
}

func cmdPGPEncrypt(c *cli, fs *flag.FlagSet, args []string) error {
	key := fs.String("k", "", "your OpenPGP key (signs the message)")
	var recipients multiFlag
	fs.Var(&recipients, "r", "recipient's public `key` (repeat for several)")
	var pwSrc secretSource
	pwSrc.addFlags(fs, "password")
	unsigned := fs.Bool("unsigned", false, "do not sign (only for a message without -r)")
	noSelf := fs.Bool("no-self", false, "do not also encrypt to yourself")
	out := fs.String("o", "", "output file (default FILE.pgp, or stdout for stdin)")
	pos, err := parse(fs, args, 0, 1)
	if err != nil {
		return err
	}
	usePassword := pwSrc.fd >= 0 || pwSrc.file != ""
	switch {
	case len(recipients) == 0 && !usePassword:
		return usageError{"at least one -r KEY or a --password-file/--password-fd is required"}
	case *unsigned && len(recipients) > 0:
		return usageError{"messages to keys are always signed"}
	}
	if pwSrc.fd >= 0 && pwSrc.fd == c.pass.fd {
		return usageError{"the passphrase and the password need different file descriptors"}
	}
	var opts openpgp_pqc.EncryptOptions
	for _, r := range recipients {
		_, pub, err := c.pgpPublic(r, pgpRecipient)
		if err != nil {
			return err
		}
		opts.Recipients = append(opts.Recipients, pub)
	}
	if usePassword {
		if opts.Password, err = c.secret(pwSrc, "password", "", false); err != nil {
			return err
		}
		defer crypto.Wipe(opts.Password)
		if len(opts.Password) == 0 {
			return errors.New("the password is empty")
		}
	}
	in, done, name, err := c.openIn(pos)
	if err != nil {
		return err
	}
	defer done()
	if !*unsigned {
		if _, opts.SignerPriv, opts.Passphrase, err = c.pgpPrivate(*key, pgpSign); err != nil {
			return err
		}
		defer crypto.Wipe(opts.SignerPriv)
		defer crypto.Wipe(opts.Passphrase)
		opts.EncryptToSigner = !*noSelf
	}
	def := ""
	if name != "" {
		def = name + ".pgp"
	}
	where, err := c.writeOut(*out, def, func(w io.Writer) error { return openpgp_pqc.NewEngine().Encrypt(in, w, opts) })
	if err != nil {
		return err
	}
	for _, pub := range opts.Recipients {
		fmt.Fprintf(c.stderr, "encrypted to %s\n", describePGP(pub))
	}
	if where != "stdout" {
		fmt.Fprintf(c.stderr, "wrote %s\n", where)
	}
	return nil
}

func cmdPGPDecrypt(c *cli, fs *flag.FlagSet, args []string) error {
	key := fs.String("k", "", "your OpenPGP key")
	var pwSrc secretSource
	pwSrc.addFlags(fs, "password")
	var signers multiFlag
	fs.Var(&signers, "signer", "a public `key` that may have signed (repeat for several)")
	unsigned := fs.Bool("unsigned", false, "open an unsigned password message: the password then proves only that the sender knew it")
	out := fs.String("o", "", "output file (default stdout)")
	pos, err := parse(fs, args, 0, 1)
	if err != nil {
		return err
	}
	usePassword := pwSrc.fd >= 0 || pwSrc.file != ""
	switch {
	case usePassword && *key != "":
		return usageError{"use -k or a password, not both"}
	case *unsigned && (!usePassword || len(signers) > 0):
		return usageError{"--unsigned is only for a password message without --signer"}
	case !*unsigned && len(signers) == 0:
		return usageError{"--signer is required: nothing is released whose signature cannot be checked"}
	}
	opts := openpgp_pqc.DecryptOptions{AllowUnsigned: *unsigned}
	for _, s := range signers {
		_, pub, err := c.pgpPublic(s, pgpSender)
		if err != nil {
			return err
		}
		opts.Senders = append(opts.Senders, pub)
	}
	in, done, _, err := c.openIn(pos)
	if err != nil {
		return err
	}
	defer done()
	if usePassword {
		if opts.Password, err = c.secret(pwSrc, "password", "", false); err != nil {
			return err
		}
		defer crypto.Wipe(opts.Password)
	} else {
		if _, opts.PrivateKey, opts.Passphrase, err = c.pgpPrivate(*key, pgpDecrypt); err != nil {
			return err
		}
		defer crypto.Wipe(opts.PrivateKey)
		defer crypto.Wipe(opts.Passphrase)
	}
	if _, err := c.writeOut(*out, "", func(w io.Writer) error { return openpgp_pqc.NewEngine().Decrypt(in, w, opts) }); err != nil {
		return err
	}
	switch {
	case *unsigned:
		fmt.Fprintln(c.stderr, "decrypted; NO SIGNATURE was checked")
	case len(opts.Senders) == 1:
		fmt.Fprintf(c.stderr, "good signature from %s\n", describePGP(opts.Senders[0]))
	default:
		fmt.Fprintln(c.stderr, "good signature from one of the --signer keys")
	}
	return nil
}

func cmdPGPSign(c *cli, fs *flag.FlagSet, args []string) error {
	key := fs.String("k", "", "your OpenPGP key")
	out := fs.String("o", "", "signature file (default FILE.sig)")
	pos, err := parse(fs, args, 1, 1)
	if err != nil {
		return err
	}
	in, done, name, err := c.openIn(pos)
	if err != nil {
		return err
	}
	defer done()
	_, priv, pass, err := c.pgpPrivate(*key, pgpSign)
	if err != nil {
		return err
	}
	defer crypto.Wipe(priv)
	defer crypto.Wipe(pass)
	def := ""
	if name != "" {
		def = name + ".sig"
	}
	where, err := c.writeOut(*out, def, func(w io.Writer) error { return openpgp_pqc.NewEngine().SignDetached(in, w, priv, pass) })
	if err != nil {
		return err
	}
	if where != "stdout" {
		fmt.Fprintf(c.stderr, "wrote %s\n", where)
	}
	return nil
}

func cmdPGPVerify(c *cli, fs *flag.FlagSet, args []string) error {
	signer := fs.String("signer", "", "the signer's OpenPGP public key")
	pos, err := parse(fs, args, 1, 2)
	if err != nil {
		return err
	}
	_, pub, err := c.pgpPublic(*signer, pgpSender)
	if err != nil {
		return err
	}
	file := ""
	if len(pos) == 2 {
		file = pos[1]
	} else {
		for _, ext := range []string{".sig", ".asc"} {
			if f, ok := strings.CutSuffix(pos[0], ext); ok {
				file = f
			}
		}
		if file == "" {
			return usageError{"give the signed FILE"}
		}
	}
	if err := app.PGPVerifyDetached(openpgp_pqc.NewEngine(), file, pos[0], pub); err != nil {
		return err
	}
	fmt.Fprintf(c.stderr, "good signature from %s\n", describePGP(pub))
	return nil
}

// readText reads a message to clearsign or verify, which is kept in memory.
func readText(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxPastedBlock+1))
	if err == nil && len(b) > maxPastedBlock {
		err = fmt.Errorf("the message is longer than %d MiB; use pgp-sign", maxPastedBlock>>20)
	}
	return b, err
}

func cmdPGPClearsign(c *cli, fs *flag.FlagSet, args []string) error {
	key := fs.String("k", "", "your OpenPGP key")
	out := fs.String("o", "", "output file (default stdout)")
	pos, err := parse(fs, args, 0, 1)
	if err != nil {
		return err
	}
	in, done, _, err := c.openIn(pos)
	if err != nil {
		return err
	}
	defer done()
	_, priv, pass, err := c.pgpPrivate(*key, pgpSign)
	if err != nil {
		return err
	}
	defer crypto.Wipe(priv)
	defer crypto.Wipe(pass)
	text, err := readText(in)
	if err != nil {
		return err
	}
	signed, err := openpgp_pqc.NewEngine().SignCleartext(text, priv, pass)
	if err != nil {
		return err
	}
	_, err = c.writeOut(*out, "", func(w io.Writer) error { _, err := fmt.Fprintf(w, "%s\n", signed); return err })
	return err
}

func cmdPGPVerifyClear(c *cli, fs *flag.FlagSet, args []string) error {
	signer := fs.String("signer", "", "the signer's OpenPGP public key")
	out := fs.String("o", "", "file for the signed text (default stdout)")
	pos, err := parse(fs, args, 0, 1)
	if err != nil {
		return err
	}
	_, pub, err := c.pgpPublic(*signer, pgpSender)
	if err != nil {
		return err
	}
	in, done, _, err := c.openIn(pos)
	if err != nil {
		return err
	}
	defer done()
	msg, err := readText(in)
	if err != nil {
		return err
	}
	text, err := openpgp_pqc.NewEngine().VerifyCleartext(msg, pub)
	if err != nil {
		return err
	}
	if _, err := c.writeOut(*out, "", func(w io.Writer) error { _, err := w.Write(text); return err }); err != nil {
		return err
	}
	fmt.Fprintf(c.stderr, "good signature from %s\n", describePGP(pub))
	return nil
}

func cmdPGPCertify(c *cli, fs *flag.FlagSet, args []string) error {
	key := fs.String("k", "", "your OpenPGP key (signs the certification)")
	userID := fs.String("user-id", "", "certify only this user ID (default all)")
	yes := fs.Bool("yes", false, "confirm that you checked the fingerprint with the key's owner")
	pos, err := parse(fs, args, 1, 1)
	if err != nil {
		return err
	}
	target, pub, err := c.pgpPublic(pos[0], pgpAnyKey)
	if err != nil {
		return err
	}
	if !*yes {
		return usageError{"check this fingerprint with the owner, then add --yes: " + describePGP(pub)}
	}
	signer, priv, pass, err := c.pgpPrivate(*key, pgpSign)
	if err != nil {
		return err
	}
	crypto.Wipe(priv) // PGPCertify reads the file itself
	defer crypto.Wipe(pass)
	u, err := app.PGPCertify(openpgp_pqc.NewEngine(), target, *userID, signer, pass)
	c.reportUpdate(u)
	return err
}

func cmdPGPRevoke(c *cli, fs *flag.FlagSet, args []string) error {
	key := fs.String("k", "", "your OpenPGP key (name or folder)")
	text, check := revocationFlags(fs)
	if _, err := parse(fs, args, 0, 0); err != nil {
		return err
	}
	r, err := check()
	if err != nil {
		return err
	}
	reason := map[pqkey.RevocationReason]openpgp_pqc.RevocationReason{
		pqkey.ReasonCompromised: openpgp_pqc.ReasonCompromised, pqkey.ReasonSuperseded: openpgp_pqc.ReasonSuperseded,
		pqkey.ReasonRetired: openpgp_pqc.ReasonRetired, pqkey.ReasonNone: openpgp_pqc.ReasonNone,
	}[r]
	path, priv, pass, err := c.pgpPrivate(*key, pgpRevoke)
	if err != nil {
		return err
	}
	crypto.Wipe(priv) // PGPRevoke reads the file itself
	defer crypto.Wipe(pass)
	if filepath.Base(path) != app.PGPPrivateFile {
		return fmt.Errorf("choose a key folder (one holding %s and %s)", app.PGPPrivateFile, app.PGPPublicFile)
	}
	u, err := app.PGPRevoke(openpgp_pqc.NewEngine(), filepath.Dir(path), pass, reason, *text)
	c.reportUpdate(u)
	if err != nil {
		return err
	}
	fmt.Fprintln(c.stderr, "revoked; publish the updated public key")
	return nil
}

func cmdPGPSetExpiry(c *cli, fs *flag.FlagSet, args []string) error {
	key := fs.String("k", "", "your OpenPGP key (name or folder)")
	lifetime := fs.String("lifetime", "", "how long the key stays valid from now: 1y, 18m, 90d, or 0 for never")
	if _, err := parse(fs, args, 0, 0); err != nil {
		return err
	}
	if strings.TrimSpace(*lifetime) == "" {
		return usageError{"--lifetime is required"}
	}
	life, err := parseLifetime(*lifetime)
	if err != nil {
		return usageError{err.Error()}
	}
	path, priv, pass, err := c.pgpPrivate(*key, pgpRevoke)
	if err != nil {
		return err
	}
	crypto.Wipe(priv) // PGPSetExpiry reads the file itself
	defer crypto.Wipe(pass)
	if filepath.Base(path) != app.PGPPrivateFile {
		return fmt.Errorf("choose a key folder (one holding %s and %s)", app.PGPPrivateFile, app.PGPPublicFile)
	}
	u, expires, err := app.PGPSetExpiry(openpgp_pqc.NewEngine(), filepath.Dir(path), pass, life)
	c.reportUpdate(u)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.stderr, "the key now %s; publish the updated public key\n", expiryText(expires))
	return nil
}

func cmdPGPApplyRevocation(c *cli, fs *flag.FlagSet, args []string) error {
	pos, err := parse(fs, args, 2, 2)
	if err != nil {
		return err
	}
	path, err := pgpKey(pos[0], pgpAnyKey)
	if err != nil {
		return err
	}
	// In a key folder both files are revoked.
	if filepath.Base(path) == app.PGPPublicFile {
		if _, err := os.Stat(filepath.Join(filepath.Dir(path), app.PGPPrivateFile)); err == nil { // #nosec G703 -- a path the user named
			path = filepath.Dir(path)
		}
	}
	u, err := app.PGPApplyRevocation(path, pos[1])
	c.reportUpdate(u)
	return err
}

package main

import (
	"bytes"
	"cmp"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gh4rib/pqpg/internal/app"
	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/gh4rib/pqpg/internal/identity"
)

// The command-line front end: `pqpg <command> [options] [file]`, for
// scripts. Data goes to stdout (or -o), messages to stderr; "-" as a file
// means stdin or stdout. Without arguments PQPG runs the interactive menu.

// usageError is a wrong invocation (exit status 2).
type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

type command struct {
	name, args, help string
	run              func(c *cli, fs *flag.FlagSet, args []string) error
}

// defaultSuite is the suite gen-key uses without --suite: ML-KEM-1024+X25519,
// ML-DSA-87+Ed25519, AES-256-GCM, SHA3-512.
const defaultSuite = int(crypto.DefaultSuite)

// version is the release; keep it equal to the git tag (v2.3.0).
const version = "2.3.0"

var commands = []command{
	{"gen-key", "--name NAME --email EMAIL [--comment C] [--suite ID] [--lifetime 3y] [--dir DIR]", "generate an identity in DIR/keys_<name>", cmdGenKey},
	{"list-keys", "[--dir DIR]", "list the identities (keys_* folders) in DIR", cmdListKeys},
	{"export", "[-k ID]", "print an identity's public key", cmdExport},
	{"set-expiry", "[-k ID] --lifetime 2y|0 [--accept-missing-canary]", "give your identity a new expiry, counted from now (0: never)", cmdSetExpiry},
	{"change-passphrase", "[-k ID] [--new-passphrase-fd N | --new-passphrase-file F]", "give your identity a new passphrase", cmdChangePassphrase},
	{"inspect", "KEY", "show a public key (file or folder) with its expiry and revocations", cmdInspect},
	{"import", "[-k ID] KEY", "add a public key to your address book", cmdImport},
	{"contacts", "[-k ID]", "list your address book", cmdContacts},
	{"encrypt", "[-k ID] -r RECIPIENT... [-z zstd|gzip|none] [-o OUT] [FILE]", "encrypt and sign FILE (default stdin; output FILE.asc or stdout)", cmdEncrypt},
	{"decrypt", "[-k ID] [-o OUT] [FILE]", "verify and decrypt a message (output stdout)", cmdDecrypt},
	{"sign", "[-k ID] [-o OUT] FILE", "make a detached signature (FILE.pqc_sig, .lms_sig or .xmss_sig)", cmdSign},
	{"verify", "--signer KEY SIGNATURE [FILE]", "check a detached signature (FILE defaults to SIGNATURE without its extension)", cmdVerify},
	{"vault-lock", "[-k ID] [-z zstd|gzip|none] [-o OUT] FILE", "encrypt FILE for yourself only (FILE.pq_vault)", cmdVaultLock},
	{"vault-unlock", "[-k ID] [-o OUT] FILE", "decrypt a vault (output stdout)", cmdVaultUnlock},
}

type cli struct {
	stdin          io.Reader
	stdout, stderr io.Writer
	pass           secretSource
	// askPass reads a passphrase without echo from the terminal; nil: no terminal
	askPass func() ([]byte, error)
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: pqpg [COMMAND [OPTIONS] [ARGS]]")
	fmt.Fprintln(w, "Without a command, PQPG runs the interactive menu. pqpg version prints", version+".")
	fmt.Fprintln(w, "\nCommands:")
	for _, c := range commands {
		fmt.Fprintf(w, "  %-13s %s\n  %-13s   %s\n", c.name, c.args, "", c.help)
	}
	fmt.Fprintln(w, `
Identities (-k ID): a keys_<name> folder, its private folder, or a name
(Alice -> keys_Alice). Without -k, the only keys_* folder here is used.
Recipients (-r): a contact's fingerprint (or its last 16+ hex digits), a
name, email address or user ID, or a public key file or folder.
Passphrases: --passphrase-fd N or --passphrase-file F (first line), or a
prompt on the terminal. Output files are never overwritten.`)
}

// runCLI runs one command and returns the process exit status.
func runCLI(args []string, stdin io.Reader, stdout, stderr io.Writer, askPass func() ([]byte, error)) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		printUsage(stdout)
		return 0
	}
	if args[0] == "version" || args[0] == "--version" {
		fmt.Fprintln(stdout, "pqpg", version)
		return 0
	}
	var cmd *command
	for i := range commands {
		if commands[i].name == args[0] {
			cmd = &commands[i]
		}
	}
	if cmd == nil {
		fmt.Fprintf(stderr, "pqpg: unknown command %q (pqpg help lists them)\n", args[0])
		return 2
	}
	c := &cli{stdin: stdin, stdout: stdout, stderr: stderr, askPass: askPass}
	fs := flag.NewFlagSet("pqpg "+cmd.name, flag.ContinueOnError)
	fs.SetOutput(io.Discard) // runCLI reports errors itself
	fs.Usage = func() {}
	usage := func(w io.Writer) { fmt.Fprintf(w, "Usage: pqpg %s %s\n  %s\n", cmd.name, cmd.args, cmd.help) }
	c.pass.addFlags(fs, "passphrase")
	if err := cmd.run(c, fs, args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			usage(stdout)
			fmt.Fprintln(stdout, "\nOptions:")
			fs.SetOutput(stdout)
			fs.PrintDefaults()
			return 0
		}
		var u usageError
		if errors.As(err, &u) {
			fmt.Fprintf(stderr, "pqpg %s: %v\n", cmd.name, err)
			usage(stderr)
			return 2
		}
		fmt.Fprintf(stderr, "pqpg %s: %v\n", cmd.name, err)
		return 1
	}
	return 0
}

// parse parses flags, allowing them before and after the positional
// arguments, and checks the number of positional arguments.
func parse(fs *flag.FlagSet, args []string, min, max int) ([]string, error) {
	var pos, rest []string
	if i := slices.Index(args, "--"); i >= 0 {
		args, rest = args[:i], args[i+1:]
	}
	for {
		if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
			return nil, err
		} else if err != nil {
			return nil, usageError{err.Error()}
		}
		args = fs.Args()
		if len(args) == 0 {
			break
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
	pos = append(pos, rest...)
	if len(pos) < min || len(pos) > max {
		return nil, usageError{fmt.Sprintf("expected %d to %d arguments, got %d", min, max, len(pos))}
	}
	return pos, nil
}

// multiFlag collects a repeated string flag.
type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

// secretSource is where a passphrase or password comes from.
type secretSource struct {
	fd   int    // a file descriptor, or -1
	file string // a file, or ""
}

// addFlags registers --<name>-fd and --<name>-file.
func (src *secretSource) addFlags(fs *flag.FlagSet, name string) {
	fs.IntVar(&src.fd, name+"-fd", -1, "read the "+name+" from this file descriptor (first line)")
	fs.StringVar(&src.file, name+"-file", "", "read the "+name+" from this `file` (first line)")
}

// readSecretLine reads up to a newline one byte at a time, so what follows stays
// unread (it may be the data, with --passphrase-fd 0).
func readSecretLine(r io.Reader) ([]byte, error) {
	line, b := make([]byte, 0, 256), make([]byte, 1)
	for len(line) < 64<<10 {
		n, err := r.Read(b)
		if n == 1 {
			if b[0] == '\n' {
				return line, nil
			}
			line = append(line, b[0])
		}
		if err == io.EOF {
			return line, nil
		}
		if err != nil {
			return nil, err
		}
	}
	return nil, errors.New("the first line is too long")
}

// secret reads a passphrase or password from src or, without one, from the
// terminal (twice with confirm). Surrounding space is trimmed, as the menu
// does, so one passphrase works in both.
func (c *cli) secret(src secretSource, name, prompt string, confirm bool) ([]byte, error) {
	var raw []byte
	var err error
	switch {
	case src.fd >= 0 && src.file != "":
		return nil, usageError{fmt.Sprintf("use only one of --%s-fd and --%s-file", name, name)}
	case src.fd == 0:
		raw, err = readSecretLine(c.stdin)
	case src.fd > 0:
		f := os.NewFile(uintptr(src.fd), name+"-fd")
		if f == nil {
			return nil, fmt.Errorf("bad file descriptor %d", src.fd)
		}
		defer f.Close()
		raw, err = readSecretLine(f)
	case src.file != "":
		f, ferr := os.Open(src.file)
		if ferr != nil {
			return nil, ferr
		}
		defer f.Close()
		raw, err = readSecretLine(f)
	case c.askPass == nil:
		return nil, fmt.Errorf("no %s: use --%s-fd or --%s-file, or run in a terminal", name, name, name)
	default:
		fmt.Fprint(c.stderr, prompt)
		raw, err = c.askPass()
		if err == nil && confirm {
			fmt.Fprint(c.stderr, "Repeat it: ")
			var again []byte
			again, err = c.askPass()
			defer crypto.Wipe(again)
			if err == nil && subtle.ConstantTimeCompare(raw, again) != 1 {
				crypto.Wipe(raw)
				return nil, errors.New("the two entries differ")
			}
		}
	}
	if err != nil {
		return nil, err
	}
	return bytes.TrimSpace(raw), nil
}

// passphrase reads the passphrase of a private key.
func (c *cli) passphrase(prompt string, confirm bool) ([]byte, error) {
	return c.secret(c.pass, "passphrase", prompt, confirm)
}

// identityDir resolves -k to an identity's private folder.
func identityDir(arg string) (string, error) {
	if arg == "" {
		ids, err := app.ListIdentities(".")
		if err != nil {
			return "", err
		}
		if len(ids) != 1 {
			return "", usageError{fmt.Sprintf("%d identities here; choose one with -k", len(ids))}
		}
		arg = ids[0].Dir
	}
	if dir := localIdentity(arg); dir != "" {
		return filepath.Join(dir, "private"), nil
	}
	if fi, err := os.Stat(filepath.Join(arg, "private")); err == nil && fi.IsDir() {
		return filepath.Join(arg, "private"), nil
	}
	if _, err := os.Stat(filepath.Join(arg, identity.PrivateKeyFile)); err == nil {
		return arg, nil
	}
	return "", fmt.Errorf("no identity %q (a keys_<name> folder, its private folder, or a name)", arg)
}

// localIdentity returns the folder keys_<name> of a local identity, or "".
func localIdentity(name string) string {
	dir := "keys_" + strings.ReplaceAll(name, " ", "_")
	if strings.ContainsRune(name, os.PathSeparator) {
		return ""
	}
	if _, err := os.Stat(filepath.Join(dir, "private", identity.PublicKeyFile)); err != nil { // #nosec G703 -- a path the user named
		return ""
	}
	return dir
}

// unlock resolves -k, reads the passphrase and unlocks the identity.
func (c *cli) unlock(key string) (*app.Session, error) {
	dir, err := identityDir(key)
	if err != nil {
		return nil, err
	}
	pass, err := c.passphrase("Passphrase for "+dir+": ", false)
	if err != nil {
		return nil, err
	}
	defer crypto.Wipe(pass)
	return c.unlockWith(dir, pass)
}

// unlockWith unlocks the identity in dir and prints the notice about an
// upgraded address book.
func (c *cli) unlockWith(dir string, pass []byte) (*app.Session, error) {
	s, err := app.Unlock(dir, pass)
	if err == nil && s.UpgradedContacts > 0 {
		fmt.Fprintf(c.stderr, "pqpg: warning: %s\n", upgradedNotice(s))
	}
	return s, err
}

// openIn opens a file argument ("-" or none: stdin).
func (c *cli) openIn(args []string) (io.Reader, func(), string, error) {
	if len(args) == 0 || args[0] == "-" {
		return c.stdin, func() {}, "", nil
	}
	f, err := os.Open(args[0]) // #nosec G304 G703 -- a file the user named
	if err != nil {
		return nil, nil, "", err
	}
	fi, err := f.Stat()
	if err == nil && fi.IsDir() {
		err = fmt.Errorf("%s is a folder: make an archive first (tar czf)", args[0])
	}
	if err != nil {
		_ = f.Close()
		return nil, nil, "", err
	}
	return f, func() { _ = f.Close() }, args[0], nil
}

// writeOut writes to out ("-": stdout; "": def, or stdout if def is "").
// It returns where the output went.
func (c *cli) writeOut(out, def string, write func(io.Writer) error) (string, error) {
	if out == "" {
		out = def
	}
	if out == "" || out == "-" {
		return "stdout", write(c.stdout)
	}
	return out, app.WriteNewFile(out, write)
}

// normFingerprint returns s as upper-case hex without spaces, or "" if it
// is not hex.
func normFingerprint(s string) string {
	h := strings.ToUpper(strings.ReplaceAll(s, " ", ""))
	if _, err := hex.DecodeString(h); err != nil || len(h) < 16 || len(h)%2 != 0 {
		return ""
	}
	return h
}

// findProfile resolves a recipient: a fingerprint (or its last 16+ hex
// digits), name, email address or whole user ID among candidates, ignoring
// case, or else a key file or folder. Part of a name does not match, as it
// could name somebody else: the error lists the keys it might mean.
// Candidates come first, so a folder that happens to have a
// contact's name cannot take the contact's place; a path with a separator
// always means a file.
func findProfile(arg string, candidates []*identity.Profile) (*identity.Profile, error) {
	if strings.ContainsRune(arg, os.PathSeparator) {
		return app.InspectKey(arg)
	}
	var matches []*identity.Profile
	var near []string
	if fp := normFingerprint(arg); fp != "" {
		for _, p := range candidates {
			if strings.HasSuffix(strings.ReplaceAll(p.Fingerprint, " ", ""), fp) {
				matches = append(matches, p)
			}
		}
	} else {
		for _, p := range candidates {
			switch {
			case strings.EqualFold(p.Name, arg), strings.EqualFold(p.Email, arg), strings.EqualFold(p.UserID(), arg):
				matches = append(matches, p)
			case strings.Contains(strings.ToLower(p.UserID()), strings.ToLower(arg)):
				near = append(near, p.UserID())
			}
		}
	}
	switch len(matches) {
	case 0:
		if _, err := os.Stat(arg); err == nil {
			return app.InspectKey(arg)
		}
		if len(near) > 0 {
			return nil, fmt.Errorf("no key matches %q exactly (similar: %s); give the full name, the email address or the fingerprint", arg, strings.Join(near, "; "))
		}
		return nil, fmt.Errorf("no key matches %q (import it first, or give its file)", arg)
	case 1:
		return matches[0], nil
	}
	var ids []string
	for _, m := range matches {
		ids = append(ids, m.UserID())
	}
	return nil, fmt.Errorf("%q matches %d keys (%s); use the fingerprint", arg, len(matches), strings.Join(ids, "; "))
}

func cmdGenKey(c *cli, fs *flag.FlagSet, args []string) error {
	name := fs.String("name", "", "your name")
	email := fs.String("email", "", "your email address")
	comment := fs.String("comment", "", "an optional comment")
	suiteArg := fs.String("suite", strconv.Itoa(defaultSuite), "suite ID, profile name, or my:NAME for one you built (see the interactive suite browser)")
	lifetime := fs.String("lifetime", "3y", "how long the key is valid: 1y, 18m, 90d, or 0 for never")
	dir := fs.String("dir", ".", "folder that receives keys_<name>")
	if _, err := parse(fs, args, 0, 0); err != nil {
		return err
	}
	if *name == "" || *email == "" {
		return usageError{"--name and --email are required"}
	}
	suite, err := parseSuiteChoice(*suiteArg, 0)
	if err != nil {
		return usageError{err.Error()}
	}
	life, err := parseLifetime(*lifetime)
	if err != nil {
		return usageError{err.Error()}
	}
	if err := app.CheckUserID(*name, *comment, *email); err != nil {
		return usageError{err.Error()}
	}
	sigName, _ := crypto.PubKeyByID(suite.Signature)
	if n := slowSuiteNote(sigName.Name); n != "" {
		fmt.Fprintf(c.stderr, "pqpg: suite %s is slow: %s (estimated on an 8-core desktop)\n", suiteLabel(suite), n)
	}
	if suite.IsCustom() {
		if err := verifySuite(c.stderr, suite); err != nil {
			return fmt.Errorf("suite %s cannot be used: %w", *suiteArg, err)
		}
	}
	pass, err := c.passphrase("Passphrase for the new key: ", true)
	if err != nil {
		return err
	}
	defer crypto.Wipe(pass)
	if len(pass) == 0 {
		return errors.New("an empty passphrase is not allowed")
	}
	prof, out, err := app.GenerateIdentity(app.NewIdentity{
		Name: *name, Email: *email, Comment: *comment, Passphrase: pass,
		Suite: suite, Lifetime: life, Dir: *dir,
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(c.stderr, "Generated %s\n  suite %s\n  fingerprint %s\n  folder %s\n  revocation certificate %s\n",
		prof.UserID(), suiteLabel(suite), prof.Fingerprint, out, filepath.Join(out, "private", identity.RevocationFile))
	fmt.Fprintln(c.stdout, strings.ReplaceAll(prof.Fingerprint, " ", ""))
	return nil
}

func cmdListKeys(c *cli, fs *flag.FlagSet, args []string) error {
	dir := fs.String("dir", ".", "folder to list")
	if _, err := parse(fs, args, 0, 0); err != nil {
		return err
	}
	ids, err := app.ListIdentities(*dir)
	if err != nil {
		return err
	}
	for _, id := range ids {
		fmt.Fprintf(c.stdout, "%s  %s  %s%s\n", strings.ReplaceAll(id.Profile.Fingerprint, " ", ""), id.Dir, id.Profile.UserID(), status(id.Profile))
	}
	warnRetired(c.stderr, *dir)
	return nil
}

// warnRetired names the identities in dir that are left out of the list
// because their algorithms are retired.
func warnRetired(w io.Writer, dir string) {
	retired, err := app.RetiredIdentities(dir)
	if err != nil {
		return
	}
	for _, d := range slices.Sorted(maps.Keys(retired)) {
		fmt.Fprintf(w, "warning: %v\n", retired[d])
	}
}

func cmdExport(c *cli, fs *flag.FlagSet, args []string) error {
	key := fs.String("k", "", "identity")
	if _, err := parse(fs, args, 0, 0); err != nil {
		return err
	}
	dir, err := identityDir(*key)
	if err != nil {
		return err
	}
	prof, err := app.LoadProfile(dir)
	if err != nil {
		return err
	}
	armored, err := prof.Armored()
	if err != nil {
		return err
	}
	_, err = c.stdout.Write(armored)
	return err
}

func cmdInspect(c *cli, fs *flag.FlagSet, args []string) error {
	pos, err := parse(fs, args, 1, 1)
	if err != nil {
		return err
	}
	prof, err := app.InspectKey(pos[0])
	if err != nil {
		return err
	}
	printProfile(c.stdout, prof)
	return nil
}

func cmdImport(c *cli, fs *flag.FlagSet, args []string) error {
	key := fs.String("k", "", "identity whose address book receives the key")
	pos, err := parse(fs, args, 1, 1)
	if err != nil {
		return err
	}
	prof, err := app.InspectKey(pos[0])
	if err != nil {
		return err
	}
	s, err := c.unlock(*key)
	if err != nil {
		return err
	}
	defer s.Close()
	stored, added, err := s.ImportContactKey(prof)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.stderr, "imported %s (%s), %d new revocations%s\n", stored.UserID(), stored.Fingerprint, added, status(stored))
	return nil
}

func cmdContacts(c *cli, fs *flag.FlagSet, args []string) error {
	key := fs.String("k", "", "identity")
	if _, err := parse(fs, args, 0, 0); err != nil {
		return err
	}
	s, err := c.unlock(*key)
	if err != nil {
		return err
	}
	defer s.Close()
	contacts, hidden, err := s.Contacts()
	if err != nil {
		return err
	}
	if hidden != nil {
		fmt.Fprintf(c.stderr, "warning: %v\n", hidden)
	}
	for i := range contacts {
		p := &contacts[i]
		fmt.Fprintf(c.stdout, "%s  %s%s\n", strings.ReplaceAll(p.Fingerprint, " ", ""), p.UserID(), status(p))
	}
	return nil
}

// status is a key's state for listings: "" when valid.
func status(p *identity.Profile) string {
	if st := identityStatus(p, time.Now()); st != "" {
		return "  [" + st + "]"
	}
	return ""
}

// candidates is the identity itself plus the address book. If the identity's
// own key was imported too, it is listed once.
func candidates(s *app.Session) ([]*identity.Profile, error) {
	contacts, _, err := s.Contacts()
	if err != nil {
		return nil, err
	}
	list := []*identity.Profile{s.Profile()}
	for i := range contacts {
		if contacts[i].Fingerprint != s.Profile().Fingerprint {
			list = append(list, &contacts[i])
		}
	}
	return list, nil
}

func cmdEncrypt(c *cli, fs *flag.FlagSet, args []string) error {
	key := fs.String("k", "", "your identity (signs the message)")
	var recipients multiFlag
	fs.Var(&recipients, "r", "recipient (repeat for several)")
	comp := fs.String("z", "zstd", "compression: zstd, gzip or none")
	out := fs.String("o", "", "output file (default FILE.asc, or stdout for stdin)")
	pos, err := parse(fs, args, 0, 1)
	if err != nil {
		return err
	}
	if len(recipients) == 0 {
		return usageError{"at least one -r RECIPIENT is required"}
	}
	compression, err := parseCompression(*comp)
	if err != nil {
		return err
	}
	in, done, name, err := c.openIn(pos)
	if err != nil {
		return err
	}
	defer done()
	s, err := c.unlock(*key)
	if err != nil {
		return err
	}
	defer s.Close()
	cands, err := candidates(s)
	if err != nil {
		return err
	}
	var to []*identity.Profile
	for _, r := range recipients {
		p, err := findProfile(r, cands)
		if err != nil {
			return err
		}
		to = append(to, p)
	}
	def := ""
	if name != "" {
		def = name + ".asc"
	}
	where, err := c.writeOut(*out, def, func(w io.Writer) error { return s.EncryptStream(to, in, w, compression) })
	if err != nil {
		return err
	}
	for _, p := range to {
		fmt.Fprintf(c.stderr, "encrypted to %s (%s)\n", p.UserID(), p.Fingerprint)
	}
	if where != "stdout" {
		fmt.Fprintf(c.stderr, "wrote %s\n", where)
	}
	return nil
}

func parseCompression(s string) (string, error) {
	switch strings.ToLower(s) {
	case "zstd":
		return app.CompressZstd, nil
	case "gzip":
		return app.CompressGzip, nil
	case "none":
		return app.CompressNone, nil
	}
	return "", usageError{fmt.Sprintf("unknown compression %q (zstd, gzip or none)", s)}
}

func cmdDecrypt(c *cli, fs *flag.FlagSet, args []string) error {
	key := fs.String("k", "", "your identity")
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
	s, err := c.unlock(*key)
	if err != nil {
		return err
	}
	defer s.Close()
	var r app.Received
	if *out == "" || *out == "-" {
		r, err = s.DecryptStream(in, c.stdout)
	} else {
		r, err = s.DecryptFile(in, *out)
	}
	var notSaved *app.StateNotSavedError
	if errors.As(err, &notSaved) {
		fmt.Fprintf(c.stderr, "warning: the replay cache could not be saved (%v): this message would be accepted again\n", notSaved.Err)
	} else if err != nil {
		return err
	}
	fmt.Fprintf(c.stderr, "good signature from %s\n  made %s, key %s\n", r.Signer.UserID(), r.At.Local().Format(time.DateTime+" MST"), r.Signer.Fingerprint)
	return nil
}

func cmdSign(c *cli, fs *flag.FlagSet, args []string) error {
	key := fs.String("k", "", "your identity")
	out := fs.String("o", "", "signature file (default FILE.pqc_sig, .lms_sig or .xmss_sig)")
	accept := fs.Bool("accept-missing-canary", false, "LMS/XMSS: sign although the key's anti-rollback canary is missing (only for the newest copy of the key)")
	pos, err := parse(fs, args, 1, 1)
	if err != nil {
		return err
	}
	in, done, name, err := c.openIn(pos)
	if err != nil {
		return err
	}
	defer done()
	dir, err := identityDir(*key)
	if err != nil {
		return err
	}
	prof, err := app.LoadProfile(dir)
	if err != nil {
		return err
	}
	ext := ".pqc_sig"
	if scheme := app.StatefulScheme(prof); scheme != "" {
		ext = "." + strings.ToLower(scheme) + "_sig"
	}
	def := ""
	if name != "" {
		def = name + ext
	}
	// Check the output before signing: a stateful key spends a one-time key.
	if dst := cmp.Or(*out, def); dst != "" && dst != "-" {
		if _, err := os.Lstat(dst); err == nil { // #nosec G703 -- a path the user named
			return fmt.Errorf("%s already exists; PQPG never overwrites files", dst)
		}
	}
	pass, err := c.passphrase("Passphrase for "+dir+": ", false)
	if err != nil {
		return err
	}
	defer crypto.Wipe(pass)
	var sig string
	if ext != ".pqc_sig" {
		warnSlowSigning(c.stderr, prof.DSASuite)
		if sig, err = app.SignStatefulStream(dir, pass, in, *accept); err != nil {
			if errors.Is(err, identity.ErrCanaryMissing) {
				return fmt.Errorf("%w; if this is the newest copy of the key, add --accept-missing-canary", err)
			}
			return err
		}
	} else {
		s, err := c.unlockWith(dir, pass)
		if err != nil {
			return err
		}
		defer s.Close()
		if sig, err = s.SignStream(in); err != nil {
			return err
		}
	}
	where, err := c.writeOut(*out, def, func(w io.Writer) error { _, err := io.WriteString(w, sig); return err })
	if err != nil {
		if ext != ".pqc_sig" {
			// The one-time key is used up; do not lose the signature.
			fmt.Fprint(c.stderr, sig)
		}
		return err
	}
	if where != "stdout" {
		fmt.Fprintf(c.stderr, "wrote %s\n", where)
	}
	return nil
}

func cmdVerify(c *cli, fs *flag.FlagSet, args []string) error {
	signer := fs.String("signer", "", "the signer's public key (file or folder) or a local identity name")
	pos, err := parse(fs, args, 1, 2)
	if err != nil {
		return err
	}
	if *signer == "" {
		return usageError{"--signer is required"}
	}
	// A local identity's name comes before a file or folder of that name.
	path := *signer
	if dir := localIdentity(*signer); dir != "" {
		path = dir
	}
	prof, err := app.InspectKey(path)
	if err != nil {
		return err
	}
	sig, err := app.ReadSignatureFile(pos[0])
	if err != nil {
		return err
	}
	file := ""
	if len(pos) == 2 {
		file = pos[1]
	} else {
		for _, ext := range []string{".pqc_sig", ".lms_sig", ".xmss_sig", ".sig"} {
			if strings.HasSuffix(pos[0], ext) {
				file = strings.TrimSuffix(pos[0], ext)
			}
		}
		if file == "" {
			return usageError{"give the signed FILE"}
		}
	}
	in, done, _, err := c.openIn([]string{file})
	if err != nil {
		return err
	}
	defer done()
	info, err := app.VerifyStream(prof, in, sig)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.stderr, "good signature from %s\n  made %s, key %s\n", prof.UserID(), info.Created.Local().Format(time.DateTime+" MST"), info.Fingerprint)
	return nil
}

func cmdVaultLock(c *cli, fs *flag.FlagSet, args []string) error {
	key := fs.String("k", "", "your identity")
	comp := fs.String("z", "zstd", "compression: zstd, gzip or none")
	out := fs.String("o", "", "output file (default FILE.pq_vault)")
	pos, err := parse(fs, args, 1, 1)
	if err != nil {
		return err
	}
	compression, err := parseCompression(*comp)
	if err != nil {
		return err
	}
	in, done, name, err := c.openIn(pos)
	if err != nil {
		return err
	}
	defer done()
	s, err := c.unlock(*key)
	if err != nil {
		return err
	}
	defer s.Close()
	def := ""
	if name != "" {
		def = name + ".pq_vault"
	}
	where, err := c.writeOut(*out, def, func(w io.Writer) error { return s.LockVaultStream(in, w, compression) })
	if err != nil {
		return err
	}
	if where != "stdout" {
		fmt.Fprintf(c.stderr, "wrote %s\n", where)
	}
	return nil
}

func cmdVaultUnlock(c *cli, fs *flag.FlagSet, args []string) error {
	key := fs.String("k", "", "your identity")
	out := fs.String("o", "", "output file (default stdout)")
	pos, err := parse(fs, args, 1, 1)
	if err != nil {
		return err
	}
	in, done, _, err := c.openIn(pos)
	if err != nil {
		return err
	}
	defer done()
	s, err := c.unlock(*key)
	if err != nil {
		return err
	}
	defer s.Close()
	_, err = c.writeOut(*out, "", func(w io.Writer) error { return s.UnlockVaultStream(in, w) })
	return err
}

// runCLIMain runs a command with the process's standard streams.
// Passphrase prompts use the controlling terminal (/dev/tty), so data can
// come from a pipe.
func runCLIMain(args []string) int {
	var askPass func() ([]byte, error)
	if tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0); err == nil {
		defer tty.Close()
		askPass = func() ([]byte, error) {
			pass, err := readPassword(int(tty.Fd())) // #nosec G115 -- a file descriptor fits in an int
			fmt.Fprintln(os.Stderr)
			return pass, err
		}
	}
	out := &stickyWriter{w: os.Stdout}
	status := runCLI(args, os.Stdin, out, os.Stderr, askPass)
	if out.err != nil && status == 0 {
		fmt.Fprintf(os.Stderr, "pqpg: writing output: %v\n", out.err)
		return 1
	}
	return status
}

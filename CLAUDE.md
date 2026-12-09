# CLAUDE.md — PQPG (Post-Quantum Privacy Guard)

Guidance for Claude Code working in this repository. Read this fully before making changes.

## What this project is

PQPG is a Go CLI (`./cmd/messenger`) for hybrid post-quantum file encryption, one-shot sealed-sender file transfer, vaults, detached and stateful signatures (LMS/XMSS) and steganography. It routes crypto through three engines behind one registry:

- **CIRCL** (pure Go) is the default engine.
- **hpqc** (Katzenpost, CGO/asm) handles names prefixed `Hpqc-`. It comes from the `github.com/katzenpost/hpqc` module.
- **liboqs** (static C-FFI, linux/amd64 only) handles names prefixed `Oqs-`.
- **gopenpgp v3** provides OpenPGP v6 interop in `internal/openpgp-pqc`.

This is a security tool. Correctness and safety come before features, speed and clever abstractions.

## Repository layout

```
cmd/messenger/        CLI, menu and handlers: prompts and printing only
internal/app/         Operations behind the menus (sessions, send/receive, vaults, signatures, identities, stego, OpenPGP); no prompts or prints
internal/crypto/      Registry, algorithm and suite ID tables, KEM/DSA/symmetric adapters, hybrid combiners, Wipe()
internal/identity/    Identities (key format v2), protected keys, signing (sign.go), sessions, anti-rollback
internal/pqkey/       Key format v2 (OpenPGP-style packets, self-signatures, fingerprint, expiry, revocation) and signature v3
internal/packet/      Wire formats: stateless, stream, vault, detached, stego
internal/phantom/     RAM workspace on /dev/shm
internal/spool/       Encrypted temporary buffer for output that is not verified yet
internal/openpgp-pqc/ OpenPGP engine (RFC 9580 + RFC 9980) over gopenpgp v3; post-quantum keys only
internal/oqs/         liboqs CGO bindings: liboqs-go v0.16.0 `oqs` package (keep its version equal to liboqs/)
internal/aesgcmsiv-noasm/  Pure-stdlib AES-GCM-SIV (RFC 8452), no upstream module
internal/falcon/      Thin wrapper over github.com/algorand/falcon
liboqs/               liboqs source tree + oqs_static_env/ (prebuilt static lib + headers)
```

**Our code** is everything under `cmd/` and `internal/`.
**Third-party code** comes in only through `go.mod`: hpqc (`github.com/katzenpost/hpqc`), LMS (`github.com/trailofbits/lms-go`), XMSS (`github.com/bwesterb/go-xmssmt`), Serpent/Camellia/Skein (`github.com/aead/*`), Threefish (`github.com/schultz-is/go-threefish`), AES-SIV-CMAC (`github.com/secure-io/siv-go`), Deoxys-II (`github.com/oasisprotocol/deoxysii`), BLAKE3 (`github.com/zeebo/blake3`). Never copy a library into `internal/`. If a dependency needs a patch, use a `replace` directive pointing at a fork and record the reason in the commit body. `liboqs/` is the one in-tree C dependency, and `internal/oqs` is the one copied Go package: it is liboqs-go's `oqs` package with exactly three local changes (the `//go:build linux && (amd64 || arm64)` tag, no import comment, and our `${SRCDIR}` `#cgo` flags in place of `pkg-config: liboqs-go`). To update it, copy the new upstream files and re-apply only those three changes.

## Toolchain

- Go 1.27.4 or newer (the minimum in `go.mod`). CGO is required (`CGO_ENABLED=1`).
- gcc or clang, CMake and Ninja are needed only to rebuild liboqs.
- The network is filtered. Go and Git traffic goes through a local proxy, so export `HTTPS_PROXY`/`HTTP_PROXY` before `go mod download`, `go get` or `govulncheck`. There is no `vendor/`: dependencies live in the module cache and `go.sum` pins them. Run `go mod download` once, then builds work offline. (Do not reintroduce `go mod vendor` without checking that every cgo dependency's prebuilt archives survive it.)

## Build

`internal/oqs` links the prebuilt liboqs 0.16.0 archive in `liboqs/oqs_static_env/` (linux/amd64, committed) through `${SRCDIR}/../../liboqs/oqs_static_env` in its `#cgo` directives. Never put absolute paths in `#cgo` directives.

```bash
# Full build (amd64, all engines)
CGO_ENABLED=1 GOOS=linux GOARCH=amd64 go build -trimpath -o pqpg-linux-amd64 ./cmd/messenger

# Rebuild static liboqs (only to update it or target arm64). Keep these flags: without the
# STFL options, LMS/XMSS signing disappears from liboqs.
cmake -S liboqs -B liboqs/build -GNinja -DCMAKE_INSTALL_PREFIX=$PWD/liboqs/oqs_static_env \
      -DBUILD_SHARED_LIBS=OFF -DOQS_USE_OPENSSL=OFF -DOQS_BUILD_ONLY_LIB=ON \
      -DOQS_ENABLE_SIG_STFL_LMS=ON -DOQS_ENABLE_SIG_STFL_XMSS=ON \
      -DOQS_HAZARDOUS_EXPERIMENTAL_ENABLE_SIG_STFL_KEY_SIG_GEN=ON \
  && ninja -C liboqs/build install
```

An arm64 liboqs build (`-DCMAKE_TOOLCHAIN_FILE=liboqs/.CMake/toolchain_arm64.cmake`) overwrites the committed amd64 archive. Never commit it.

## Test and check

Run these after every change, and before saying a task is done:

```bash
go vet ./cmd/... ./internal/app/... ./internal/crypto/... ./internal/identity/... ./internal/packet/... ./internal/phantom/... ./internal/spool/... ./internal/openpgp-pqc/...
go test -race ./internal/app/... ./internal/crypto/... ./internal/identity/... ./internal/packet/... ./internal/spool/... ./internal/openpgp-pqc/...
staticcheck ./cmd/... ./internal/app/... ./internal/crypto/... ./internal/identity/... ./internal/packet/... ./internal/spool/... ./internal/openpgp-pqc/...
gosec -exclude-dir=liboqs ./...
govulncheck ./...
```

Fuzz targets for every parser and decrypt path live in `internal/packet/fuzz_test.go`; `go test` runs their seeds. Before changing a parser, fuzz it, e.g. `go test -run '^$' -fuzz FuzzVaultOpen -fuzztime 60s ./internal/packet/`. `internal/openpgp-pqc/fuzz_test.go` fuzzes the OpenPGP engine; its seeds are 20+ KiB keys, so add `-fuzzminimizetime 2s` or the fuzzer spends minutes minimizing each new input and appears to hang.

Dependencies are tested upstream. After a dependency bump, also run its own tests (`go test -mod=mod <module>/...`), because hpqc alone has ~240 tests and they are slow.

**Coverage gap:** `internal/crypto` has key-reuse and AEAD tests (`keyreuse_test.go`, `sym_test.go`) and registry tests (`ids_test.go`, `suites_test.go`: frozen IDs, uniqueness, every name resolves, suite well-formedness, every old menu combination covered, the suite warnings report). `internal/packet` has tests for the stateless envelope, the personal vault (round trip, tamper, truncation, replay, verify-before-decompress), detached signatures v3 (old formats refused), stateful signing (`stateful_test.go`) and key state (`keystate_test.go`: revoked/expired keys, soft and hard revocations); its test identities are generated once per test binary (`helpers_test.go`); `internal/spool` tests the encrypted spool; `internal/openpgp-pqc` tests key algorithms, round trips, failures that must release nothing, the size limit, refusal of classical and mixed keys, cleartext and detached signatures, the RFC 9980 appendix A.3/A.4 vectors (`testdata/rfc9980`), expiry, revocation, certification, several recipients and password messages (`keys_test.go`), and interop with Sequoia `sq` (`interop_sq_test.go`, skipped without sq, run in a throwaway `--home`); `internal/pqkey` tests key format v2 (round trip, tamper, signature swaps, self-signature contents, revocation and certificates, strict parsing, `testdata/key-v2.golden`, a fuzz target) and document signatures v3 (round trip for ML-DSA, hybrid and LMS, tamper, issuer/time/type checks, `testdata/signature-v3.golden`, cross-checked against an independent implementation of RFC 9580 section 5.2.4, `FuzzDocumentSignature`); `internal/identity` tests generation, the session store (including revocation merging on re-import), signing and revocation (`sign_test.go`) and the anti-rollback canary; `internal/phantom` tests the workspace and the sessions.db write-back; `internal/crypto` also tests the hybrid KEM low-order checks and hybrid signature domain separation (`hybrid_test.go`). `internal/app` tests identity generation (never overwrites, refuses names with slashes), unlock, send/receive with replay, detached signatures that never overwrite, directory bundling, and revoking/applying revocation certificates (`revoke_test.go`); `cmd/messenger/flows_test.go` drives every Core menu flow end to end, including the key picker, and `ui_test.go` covers the menu tables, unavailable options, the suite filters and the suite browser (`go test -vet=off ./cmd/messenger/`). Stego has only crash regression tests and fuzz targets; key protection (`protected.go`) and `internal/oqs` have **no tests**. `go test ./cmd/...` needs `-vet=off` until the `encyclopedia.go` vet warnings are fixed. Before changing any of them, add tests that capture the current behaviour, then make the change.

## Hard rules (security)

1. **Never roll your own primitives.** Use maintained libraries: stdlib `crypto/*` (incl. `crypto/mlkem`), `filippo.io/*`, CIRCL, `golang.org/x/crypto`. Adding a new algorithm or suite needs my explicit approval.
2. **Never ignore errors from randomness or crypto calls.** `_, _ = rand.Read(...)` is a bug. Prefer `crypto/rand.Read` and fail closed. Check the `ok` result of `x25519.Shared` / `x448.Shared`, which signals a low-order point / all-zero secret.
3. **Never log, print, `%v`-format or put in error messages any key material, shared secrets, plaintext, passphrases or session state.**
4. **Compare secrets in constant time** with `crypto/subtle` or `hmac.Equal`. Never `bytes.Equal` on MACs, tags or secrets.
5. **Fail closed.** Verify before decrypting or using data. A failed decryption or signature check must not change persistent state.
6. **Stateful signatures (LMS/XMSS): reserve, then sign.** Increment the counter and persist it with fsync to disk *before* the signature is produced or released. Never sign twice with the same index, even after a crash.
7. **Hybrid combiners must bind everything.** KEM combiner = KDF(label || ss_ecc || ss_pq || ct_ecc || ct_pq || pk_ecc || pk_pq). Prefer X-Wing for ML-KEM-768+X25519. Hybrid signatures must sign a domain-separated message so neither half can be stripped or reused alone.
8. **Use domain separation** (a distinct label/context string) for every KDF, hash and signature context.
9. **Wire formats are versioned.** Any change to a packet, vault or keyring format bumps the version byte and keeps a decode path for the old version, or comes with a documented migration. Exception decided by the owner (December 2026): key format v2 is a clean break. v1 identities and every file format written before it (envelopes v1/v2, vaults v1/v2, unversioned detached signatures, the shared vault) are no longer read; the last commit that reads them is tagged `v1-identities-final`. The rule applies again from v2 on, with one more exception by the owner (2026-12-09): signature v3 replaced the JSON detached signatures (v2 and the unversioned stateful ones), which are refused (`packet.ErrOldSignatureFormat`).
10. **Memory hygiene claims must be true.** Go's GC copies memory, and `/dev/shm` can be swapped out. Use `Wipe()` on a best-effort basis, use `mlock`/memguard where it matters, and never claim "zero trace" in code comments or docs. The phantom workspace must refuse to run rather than fall back silently to a disk temp dir.
11. **CGO boundary:** copy C buffers into Go memory, then `OQS_MEM_cleanse` the C side. Check every length before calling C. Never pass Go pointers that C keeps after the call returns.

## Dependency policy

- Upgrades go one module (or one tightly coupled group) per commit. Then run `go mod tidy`, the full checks, and note the reason in the commit body.
- Prefer final-standard implementations: stdlib `crypto/mlkem`, ML-DSA and SLH-DSA (FIPS 203/204/205) over pre-standard Kyber/Dilithium/SPHINCS+ names. An algorithm that should no longer be used gets status Retired in the ID table (refused everywhere; its ID is never reused).
- Flag pseudo-versions (`v0.0.0-...`), unmaintained modules (e.g. `github.com/pkg/errors`, `aead/cmac`, `agl/gcmsiv`, `mitchellh/go-homedir`) and anything from `git.xx.network` / `gitlab.com/elixxir` as candidates for removal or replacement.
- Do not add a dependency for something the stdlib already does.

## Code style

- Standard `gofmt` / `goimports`, wrapped errors (`fmt.Errorf("...: %w", err)`), no `panic` in library code.
- `cmd/messenger` only prompts and prints. Operations live in `internal/app` (which never prompts), crypto decisions in `internal/crypto`, formats in `internal/packet`.
- Keep READMEs and comments factual. No marketing language ("mathematically absolute", "unbreakable", "zero-trace").
- **Keep README.md in sync.** Update `README.md` in the same change whenever you alter anything it documents: build or liboqs steps, prerequisites (Go version, toolchains), the Architecture Layout tree, dependencies (`go.mod`), supported suites, or CLI menus and workflows. Before finishing, check that every README command you touched still works as written.
- Every exported function in `internal/crypto` and `internal/packet` gets a doc comment stating its security assumptions.

## Workflow for Claude Code

- **Plan first** for anything touching `internal/crypto`, `internal/identity`, `internal/packet` or wire formats. Show the plan, the files affected and the test strategy, then wait for my OK.
- One concern per branch (`fix/...`, `deps/...`, `refactor/...`). Small commits with clear messages.
- Add tests in the same change: known-answer tests (KATs) for primitives, round-trip and tamper tests for formats, and `go test -fuzz` targets for every parser and decrypt path.
- Do not delete suites, formats or files without asking. Deprecate first.
- If a request conflicts with the hard rules above, stop and tell me instead of working around them.

## Known issues / backlog (priority order)

1. Done 2026-12-04: the `#cgo` paths in `internal/oqs` are `${SRCDIR}`-relative. Still open: put liboqs behind a build tag (e.g. `nooqs`) so pure-Go builds work, and check the `-L/usr/lib/x86_64-linux-gnu -lcrypto` flags that `github.com/katzenpost/sphincsplus/ref` adds.
2. Done 2026-12-07: every `crypto/rand` error is checked (hybrid KEM, sealers, phantom), and the sealers return write errors.
3. Partly done 2026-12-07: `hybrid-kem.go` rejects low-order X25519/X448 points, and envelope v3 (`deriveMessageKey`) binds a label, the KEM ciphertext and the recipient public key on top of the combiner's SHA3-512(ss_ecc || ss_pq || ct). Hybrid signatures are domain separated (`boundMessage`; `crypto.VerifyLegacy` was removed with the pre-v2 formats, 2026-12-09). Still open: migrate ML-KEM-768+X25519 to X-Wing.
4. Done 2026-12-06: LMS/XMSS reserve-then-sign. `packet.SignStatefulDetached` holds `identity.LockIdentity` (flock), checks the counter against both canaries (key folder and `DefaultStateDir`), signs, then durably writes the key (`SaveKeyring`) and the canary (`CommitCounter`) before returning the signature. A missing canary for a used key is `ErrCanaryMissing` (CLI asks for `ACCEPT`); a corrupt one stops signing. `LockRAMToVault` no longer copies the key or canary back from RAM. Not yet tested: a real crash/power loss (only the error paths are tested).
5. Done 2026-12-07: `internal/phantom` refuses to run unless `/dev/shm` is tmpfs, creates its directory with `os.MkdirTemp`, and `LockRAMToVault` writes `sessions.db` atomically and returns errors. Still open: cleanup on signals (SIGINT/SIGTERM skip the deferred `Destroy`).
6. Add tests for `internal/crypto` (registry, hybrid KEM/DSA). Done 2026-12-06: fuzz targets for every parser in `internal/packet` (`fuzz_test.go`).
7. Shrink the 120/240-suite matrix to a small vetted default set (ML-KEM-768/1024 + X25519, ML-DSA-65/87 + Ed25519, SLH-DSA). Move experimental suites behind an `experimental` flag or build tag.
8. Replace pre-standard Kyber/Dilithium usages with FIPS 203/204 implementations.
9. Done 2026-12-04: the hand-copied forks under `internal/` were replaced with pinned modules. Done 2026-12-05: hpqc v0.0.96, circl v1.6.5, liboqs + liboqs-go 0.16.0, all verified wire-compatible with the previous versions (every profile suite, both directions). Done 2026-12-05: go-xmssmt v1.6.2 (loads v1.5.2 keys, index keeps advancing), x/crypto v0.60.0, x/image v0.48.0, klauspost/compress v1.20.5, threefish v1.2.0, algorand/falcon v0.2.0, gopenpgp v3.5.2, bbolt v1.5.0, `go 1.27.4`. The `AES-256-SIV-CMAC` segfault is fixed in our adapter: siv-go's amd64 asm uses legacy-SSE `PXOR` memory operands that fault on inputs not aligned to 16 bytes, so the adapter passes a 16-byte-aligned copy (output unchanged, pinned by `TestAESSIVCMACKnownAnswers`). siv-go and its `aead/cmac` dependency are unmaintained: still candidates for replacement.
10. Done 2026-12-05: `oqs-adapters.go` passes a copy of the private key to liboqs-go's `Init`, so `Clean()` no longer zeroes the caller's key (this had zeroed ratchet ephemeral keys and persisted them via `SaveState`). Covered by `internal/crypto/keyreuse_test.go`. OQS profiles: BIKE (IND-CPA only in liboqs) replaced by HQC, eFrodoKEM replaced by salted FrodoKEM for long-lived identity keys. Both were retired 2026-12-09 (status Retired, refused everywhere): neither suits long-lived OpenPGP-style keys.
11. Add CI (GitHub Actions): build, vet, staticcheck, race tests, govulncheck, gosec.
12. Tone down README claims to match what the code actually guarantees.
13. Done 2026-12-06: the Double Ratchet (`double-ratchet.go`, `stream.go`, ratchet state in `session.go`, menu send/receive/reset) was removed at the owner's request. Core and OQS menus 3/4 now run the one-shot envelope. Ratchet messages can no longer be opened.
14. Done 2026-12-06: envelope v2. `XOF.Derive` resets its instance, and the v1 envelope called it twice, so every v1 payload key was the public constant XOF(""). v2 derives both keys from one `Derive` (`deriveEnvelopeKeys`) and carries `"v":2` in the authenticated outer header. v1 opened (with a warning) until key format v2; it is no longer read.
15. Done 2026-12-06: vault v2. v1 `VaultSeal` wrote no padding chunk when the data was a multiple of 64 KiB (or empty), and `VaultOpen` then cut off data. v2 always ends with a padding chunk and `"v":2`; v1 vaults were recovered until key format v2; they are no longer read.
16. Done 2026-12-06: profile fingerprints are verified. Superseded by key format v2 (item 24): every key is verified (all self-signatures) whenever it is loaded, imported or listed; `ListContacts` returns `*InvalidContactsError` for hidden entries.
17. Done 2026-12-06: crashes on untrusted input. `GetAEAD` wraps every AEAD with key/nonce length checks (GCM, ChaCha20-Poly1305 and Deoxys-II panicked on header nonces); decompression goes through `decompress`, which checks reader errors and rejects unknown codecs; final padding everywhere goes through `stripFinalPadding`; ignored `GetXOF`/`GetDSA` errors are checked; `parseDetachedArmor` replaces the slicing that panicked on a missing or misplaced footer, and refuses a signature whose suite differs from the sender's profile; stego refuses carrier images over 64 Mpx before decoding; the stateless-send guard asks the registry instead of comparing two wrong suite names, and `StatelessSeal` itself refuses a stateful identity. Regression tests in `crash_test.go`, `TestAEADRejectsWrongLengths`.
18. Done 2026-12-07, from the 2026-12-06 review: the replay cache is checked first and written only after the signature verifies (`CheckMessage`/`RecordMessage`); envelopes are decompressed only after verification; envelopes and vaults must use the opener's own AEAD/XOF suites; vault v3 authenticates header and end (`streamAD`); unverified output is held in an encrypted spool (`internal/spool`), not plaintext in `os.TempDir()`; `LockRAMToVault` is atomic; CLI output never overwrites a file (`createOutputFile`). Still open: an authenticated sender (or a vault's owner) can still send a decompression bomb, as there is no size limit; (key format v2 signs the AEAD preferences in the direct-key self-signature, so this is closed).
19. Done 2026-12-07: OpenPGP engine (`internal/openpgp-pqc`) audit. The engine refuses any key that is not purely RFC 9980 (`RequirePostQuantum`, owner's decision); decryption streams into the encrypted spool and releases nothing until the signature verifies, with a decompressed-size limit (`MaxMessageSize`, 8 GiB); cleartext verification refuses text around the signed block and returns the signed text, which the CLI prints; detached signing and verification stream. CLI: pasted cleartext keeps blank lines (`readArmoredBlock`), key folders are never overwritten and names cannot leave the current directory (`keyDirName`), file errors are reported, an empty passphrase needs `UNPROTECTED`, and passphrases are read without echo in every engine (`readSecret`, `golang.org/x/term`). Still open: the next steps of the engines 1/2 plan.
20. Done 2026-12-08: step 2 of the engines 1/2 plan, algorithm and suite IDs (owner's decisions: OpenPGP v6 style, composite IDs, numbered from scratch, two-octet public-key IDs, every suite stays Active). `internal/crypto/ids.go`/`ids_table.go` hold the public-key (KEM and signature, 207), AEAD (15), hash (11) and compression (3) registries with metadata (NIST category, standardization, library, stateful, status); `suites.go`/`suites_table.go` hold 239 suites (Core 1-119, OQS 120-239; the two duplicate menu entries merged) with profile names and `Warnings()`. IDs are frozen by `testdata/ids.golden` and `suites.golden`; add entries with `go test ./internal/crypto -run 'Frozen|SuiteWarnings' -update`. `Registry.CheckSuite` replaces `ValidateSuite` and refuses unregistered, wrong-kind and retired components; `GetKEM`/`GetDSA` refuse unknown hybrid curves (they fell back to X448/Ed448). The CLI menus are generated from the table (`cmd/messenger/suite-menu.go`). Found: three XMSS names (`XMSS-SHAKE256_20_512`, `XMSSMT-SHAKE256_40/8_512`, `XMSSMT-SHAKE256_60/12_512`) are go-xmssmt parameter sets outside RFC 8391 / SP 800-208 (marked non-standard). Key format v2 followed (item 24).
21. Done 2026-12-08: part B step 1, the app layer. The handler logic moved from `cmd/messenger` to `internal/app` (no prompts or prints), with the Core menu flows captured first in `cmd/messenger/flows_test.go`. Fixed on the way: generating an identity whose folder exists overwrote it (now `ErrIdentityExists`, files created with `O_EXCL`); identity names could contain path separators; detached and stateful signatures overwrote an existing signature file; the contacts list ignored the XOF error; the directory tarball reopened paths by name during the walk (now through `os.Root`); the detached hash menu said `[1-4]` for 5 choices. `identity.saveToDisk` ignored write errors: fixed with key format v2 (files written exclusively and fsynced, item 24).
22. Done 2026-12-08: part B step 2, the interactive UI. Menus are tables (`cmd/messenger/menu.go`, `ui.go`): an option that cannot run is listed as `[unavailable: reason]` (OQS off linux/amd64|arm64; every key-unpacking operation when `phantom.Check` fails). The Core and OQS menus share one list and the same numbers (1-17 since item 24; diagnostics 98 in OQS only). The suite browser opens with a group overview and filters with `/words`, `cat=N`, `clean`, `standard`, `stateful`/`stateless`; it also serves the identity suite choice. The key picker lists the `keys_*` identities, marks keys unfit for the operation, and still accepts a typed path. Fixed: the old OQS platform gate used `&&` and let every non-Linux amd64 build through. Still open: the OQS entry can only show as unavailable once liboqs is behind a build tag (item 1), since `internal/oqs` builds only on Linux today.
23. Done 2026-12-08: part B step 3, OpenPGP key management (owner's decisions: key updates replace the file atomically and keep a `.bak`; unsigned password messages open only after typing `UNSIGNED`; default lifetime 3 years; changing the expiry of an existing key deferred). `internal/openpgp-pqc/keys.go`: `GenerateKey(KeyOptions)` with lifetime and a revocation certificate, `Revoke`, `ApplyRevocation` (takes only key revocations that verify against the key's own primary key; reads certificates packet by packet, so PQPG, sq and GnuPG shapes work), `Certify`, `InspectKey`; `engine.go`: `Encrypt`/`Decrypt` with options (several recipients, encrypt-to-self, SKESK v6 password, several senders, `AllowUnsigned` only with a password and no sender keys). gopenpgp zeroes the password slice when a handle is cleared, so the engine passes a copy. CLI: OpenPGP menu 1-11, key picker over `*_openpgp_keys/`. Still open: changing the expiry of an existing key (go-crypto has no API and its `ReSign` reuses the v6 signature salt; needs new self-signatures with fresh salts, tested against sq).
24. Done 2026-12-09: key format v2 for the Core/OQS engines (owner's decisions: clean break, see rule 9; RFC 9580 framing with PQPG's own version 0x50 and 2-octet algorithm IDs, armor `PQPG PUBLIC KEY BLOCK`; fingerprint over the primary key only; OpenPGP hard/soft revocation). `internal/pqkey`: packets, v6-style self-signatures (32-octet salt, SHA3-512, label), strict parser, `Verify`, expiry, revocation, certificates, `Merge`. `internal/identity`: profiles are views of verified keys; generation writes `revocation.asc` (hard, not applied) and fsyncs every file; `Sign` is the one signing path for keys on disk (refuses revoked/expired keys, reserve-then-sign for LMS/XMSS, also when revoking); the address book merges revocations on re-import and refuses a different key under the same fingerprint (`ErrContactConflict`). `internal/packet/keystate.go`: sealing refuses revoked/expired keys; opening checks the sender's key at the signed time. Removed on the owner's request: the shared vault, every pre-v2 decode path and fixture, BIKE/eFrodoKEM (retired). CLI: lifetime at generation, inspect (3), revoke (6), apply a revocation certificate (7); the menus are renumbered 1-17. Still open: the generic combiner binding the IDs, envelope/vault v4 and key protection v2.
25. Done 2026-12-09: signature v3 (owner's decisions: OpenPGP style only, old detached formats refused rather than kept, fixed SHA3-512). `internal/pqkey/document.go`: a detached signature is one signature packet of type 0x00 (version 0x50, salt, creation time and issuer fingerprint as hashed subpackets), digest SHA3-512(salt || file || trailer) as in RFC 9580 section 5.2.4, signed as `"PQPG-Document-Signature-v3\0" || digest`; armor `PQPG SIGNATURE`. Verification checks issuer, algorithm, creation time (not before the key, at most `MaxClockSkew` = 10 min ahead), the value, then the key's state at the signed time (`checkSignedAt`), so expiry and soft revocations now hold. `packet.SignDetached`/`SignStatefulDetached`/`VerifyDetached` replace the JSON formats (`ErrOldSignatureFormat`); the CLI no longer asks for a hash and shows who signed and when.

# PQPG (Post-Quantum Privacy Guard)

PQPG is a command-line tool for hybrid post-quantum file encryption and signatures. It encrypts and signs files for other people, locks files for yourself, makes detached signatures (including LMS/XMSS for software releases), and reads and writes standard post-quantum OpenPGP. It runs as an interactive menu or as single commands for scripts.

PQPG has not been independently audited. It has no forward secrecy: whoever obtains a private key and its passphrase later can open the files encrypted to it.

---

## Features

* **Hybrid algorithms:** the default identity combines ML-KEM-1024 with X25519 and ML-DSA-87 with Ed25519, so it stays secure as long as either half does. 230 [suites](#algorithm-and-suite-ids) are available; many use algorithms that are not standardized, and PQPG marks them.
* **Three engines:** the default one uses Cloudflare's CIRCL and Katzenpost's `hpqc`; a second uses Open Quantum Safe's `liboqs` for experimental algorithms; the third is OpenPGP through ProtonMail's `gopenpgp`.
* **Encrypted and signed files:** OpenPGP-style messages (format v4) with the signature inside the encryption, for one or several recipients. Nothing is released until the whole message and its signature verify, and a replayed message is refused.
* **Personal vaults:** files encrypted to your own identity.
* **Detached signatures:** stateless (`.pqc_sig`) and stateful LMS/XMSS (`.lms_sig`, `.xmss_sig`; RFC 8554, RFC 8391, NIST SP 800-208). LMS/XMSS state is written to disk before a signature is released.
* **OpenPGP:** v6 (RFC 9580) with the post-quantum algorithms of RFC 9980: ML-DSA-65+Ed25519 with ML-KEM-768+X25519, or ML-DSA-87+Ed448 with ML-KEM-1024+X448. Only post-quantum keys are accepted.
* **Steganography:** hides an (already encrypted) file in an image or audio file. It resists casual inspection, not statistical analysis.
* **Private keys at rest:** protected with Argon2id (3 passes, 256 MiB) and AEAD, bound to the public key. While in use, files are unpacked to a RAM workspace (tmpfs) that is overwritten afterwards, and key buffers are wiped where possible. This is best effort: Go may copy memory, tmpfs may be swapped out, and a killed (`SIGKILL`) process cleans up nothing.

---

## File Format Versions

| Format | Version |
| --- | --- |
| Encrypted message (`stateless_*.asc`) | v4: OpenPGP-style packets (RFC 9580 section 10.3), armored as `PQPG MESSAGE`. One PKESK-style packet per recipient (the KEM key-encryption key comes from the [generic combiner](#key-encapsulation-combiner), the 32-octet session key is AES key-wrapped), then one encrypted-data packet in the layout of RFC 9580's SEIPD v2 (random 32-octet salt, HKDF-SHA3-512, 64 KiB chunks, a final tag over the total length). Inside: a one-pass signature, the literal data (compressed or not) and a signature v3 that names every intended recipient |
| Personal vault (`.pq_vault`) | v4: a vault key packet (the session key wrapped under a key derived from your identity's KEM private key) and the same encrypted-data packet, armored as `PQPG MESSAGE` |
| Detached signature (`.pqc_sig`, `.lms_sig`, `.xmss_sig`) | v3: one OpenPGP-style document signature packet (RFC 9580 sections 5.2.1.1 and 5.2.4), armored as `PQPG SIGNATURE`. SHA3-512 covers a random 32-octet salt, the file, and the signed creation time and signer fingerprint; the key signs a labelled digest, so a document signature never passes for a key signature. Stateless and LMS/XMSS keys use the same format |
| Identity private key (`private_key.asc`) | key protection v2: the primary key's and the subkey's secret-key packets (RFC 9580 section 5.5.3) with AEAD protection and an Argon2id S2K (3 passes, 256 MiB, 4 lanes), armored as `PQPG PRIVATE KEY BLOCK`. The AEAD key comes from HKDF-SHA3-512 over the Argon2 output, and the associated data is the public key packet, so a private key cannot be moved under another public key. Private keys from before v2 (JSON) are refused: generate a new identity |
| Identity public key (`public_key.asc`) | key format v2: OpenPGP v6-style packets (RFC 9580 framing) with PQPG's own version and algorithm IDs, armored as `PQPG PUBLIC KEY BLOCK`; see [Identity keys](#identity-keys-expiry-and-revocation) |

PQPG opens only these versions. Envelopes and vaults from before message format v4 (the JSON line formats, v1 to v3) are refused, as are detached signatures from before v3 (JSON, with an unsigned timestamp and hash choice); decrypt old files with a PQPG build from before the change if you still need them.

**Tink AEADs in the encrypted data:** Tink always chooses its own random nonce (IV) and puts it in front of its output; callers cannot pass one. With a Tink AEAD each chunk is Tink's output (random nonce or IV, ciphertext, tag), and the nonce PQPG derives for the chunk, which carries the chunk index, is put in front of the associated data, so chunks cannot be moved, dropped or repeated. Tink-AES-256-SIV is deterministic and needs no random nonce: the derived nonce in the associated data makes each chunk's input unique.

When opening, PQPG holds decrypted data in a temporary file encrypted under a random key that exists only in memory, and writes the output only after everything has been verified. A message is decompressed before its signature can be checked (it sits after the data, as in OpenPGP), into that temporary file and up to a limit of 8 GiB; its message ID (the encrypted-data salt) is checked against the replay cache before anything is decrypted and enters it only after the signature verifies. Output files never overwrite an existing file: PQPG picks `name (1)`, `name (2)`, and so on.

The Double Ratchet messaging mode has been removed.

---

### Key encapsulation combiner

Every KEM, hybrid or not, goes through one combiner before its secret is used (`crypto.CombineKEM`):

```
KEK = SHA3-256("PQPG-KEM-Combiner-v1\0" || algorithm ID (2 octets)
               || len(ss) || ss || len(ct) || ct || len(pk) || pk)
```

with 4-octet lengths. It binds the shared secret to the whole ciphertext, the recipient's whole public key and the algorithm, which matters for KEMs that do not bind their ciphertext or key themselves (NTRU, HQC and others). For a hybrid KEM, `ss` is already SHA3-512 over both shared secrets and both ciphertexts, so the key depends on every part of the composite. The KEK wraps the message's session key with AES key wrap (RFC 3394), as OpenPGP does.

## Supported Cryptographic Suite

| Category | Supported Algorithms |
| --- | --- |
| **KEM (Key Encapsulation)** | `ML-KEM-768/1024`, `FrodoKEM-640/976/1344` (salted; `eFrodoKEM` retired), `HQC-128/192/256` (hpqc), `HQC-1/3/5` (liboqs, HQC v5.1), `mceliece348864` -> `mceliece8192128f`, `sntrup761`, `NTRU-HPS/HRSS`. `BIKE` is retired (liboqs claims only IND-CPA), and so is pre-standard `Kyber` (replaced by ML-KEM) |
| **DSA (Stateless Signatures)** | `ML-DSA-65/87`, `SLH-DSA` (Pure & Pre-hashed), `Falcon-padded-512/1024`, `CROSS`, and the NIST round 3 versions of `MAYO`, `OV` (UOV), `SNOVA` and `MQOM3`; their round 2 versions are retired. Pre-standard `Dilithium` is retired (replaced by ML-DSA) |
| **Stateful DSA (SP 800-208)** | `LMS_H5` -> `LMS_H25` (`lms-go`), `XMSS`, `XMSSMT` (`go-xmssmt`; the `SHAKE256` sets with n = 64 are go-xmssmt parameter sets outside RFC 8391 and SP 800-208) |
| **Dynamic Combiner Hybrids** | Engine dynamically pairs any lattice, code-based, hash-based, or multivariate algorithm with `X25519`, `X448`, `Ed25519`, or `Ed448` via SHA3-512 blenders; for custom suites also ML-KEM/ML-DSA with the NIST P-curves (ECDH and ECDSA P-256/P-384/P-521) |
| **AEAD (Symmetric Ciphers)** | `AES-256-GCM`, `ChaCha20-Poly1305`, `XAES-256-GCM`, `XChaCha20-Poly1305`, `Deoxys-II-256-128`, `Ascon-128/128a/80pq`, `Threefish-256/512/1024-EtM`, `Camellia-256-EtM`, `Serpent-256-EtM`, and from Google Tink `Tink-AES-256-GCM-SIV`, `Tink-AES-256-CTR-HMAC-SHA256` (AES-256, HMAC-SHA-256 with a 256-bit key and tag) and `Tink-AES-256-SIV` (deterministic). `AES-256-GCM-SIV` (PQPG's own code) and `AES-256-SIV-CMAC` (`siv-go`, unmaintained) are retired |
| **XOF / Hashing** | `SHAKE128/256`, `SHA3-256/384/512`, `SHA-512`, `KangarooTwelve`, `Skein-256/512/1024`, `BLAKE3-512` |

### Algorithm and Suite IDs

The Core and OQS engines number every algorithm and suite, following the OpenPGP v6 registries (RFC 9580 section 9). The tables are in `internal/crypto/ids_table.go` and `internal/crypto/suites_table.go`.

| Registry | ID size | Entries |
| --- | --- | --- |
| Public-key algorithms: KEMs and signature schemes share one numbering, and each composite (such as `Hybrid-ML-KEM-768+X25519`) has its own ID, as in RFC 9980 | 2 octets | 240, of which 55 are retired (BIKE, eFrodoKEM, Kyber, Dilithium, and the HQC, MAYO, UOV, SNOVA and MQOM2 versions of liboqs 0.16.0) |
| AEAD: one ID per complete construction | 1 octet | 18, of which 2 are retired (AES-256-GCM-SIV, AES-256-SIV-CMAC) |
| Hash / XOF | 1 octet | 11 |
| Compression | 1 octet | 3 |

* These are PQPG numbers, not IANA OpenPGP numbers. PQPG's hybrid combiners differ from RFC 9980's, so reusing its numbers would suggest an interoperability that does not exist. The OpenPGP engine uses the real OpenPGP IDs.
* ID 0 is invalid in every registry. `0xFF00`-`0xFFFF` (public-key) and `100`-`110` (one-octet registries) are reserved for experiments and never assigned. An ID is never reused or renumbered, even when its algorithm is retired: `internal/crypto/testdata/ids.golden` and `suites.golden` freeze every entry, and the tests fail if one changes or disappears.
* Each public-key entry records the NIST security category of its post-quantum part, how far it is standardized (standard, selected by NIST, candidate, pre-standard, non-standard) with a reference, the library it comes from, whether it is stateful, and its status: active, deprecated, or retired (refused; its ID is never reused).
* A **suite** is a template for a new identity: a signature scheme for the primary key, a KEM for the encryption key, and the AEAD and hash the identity uses. Suites 1-119 belong to the Core engine and 120-239 to the OQS engine; 240-261, added in December 2026, belong to either, and 262-326 to the OQS engine; 327-344 are the recommended list's (115 Core and 115 OQS suites in all). The 114 missing numbers were suites with Kyber or Dilithium, AES-256-GCM-SIV or AES-256-SIV-CMAC, or an algorithm that liboqs 0.17.0 changed or dropped, removed in December 2026; they are not reused. Suites 240-257 replace the GCM-SIV and SIV-CMAC ones with the Tink AEADs, component for component, 258-261 use Tink-AES-256-CTR-HMAC-SHA256, and 262-326 replace the suites of the older HQC, MAYO, UOV, SNOVA and MQOM. Each also has a profile name built from its components, such as `hybrid-ml-kem-768-x448_hybrid-ml-dsa-65-ed448_aes-256-gcm_shake256`. The old menus offered two identical entries twice (Core 27 and 29, OQS 28 and 37); each pair is now one suite.
* **Recommended suites:** the menus show 20 suites first (`internal/crypto/recommended.go`), from NIST category 1 to 5. Together they use every family of KEM, signature, cipher and hash, and none has a warning; six are OQS suites, five of them with signatures NIST is still evaluating.
* As in OpenPGP, keys and files never store a suite ID, only their component algorithms' IDs.
* The identity menus mark with `!` the 76 suites that fall short of a rule PQPG takes from OpenPGP: the hash must be as strong as the signature's NIST category needs (70 suites, mostly 128-bit BLAKE3 or KangarooTwelve with category-5 signatures), the AEAD as strong as the KEM's category (5), and non-standard components (5) are flagged. A suite can have several warnings. These suites remain available; choosing one shows its warnings. The full list is `internal/crypto/testdata/suite-warnings.txt`.
* Adding an algorithm or a suite needs the project owner's approval. Append it with the next free ID, then run `go test ./internal/crypto -run 'Frozen|SuiteWarnings' -update` and commit the updated golden files.

---

## Architecture Layout

`cmd/messenger` prompts and prints, `internal/app` holds the operations, `internal/packet` and `internal/pqkey` the formats, and `internal/crypto` the algorithms.

```text
pqpg/
├── cmd/
│   └── messenger/
│       ├── main.go               # Top-level Subsystem Routing (Core, OQS, OpenPGP); arguments run cli.go
│       ├── cli.go, cli_more.go   # Command-line mode for scripts: pqpg encrypt, decrypt, sign, verify, pgp-*, ...
│       ├── signals.go            # Cleanup on SIGINT, SIGTERM and SIGHUP
│       ├── openpgp-handlers.go   # CLI orchestration for the isolated OpenPGP v6 compartment
│       ├── identity-handlers.go  # Identity generation for the Core and OQS engines
│       ├── menu.go, ui.go        # Menus as tables; unavailable options show the reason
│       ├── suite-menu.go         # Suite browser and chooser: recommended suites, filters, saved suites
│       ├── suite-builder.go      # Builds a suite step by step and tests it
│       ├── key-picker.go         # Picks local identities, marking keys unfit for the operation
│       ├── oqs-handlers.go       # liboqs diagnostics and the OQS identity entry point
│       └── *-handlers.go         # Prompts and output only; the work is done in internal/app
├── internal/
│   ├── app/                      # Operations behind the menus (no prompts): sessions, send/receive, vaults,
│   │                             # signatures, identities, stego, OpenPGP; never overwrites an existing file
│   ├── crypto/
│   │   ├── registry.go           # Dynamic Namespace Router (Hpqc-, Oqs-, Hybrid-), CheckSuite
│   │   ├── ids.go, ids_table.go  # Algorithm registries (public-key, AEAD, hash, compression)
│   │   ├── suites.go, suites_table.go # Suite table, profile names, v6-style warnings
│   │   ├── hybrid-kem.go         # PQPG SHA3-512 KEM Cryptographic Combiner
│   │   ├── hybrid-dsa.go         # PQPG Independent Proof DSA Combiner
│   │   ├── tink-adapters.go      # Google Tink AEADs (AES-GCM-SIV, AES-CTR-HMAC, AES-SIV)
│   │   ├── hpqc-adapter.go       # Abstract Interface Adapter for Katzenpost HPQC
│   │   └── oqs-adapters.go       # C-FFI adapter for liboqs (copies keys across the CGO boundary)
│   ├── aesgcmsiv-noasm/          # RFC 8452 AES-GCM-SIV in pure Go: no longer used for encryption; tests check Tink's against it
│   ├── falcon/                   # Thin wrapper over github.com/algorand/falcon
│   ├── oqs/                      # Open Quantum Safe C-FFI bindings (links liboqs/oqs_static_env)
│   ├── openpgp-pqc/              # OpenPGP engine: RFC 9580 + RFC 9980 via ProtonMail/gopenpgp v3 (testdata: RFC 9980 vectors)
│   ├── bigtest/                  # Helpers of the large-file tests
│   ├── spool/                    # Encrypted temporary buffer for unverified output
│   ├── pqkey/                    # Key format v2 (packets, self-signatures, fingerprint, expiry, revocation),
│   │                             # signature v3, message format v4 (PKESK, encrypted data, vault key packets), key protection v2
│   ├── identity/
│   │   ├── keyring.go            # Identities: generation, profiles (verified keys), disk I/O
│   │   ├── sign.go               # The one signing path for keys on disk: expiry/revocation check, reserve-then-sign
│   │   ├── rollback.go           # Anti-rollback canary for LMS/XMSS counters (two copies, fsynced)
│   │   └── session.go            # AES-GCM encrypted BoltDB: address book and anti-replay cache
│   ├── phantom/                  # Unpacks an identity into a RAM workspace for one operation
│   ├── ramdir/                   # RAM workspaces on tmpfs (refuses to run without it)
│   └── packet/
│       ├── message.go            # Encrypted, signed messages and personal vaults (seal/open, replay cache, spool)
├── Makefile                      # Build and local checks (`make` lists them)
├── liboqs/                       # liboqs 0.17.0 source tree
│   └── oqs_static_env/           # Prebuilt static liboqs.a (linux/amd64) + headers
├── go.mod                        # All third-party Go libraries (hpqc, lms-go, go-xmssmt, deoxysii, ...)
└── go.sum

```

---

## Installation & Build Guide

### Prerequisites

* **Go 1.27.4 or newer** (the minimum in `go.mod`).
* A **C compiler** (`gcc` or `clang`), because CGO is required.
* **OpenSSL development files** (`libcrypto.so`): `libssl-dev` on Debian/Ubuntu, `openssl-devel` on Fedora, `openssl` on Arch. One dependency (Katzenpost's SPHINCS+ binding) passes `-lcrypto` to the linker, so the build fails without it; the finished binary does not use libcrypto (check with `ldd`).
* **CMake** and **Ninja**, only if you rebuild `liboqs` (Phase 1).
* **Linux with a tmpfs directory** to run PQPG: identity operations use a RAM workspace and refuse to fall back to a disk directory. It is made in your runtime directory (`$XDG_RUNTIME_DIR`, if it is on tmpfs and only you can enter it), or else in `/dev/shm`. A workspace left by a killed process is removed the next time PQPG makes one in the same place, or at the latest when the computer restarts.
* **Temporary disk space:** decrypted data waits for its signature check in a nameless temporary file, encrypted under a key that PQPG never writes out. It is in `/var/tmp` (up to 8 GiB), because `/tmp` is often in RAM; set `TMPDIR` to choose another directory.
* Network access once, for `go mod download`. All Go dependencies are pinned in `go.mod` and verified against `go.sum`.

### Phase 1 (optional): Rebuild the static `liboqs` archive

The repository already ships the liboqs 0.17.0 source in `liboqs/` and a prebuilt **linux/amd64** static archive in `liboqs/oqs_static_env/` (`lib/liboqs.a` and `include/oqs/`). The Go bindings in `internal/oqs` link that archive through repo-relative `${SRCDIR}` paths, so there is nothing to configure. On amd64 you can skip straight to Phase 2.

Rebuild only to update liboqs, change its options, or target arm64. The archive is static (`.a`) with OpenSSL disabled, so the final binary has no `liboqs.so` or OpenSSL runtime dependency. Classic McEliece, which liboqs now leaves out by default and will remove in 0.18.0, is turned on because suites use it; FAEST, QR-UOV, SDitH and SQIsign, which no suite uses, are left out.

```bash
cd pqpg/liboqs
# Clear old build output and the old install, so no stale headers remain
rm -rf build oqs_static_env && mkdir build && cd build

# AMD64: static archive WITHOUT OpenSSL, stateful LMS/XMSS signing enabled
cmake -G Ninja \
  -DCMAKE_INSTALL_PREFIX=$(pwd)/../oqs_static_env \
  -DBUILD_SHARED_LIBS=OFF \
  -DOQS_USE_OPENSSL=OFF \
  -DOQS_BUILD_ONLY_LIB=ON \
  -DOQS_ENABLE_SIG_STFL_LMS=ON \
  -DOQS_ENABLE_SIG_STFL_XMSS=ON \
  -DOQS_HAZARDOUS_EXPERIMENTAL_ENABLE_SIG_STFL_KEY_SIG_GEN=ON \
  -DOQS_ENABLE_KEM_CLASSIC_MCELIECE=ON \
  -DOQS_ENABLE_SIG_FAEST=OFF \
  -DOQS_ENABLE_SIG_QRUOV=OFF \
  -DOQS_ENABLE_SIG_SDITH=OFF \
  -DOQS_ENABLE_SIG_SQISIGN=OFF \
  ..

# ARM64 (cross-compile): use this configure step instead of the one above
# cmake -G Ninja \
#   -DCMAKE_INSTALL_PREFIX=$(pwd)/../oqs_static_env \
#   -DBUILD_SHARED_LIBS=OFF \
#   -DOQS_USE_OPENSSL=OFF \
#   -DOQS_BUILD_ONLY_LIB=ON \
#   -DOQS_ENABLE_SIG_STFL_LMS=ON \
#   -DOQS_ENABLE_SIG_STFL_XMSS=ON \
#   -DOQS_HAZARDOUS_EXPERIMENTAL_ENABLE_SIG_STFL_KEY_SIG_GEN=ON \
#   -DOQS_ENABLE_KEM_CLASSIC_MCELIECE=ON \
#   -DOQS_ENABLE_SIG_FAEST=OFF \
#   -DOQS_ENABLE_SIG_QRUOV=OFF \
#   -DOQS_ENABLE_SIG_SDITH=OFF \
#   -DOQS_ENABLE_SIG_SQISIGN=OFF \
#   -DCMAKE_TOOLCHAIN_FILE=../.CMake/toolchain_arm64.cmake \
#   ..

# Compile and install the archive and headers into liboqs/oqs_static_env
ninja
ninja install
cd ../..
```

> **Note:** `ninja install` overwrites `liboqs/oqs_static_env/`. An arm64 build replaces the committed amd64 archive, so do not commit it. To go back to amd64, run `git checkout -- liboqs/oqs_static_env`.

### Phase 2: Build the PQPG Executable

```bash
cd pqpg

# Fetch the pinned Go dependencies once (verified against go.sum)
go mod download

# AMD64
CGO_ENABLED=1 \
GOOS=linux \
GOARCH=amd64 \
go build -trimpath -o pqpg-linux-amd64 ./cmd/messenger

# Without liboqs (no OQS engine; no liboqs archive needed)
CGO_ENABLED=1 go build -trimpath -tags nooqs -o pqpg-linux-nooqs ./cmd/messenger

# ARM64 by hand (needs the arm64 liboqs archive from Phase 1 and a cross compiler;
# `make build-arm64` does both without replacing the amd64 archive)
CGO_ENABLED=1 \
CC=aarch64-linux-gnu-gcc \
GOOS=linux \
GOARCH=arm64 \
go build -trimpath -o pqpg-linux-arm64 ./cmd/messenger
```

Run it with `./pqpg-linux-amd64`, or install it as `pqpg`:

```bash
install -Dm755 pqpg-linux-amd64 ~/.local/bin/pqpg
```

### Building and testing with make

`make` lists every target. The main ones:

```bash
make build          # build pqpg-linux-amd64
make build-arm64    # build pqpg-linux-arm64 (all engines; needs aarch64-linux-gnu-gcc, CMake, Ninja)
make build-all      # both
make test           # quick tests
make check          # gofmt, vet, staticcheck and the race detector
make fuzz           # fuzz every parser, 15 s each
make test-suites    # random suites that use every algorithm once
make test-big       # 1 GiB files through every engine and the command line
```

`make build-arm64` builds the arm64 liboqs once into `.build/arm64/` and builds PQPG in a temporary copy of the sources, so the committed amd64 archive in `liboqs/oqs_static_env/` is never replaced and no Phase 1 rebuild is needed. The tests run on amd64; the arm64 binary is built but not tested by the project.

`make test-big` writes to `/var/tmp` and needs about 6 GiB free there: `BIG_TMP=/path` uses another disk, and `BIG_MIB=100` a smaller file.

---

## 📖 Usage Manual

Launch the interactive engine by running `./pqpg` in your terminal. The first menu chooses an engine; each engine shows how many suites it offers and how many identities in the current directory use it:

* **1: CIRCL/HPQC engine:** the default engine.
* **2: Open Quantum Safe engine:** the same operations over `liboqs` (Linux). On other platforms the entry is marked unavailable, with the reason.
* **3: OpenPGP engine:** standard OpenPGP v6 with RFC 9980 post-quantum keys (see *OpenPGP engine* below).
* **4: Browse suites** of both native engines or build your own, and **5: the cryptographic encyclopedia**.

After each action PQPG waits: Enter goes back to the menu and `q` quits PQPG. With piped input it does not wait. When you generate a Core or OQS identity at a terminal, a mistake (an e-mail address, lifetime or passphrase that does not fit) is asked again; Enter cancels.

Menus are built from tables: an option that cannot run here is still listed, marked `[unavailable: reason]` (for example, every operation that unpacks a private key needs a tmpfs directory). An operation has the same number in the Core and OQS menus: 1 generate an identity, 2 list identities, 3 inspect a public key, 4 change your identity's expiry, 5 browse the engine's suites, 6 import a contact, 7 revoke your identity, 8 apply a revocation certificate, 9/10 send/receive, 11/12 personal vault, 13/14 detached signatures, 15/16 stateful signatures, 17/18 steganography, 98 liboqs diagnostics (OQS only).

**Picking keys:** whenever an operation needs your key or a signer's key, PQPG lists the identities in the `keys_*` folders of the current directory; type a number, or a path to a key folder elsewhere. Keys that cannot do the operation are marked with the reason (a LMS/XMSS key cannot send files, a stateless key cannot make stateful signatures, a revoked or expired key signs and encrypts nothing new). A revoked or expired key can still be picked to decrypt, to unlock a vault, or to verify a signature it made.

**Browsing suites:** the suite browser (engine option 5, main option 4, and the suite choice when generating an identity) opens with the 20 recommended suites (or the engine's share of them) and the suites you saved. Type a number to choose, `b` to build your own, `all` for every suite, or `/` followed by words to search all suites; all the words must match:

* `/ml-kem-1024 sha3`: words match the KEM, signature, AEAD and hash names, the group and the profile name.
* `/cat=5`: the NIST category of the suite's weaker half (KEM or signature).
* `/clean`: suites without warnings; `/standard`: KEM and signature are final standards.
* `/stateful`, `/stateless`; `/` alone clears the filter, `?` shows the help.

Type a suite ID or profile name to see its components, NIST categories, standardization and warnings (or, when generating an identity, to use it). PQPG tests a suite before using it (see below).

**Building your own suite** (`b` in the suite browser): PQPG asks for a KEM, a signature scheme, a cipher and a hash, one at a time, with a suggestion for each (Enter takes it, `b` goes back, `q` cancels). A cipher or hash too weak for the earlier choices is marked, and a suite with warnings needs a `y`. PQPG then tests the suite with throwaway keys: the KEM must agree on a key, the signature must verify, and changed data must be refused. This shows that the parts work, not that the algorithms are secure; tall LMS/XMSS trees are left out because they take too long. The builder also offers ML-KEM and ML-DSA paired with a NIST P-curve, as in the IETF composite drafts, for custom suites only: ML-KEM-768+ECDH-P-256, ML-KEM-1024+ECDH-P-384, ML-DSA-44+ECDSA-P-256, ML-DSA-65+ECDSA-P-256, ML-DSA-65+ECDSA-P-384, ML-DSA-87+ECDSA-P-384 and ML-DSA-87+ECDSA-P-521 (ECDSA with SHA-256, SHA-384 or SHA-512, from Go's standard library). They are in no suite of the table, and PQPG 2.3.0 and older refuse keys that use them. You can save the suite under a name, kept in `~/.config/pqpg/suites.json`, and use it again as `my:<name>`, also with `gen-key --suite my:<name>`; `forget my:<name>` deletes it. Keys store their algorithms, so nothing else changes: your contacts need only a PQPG build that has them (a suite with liboqs algorithms needs liboqs).

### OpenPGP engine

Option 3 reads and writes standard OpenPGP v6 files (RFC 9580) with RFC 9980 post-quantum keys. Wherever a key is needed, PQPG lists the `*_openpgp_keys/` folders in the current directory with their expiry and revocation status; type a number, several numbers for several recipients (`1 3`), or a path to a key file or folder. Keys that cannot be used for the operation (expired, revoked, no private key) are marked with the reason. The menu: 1-6 keys, 7-8 messages, 9-12 signatures.

* **Generate (1):** ML-DSA-65+Ed25519 with an ML-KEM-768+X25519 subkey, or ML-DSA-87+Ed448 with ML-KEM-1024+X448, with a lifetime (default 3 years; `1y`, `18m`, `90d`, or `0` for never). The folder `<name>_openpgp_keys/` gets `public_key.asc`, `private_key.asc` (protected with Argon2 and AES-256-GCM) and `revocation.asc`, a revocation certificate as GnuPG makes one: keep a copy somewhere safe and separate, since it revokes the key even if the private key or passphrase is lost, and anyone holding it can revoke the key. PQPG never overwrites an existing key folder. Leaving the passphrase empty stores the private key unencrypted and must be confirmed by typing `UNPROTECTED`.
* **Inspect (2):** fingerprint, algorithms, creation and expiry, revocations with their reason, and each user ID with the certifications on it. A certification is shown as verified only if its issuer is one of the local key folders and the signature checks out.
* **Certify (3):** sign someone's user IDs with your key, after confirming their fingerprint with them. A key cannot certify itself, and only public key files can be certified.
* **Change the expiry (4):** your key stays valid for a new lifetime counted from now (`2y`, `90d`, `0` for never), also after it has expired; a revoked key stays revoked. PQPG adds new self-signatures, each with a fresh salt as RFC 9580 requires for v6, that repeat the key's flags and preferences; subkeys with their own expiry (as `sq` makes them) get new bindings too. The private key's secret parts are kept unchanged, under the same passphrase. Publish the updated public key so others see the new date.
* **Revoke (5) and apply a revocation (6):** revoke your key with a reason (compromised, superseded, retired, none) and a short text, confirmed by typing `REVOKE`; or apply a revocation certificate to a key (your stored `revocation.asc`, or one a contact sent you). Only revocations made by the key itself are accepted. Certificates from PQPG, `sq key revoke`, `sq key generate --rev-cert` and GnuPG (a lone signature) all work. A revoked key is refused for encrypting, signing and verifying.
* **Key updates:** certifying, revoking and changing the expiry replace the key file atomically (temporary file, fsync, rename) and keep the previous version as `<file>.<UTC time>.bak`.
* **Encrypt & sign (7):** to several recipients and, optionally, to a password (Argon2, AES-256-GCM): anyone with the password can decrypt. "Encrypt to yourself" is on by default. Messages to keys are always signed; a password-only message may be left unsigned. Output is armored and not compressed (RFC 9580 advises against compression).
* **Decrypt & verify (8):** with your key or a password, against one or more sender keys. Decryption holds the plaintext in an encrypted temporary file until the whole message is read and its signature verifies, so nothing is written for a forged, unsigned or damaged message. An unsigned password message (as `sq encrypt --with-password` or `gpg -c` make) opens only after you type `UNSIGNED`: the password then proves only that the sender knew it. Compressed messages from other software are accepted up to 8 GiB decompressed.
* **AES-256 only:** keys PQPG generates or re-signs list only AES-256 in their preferences (go-crypto would also list AES-128, which RFC 9580 makes mandatory to implement). PQPG encrypts only with AES-256 in AEAD mode, refuses a recipient whose key accepts no AES-256 AEAD suite, and refuses to decrypt a message encrypted with AES-128; ask its sender to use AES-256 (`sq` and current GnuPG do by default).
* **Post-quantum only:** every key used must consist only of RFC 9980 algorithms (ML-DSA/SLH-DSA signing key, ML-KEM encryption subkeys). Classical keys (RSA, Ed25519/X25519 primary keys, or a classical subkey) are refused.
* **Cleartext signatures (9, 10):** when verifying, paste the whole block from `-----BEGIN PGP SIGNED MESSAGE-----` to `-----END PGP SIGNATURE-----`. PQPG prints the text that was actually signed; text before or after the block is refused.
* **Detached signatures (11, 12):** `file.sig` next to the file; files are streamed, not loaded into memory.
* When verifying, PQPG shows the sender key's fingerprint. Compare it with one you obtained from the sender in person or over another channel.
* **Interoperability** is tested against Sequoia `sq` 1.4 when it is installed: each side decrypts the other's key and password messages and reads the other's revocations and certifications; `sq` sees the expiry PQPG sets, on PQPG's keys and on `sq`'s own.

Passphrases are not shown on screen while you type them (all engines).

### Command-line mode

With arguments, PQPG runs one command and exits, like `gpg` or `sq`, so it can be used in scripts. Commands without a prefix use PQPG identities (`keys_<name>` folders, Core and OQS engines); `pgp-` commands use OpenPGP keys (`<name>_openpgp_keys` folders). `pqpg help` lists the commands; `pqpg <command> -h` shows one; `pqpg version` prints the release (2.4.0).

```bash
pqpg gen-key --name Alice --email alice@example.org   # default suite 2: ML-KEM-1024+X25519, ML-DSA-87+Ed25519
pqpg export -k Alice > alice.asc                      # give this to your contacts
pqpg import -k Alice bob.asc                          # add Bob's key to Alice's address book
pqpg encrypt -k Alice -r Bob report.pdf               # writes report.pdf.asc, signed by Alice
pqpg decrypt -k Bob -o report.pdf report.pdf.asc      # verifies, then decrypts
tar cz project/ | pqpg encrypt -r bob@example.org > project.tgz.asc
pqpg sign -k Alice release.tar.gz                     # writes release.tar.gz.pqc_sig (.lms_sig/.xmss_sig for LMS/XMSS keys)
pqpg verify --signer alice.asc release.tar.gz.pqc_sig
pqpg vault-lock notes.txt && pqpg vault-unlock -o notes.txt notes.txt.pq_vault
pqpg list-keys; pqpg inspect bob.asc; pqpg contacts
pqpg set-expiry -k Alice --lifetime 2y               # valid for two more years (0: never)
pqpg change-passphrase -k Alice                      # asks for the old and the new passphrase
pqpg revoke -k Alice --reason retired --yes           # or: apply-revocation KEY CERTIFICATE
pqpg stego-hide report.pdf.asc photo.png              # writes photo_stego.png
pqpg stego-extract -o report.pdf.asc photo_stego.png

pqpg pgp-gen-key --name Alice --email alice@example.org
pqpg pgp-export -k Alice > alice-pgp.asc
pqpg pgp-encrypt -k Alice -r bob-pgp.asc report.pdf   # writes report.pdf.pgp
pqpg pgp-decrypt -k Bob --signer alice-pgp.asc -o report.pdf report.pdf.pgp
pqpg pgp-sign -k Alice file && pqpg pgp-verify --signer alice-pgp.asc file.sig
pqpg pgp-encrypt --unsigned --password-file pw.txt notes.txt   # password only
pqpg pgp-set-expiry -k Alice --lifetime 2y           # valid for two more years (0: never)
```

* **Keys:** `-k` takes a `keys_<name>` folder, its `private` folder, or the name; without `-k` the only identity in the current folder is used. A recipient (`-r`, repeatable) is a contact's fingerprint or its last 16 or more hex digits, its exact name, email address or whole user ID (upper and lower case are the same; part of a name is refused, as it could mean somebody else), or a public key file or folder. Contacts come first, so a file that happens to have a contact's name is not taken for it; write `./name` to mean the file. The sender can be a recipient too. For `pgp-` commands a key is a local name, a key folder or a key file.
* **Passphrases:** `--passphrase-fd N` or `--passphrase-file FILE` (the first line), otherwise a prompt on the terminal (`/dev/tty`, so data can come from a pipe). Surrounding space is ignored, as in the menu. With `--passphrase-fd 0` the first line of stdin is the passphrase and the rest is the data. Without a terminal and without either option, the command fails.
* **Input and output:** a missing file argument or `-` means stdin. `encrypt`, `sign` and `vault-lock` write next to the input file by default (stdout for stdin); `decrypt` and `vault-unlock` write to stdout unless `-o` is given. Output files are never overwritten, and a failed command leaves no output file. `decrypt` and `vault-unlock` write nothing unless the whole input authenticated and the signature verified; the signer and the signing time go to stderr. Folders are refused: make an archive first.
* **Exit status:** 0 on success, 1 when the operation failed (bad signature, wrong passphrase, replay, ...), 2 for a wrong command line.
* **Confirmations:** what the menu confirms by typing a word is an option here: `--yes` to revoke or to certify a key, `--unsigned` to open an unsigned password message, `--unprotected` to store an OpenPGP private key without a passphrase.
* **Several processes** may use one identity at once: changes to its address book and replay cache wait for each other. Two signatures with one LMS/XMSS key at the same time are refused instead.
* **Interruption:** SIGINT, SIGTERM and SIGHUP remove the RAM workspace and incomplete output files.
* For an LMS/XMSS key, `sign` reserves the one-time key before signing, as the menu does; `--accept-missing-canary` takes the place of typing `ACCEPT`.

### Application Workflows

The Core and OQS engines run the same workflows with the same file formats; they differ in the suites offered.

#### 1. Establish an Identity (PKI Setup)

Generate a cryptographic profile from a suite (see [Algorithm and Suite IDs](#algorithm-and-suite-ids)): pick a recommended one, search all of them, or build your own. The **Core Engine** offers suites built on CIRCL, hpqc, LMS/XMSS and Falcon, while the **OQS Engine** offers suites built on liboqs, including candidate algorithms like MAYO, OV, SNOVA, MQOM3, CROSS and HQC. Its identities with HQC, MAYO, SNOVA, MQOM2 or UOV (except `OV-Is`) made before the update to liboqs 0.17.0 are refused and must be generated again: these algorithms changed, and keys of the two versions do not work together. Files encrypted to such an identity open only with PQPG 2.0.0, so decrypt them before updating. After you choose, PQPG shows each component's NIST category, standardization status and any warnings. **Tall LMS/XMSS trees are slow:** the suite list marks 19 suites `[slow: ...]` with an estimate for an 8-core desktop, and PQPG warns again before generating (menu and `gen-key`). lms-go rebuilds the whole tree for every signature, so with LMS a signature takes as long as making the key, and an identity needs five (the key, three self-signatures, the revocation certificate): LMS_H15 about a minute to 5 minutes, LMS_H20 30 minutes to 3 hours, LMS_H25 15 hours to 4 days, with a signature costing a fifth of that. Single-tree XMSS of height 20 takes 30 minutes or more to create but signs quickly. LMS_H5/H10 and XMSS^MT are quick. PQPG prints nothing while it works. You also choose a lifetime (default 3 years; `1y`, `18m`, `90d`, or `0` for never). "List local identities" shows the suite, expiry and revocation status of each identity. PQPG refuses to generate an identity whose `keys_<name>` folder already exists. OQS identity profiles use salted FrodoKEM rather than eFrodoKEM, because an identity KEM key is long-lived and receives many ciphertexts.

#### Identity keys, expiry and revocation

`keys_<name>/` holds `public/public_key.asc` (share this), and in `private/` the encrypted `private_key.asc`, a copy of the public key, and `revocation.asc`. The public key follows OpenPGP's structure: a signing primary key, a direct-key self-signature (expiry and algorithm preferences), one user ID with its certification, and an encryption subkey with its binding signature. PQPG verifies every self-signature whenever it loads a key, and refuses the whole key if one fails. The fingerprint is SHA-256 over a label and the primary key alone, shown as 16 groups of 4 hex digits; compare it with its owner over another channel before importing a contact.

* **Expiry:** chosen when the identity is generated (default 3 years). A key whose lifetime has passed is refused for new messages, vaults and signatures. Signatures made before it expired still verify.
* **Change the expiry (option 4, `pqpg set-expiry`):** the identity stays valid for a new lifetime counted from now (`2y`, `90d`, `0` for never), also after it has expired; a revoked identity stays revoked. Your private key signs a new direct-key self-signature, which takes precedence over the older ones as in OpenPGP; an LMS/XMSS key spends one one-time index on it. Both copies of the public key are updated (the old ones kept as backups). Give the updated `public/public_key.asc` to your contacts: importing it again updates the expiry in their address book, and importing an older copy never undoes it.
* **Change the passphrase (option 19, `pqpg change-passphrase`):** encrypts your private key, and the anti-rollback records of an LMS/XMSS key, under a new passphrase. The key itself stays the same, so your contacts need nothing new. Older copies of the key folder (backups) still open with the old passphrase; if somebody may have copied your private key, revoke the identity instead. If a change is interrupted, run it again with the same passphrases.
* **Revocation (option 7):** revoke your identity with a reason and a short text, confirmed by typing `REVOKE`. As in OpenPGP, *superseded* and *retired* are soft: signatures made before the revocation stay valid. *Compromised* and *no reason given* are hard: every signature of the key becomes invalid, whenever it was made. Revoking a LMS/XMSS key uses one of its one-time indexes (reserve-then-sign). PQPG writes the revoked key to both copies of `public_key.asc`, keeping the old file as a `.bak`; give the updated public key to your contacts.
* **Revocation certificate (option 8):** `revocation.asc` is a hard revocation made when the identity was generated. Apply it to your identity folder if the private key or its passphrase is lost, or to a contact's key file when they send you theirs. Only revocations made by the key itself are accepted. Keep a copy somewhere safe and separate: anyone holding it can revoke your key.
* **Contacts:** importing a key that your address book already holds adds its new revocations and expiry changes and never drops one, so importing an older copy of a revoked key leaves it revoked. A different key with the same fingerprint is refused.
* **Address books of PQPG 2.0.0 and 2.1.0:** these releases encrypted `sessions.db` (address book and replay cache) under an all-zero key, so a copy of the key folder showed the contacts, and whoever could change the file could add one. PQPG now encrypts it again the first time you unlock the identity, keeping the contacts and the replay cache, and asks you to check their fingerprints. After that an unprotected `sessions.db` is refused. Older backups of the key folder still hold the unprotected file.
* Your own revoked or expired key still decrypts files sent to it and unlocks your vaults.
* Messages and detached signatures sign their creation time, and PQPG checks the signer's key at that time. A signature dated more than 10 minutes in the future, or before its key was created, is refused.

#### 2. Encrypted & Signed File Transfer (Options 9 and 10)

Encrypt a file or a whole folder (as a `.tar.gz` made while it is encrypted, so the unencrypted archive is never on disk, and without user or group names) for a contact from your address book, and sign it. PQPG verifies each contact's key whenever it imports or loads one. Compare a contact's fingerprint with them over another channel before importing it. Each file is a one-shot message (format v4): a fresh session key is encapsulated to the recipient's KEM subkey, and the message uses the recipient's preferred AEAD (AES-256-GCM, which every key implicitly accepts, when several recipients share no preference). The signature is inside the encryption, so only the recipient learns who sent the file; the recipient's subkey fingerprint is visible, as in OpenPGP. The signature names the intended recipients, so a recipient cannot re-encrypt your signed file to someone else as if you had sent it to them.

To receive, you no longer pick the sender: PQPG finds the signer among the contacts in your address book (import the sender's key first) and shows who signed and when. There is no forward secrecy: anyone who later obtains the recipient's private key can decrypt old files.

#### 3. Personal Post-Quantum Vault

Encrypt a local file for yourself (vault v4). The session key is wrapped under a key derived (HKDF-SHA3-512, random salt) from your identity's KEM private key, so only the same identity can create or open the vault; the data uses the same chunked encrypted-data packet as messages.

#### 4. Detached Signatures (Stateless)

Sign a file of any size, streamed from disk, into a `.pqc_sig` next to it (signature v3, hashed with SHA3-512). Verifying shows who signed and when.

#### 5. Release Engineering (SP 800-208 Stateful Signatures)

Generate a `.lms_sig` or `.xmss_sig` file for software release engineering. LMS and XMSS keys must never sign twice with the same one-time index, so signing follows reserve-then-sign:

1. PQPG takes an exclusive lock on the key folder (`pqpg.lock`), so two PQPG processes cannot sign with the same key at once.
2. It checks the key's counter against the anti-rollback canaries and refuses if the key is older than what was already committed (for example, a key folder restored from a backup).
3. It signs, writes the advanced key to `private_key.asc`, then commits the new counter to the canaries. Each write is fsynced, and only then is the signature written out. If any step fails, the signature is discarded.

The canary is encrypted under the key's passphrase, stretched as hard as for the private key. It is stored twice: `pqpg_system_canary.asc` next to the key, and `$XDG_STATE_HOME/pqpg/` (default `~/.local/state/pqpg/`). Restoring the key folder from a backup does not roll back the second copy. Restoring your whole home directory defeats both, so do not restore stateful keys from backups. If a key that has already signed has no canary at all, PQPG stops and asks you to type `ACCEPT` before trusting the key's current counter.

---

## Acknowledgements & Upstream Projects

**Cloudflare CIRCL**
CIRCL (Cloudflare Interoperable, Reusable Cryptographic Library) provides most of the lattice and elliptic-curve primitives.

**Katzenpost HPQC**
Implementations of code-based KEMs (McEliece, HQC), NTRU lattices (SNTRUP) and others. Available at: `https://github.com/katzenpost/hpqc`

**Open Quantum Safe (liboqs)**
`liboqs`, linked statically, provides the OQS engine's KEMs and signatures, including experimental MPC-in-the-head and multivariate ones.

**Oasis Protocol & Deoxys-II**
The Deoxys-II implementation, a nonce-misuse-resistant AEAD.

**Google Tink**
AES-GCM-SIV, AES-CTR-HMAC and AES-SIV (`tink-crypto/tink-go`).

**Fernandezvara**
The origin of the RFC 8452 AES-GCM-SIV code in `internal/aesgcmsiv-noasm`.

**Skein & Threefish**
The wide-block cryptographic primitives are based on the Skein hash function family designed by Bruce Schneier, Niels Ferguson, Stefan Lucks, Doug Whiting, Mihir Bellare, Tadayoshi Kohno, Jon Callas, and Jesse Walker. Implemented via Go adaptations.

**ProtonMail (gopenpgp & go-crypto)**
The OpenPGP engine uses ProtonMail's `gopenpgp` v3 and their `go-crypto` fork, which implement RFC 9580 and RFC 9980 (`draft-ietf-openpgp-pqc`). PQPG's tests decrypt and verify the RFC 9980 appendix samples with it.

**Multiple packages from [github.com/aead](https://github.com/aead) developed by Andreas Auernhammer**
The Serpent block cipher, Ascon, and related high-performance symmetric packages.

**go-xmssmt (by bwesterb)**
Go implementation of the stateful hash-based signature-scheme XMSS(MT) described in RFC 8391 (XMSS: Extended Hash-Based Signatures) and NIST SP 800-208.

**lms-go (by Trail of Bits)**
Go implementation of Leighton-Micali stateful Hash-Based Signatures (RFC 8554).

**Elixxir & xx network**
Primitives and cryptography libraries (`git.xx.network`) providing upstream dependency support for HPQC sub-modules.

---

## License & Third-Party Code

**CIRCL License**
This software relies on the Cloudflare CIRCL library which is released under the BSD-3 Clause License.
Faz-Hernandez, A. and Kwiatkowski, K. (2019). *Introducing CIRCL: An Advanced Cryptographic Library*. Cloudflare. Available at [https://github.com/cloudflare/circl](https://github.com/cloudflare/circl). v1.6.3 Accessed May, 2026.

> Copyright (c) 2019, Cloudflare Inc.
> All rights reserved.
> Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:
> 1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.
> 2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.
> 3. Neither the name of the copyright holder nor the names of its contributors may be used to endorse or promote products derived from this software without specific prior written permission.
> 
>

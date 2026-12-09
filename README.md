# PQPG (Post-Quantum Privacy Guard)

By utilizing Cloudflare's `circl` library, the **Open Quantum Safe (`liboqs`) C-FFI engine**, Katzenpost's **`hpqc` (Hybrid Post-Quantum Cryptography) engine**, PQPG implements the latest FIPS 203, 204, and 205 post-quantum standards alongside an exhaustive, mathematically absolute composite hybrid architecture. It guarantees absolute data confidentiality and metadata anonymity against both traditional and quantum adversaries.

PQPG operates as a **One-Shot Encrypted & Signed File Transfer (sealed sender, no forward secrecy)**, a **Personal Post-Quantum Vault**, and an **Interoperable OpenPGP Node**, allowing users to wrap local files, directories, and networks inside an impenetrable quantum-resistant armor.

---

## Core Features & Security Guarantees

* **239 Numbered Hybrid Suites:** Enforces a strict, 100% Hybrid-Only rule across distinct cryptographic profiles. By seamlessly bridging Cloudflare's lattice logic (`circl`), Katzenpost's code-based logic (`hpqc`), and the hardware-accelerated `liboqs` C-FFI pipeline with classical ECC (X25519/X448/Ed25519/Ed448), PQPG guarantees that even if a devastating quantum cryptanalytic breakthrough occurs, your payloads cannot fall below classical baseline security.
* **Operational OQS Integration (MPC & Multivariate):** Natively binds experimental `liboqs` algorithms—such as MPC-in-the-head (MQOM, CROSS) and Multivariate Quadratics (MAYO, OV, SNOVA)—into pure Go architectures via strict CGO memory isolation and `SHA3-512` dynamic combiners.
* **Cross-Library Paranoia Composites:** Dynamically combines entirely different mathematical hardness assumptions from entirely different software libraries. Seamlessly pair a native CGO McEliece-8192 KEM (Code-Based) alongside a Cloudflare Dilithium5 DSA (Lattice-Based) and lock it using a Skein-1024 Wide-Block Cipher.
* **Encrypted & Signed File Transfer:** One-shot OpenPGP-style messages (format v4) with the signature inside the encryption. Each file's session key is encapsulated to the recipient's KEM subkey through a generic combiner that binds the algorithm ID, the shared secret, the ciphertext and the recipient's public key.
* **Detached Signatures (Stateless & Stateful):** Hash massive payloads natively from the hard drive to generate tiny, mathematically isolated `.pqc_sig` files (using advanced lattice, code-based, or multivariate combinations) or ultra-secure `.lms_sig` files for failsafe release engineering.
* **Unified Wide-Block Architecture (Pure Skein):** Integrates the massive Threefish tweakable block cipher (up to 1024-bit block sizes) with the Skein hash function. This creates an ultra-conservative, unified cryptographic core immune to Grover's algorithm and future classical cryptanalysis, utilizing native Encrypt-then-MAC (EtM) processing for enormous payloads.
* **Misuse-Resistant & Extended-Nonce AEADs:** The file-transfer and vault formats integrate CAESAR-winning **Deoxys-II**, RFC 8452 **AES-GCM-SIV**, and extended 24-byte nonce stream ciphers (**XChaCha20**, **XAES-GCM**). This mathematically eliminates the risk of nonce-reuse attacks, state-desynchronization leakage, and birthday-bound collisions on massive payloads.
* **OpenPGP Post-Quantum Engine:** Standard OpenPGP v6 (RFC 9580) with the post-quantum composite algorithms of RFC 9980 (`draft-ietf-openpgp-pqc`), through ProtonMail's `gopenpgp` v3: ML-DSA-65+Ed25519 with ML-KEM-768+X25519, or ML-DSA-87+Ed448 with ML-KEM-1024+X448. Its files interoperate with other implementations of these standards. It accepts only post-quantum keys and keeps its keys separate from the native engines.
* **Stateful Post-Quantum Root Identities (LMS/XMSS):** Stateful hash-based signatures (RFC 8554 / RFC 8391, NIST SP 800-208) for software release engineering, through `lms-go` and `go-xmssmt`.
* **Private keys at rest:** OpenPGP-style secret-key packets protected with Argon2id (a fresh salt every time the key is written) and AEAD, bound to the public key. Guarantees that all highly sensitive private key byte-slices (and C-FFI allocated buffers) are explicitly shredded from RAM immediately after cryptographic operations conclude.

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
| **KEM (Key Encapsulation)** | `ML-KEM-768/1024`, `Kyber768/1024`, `FrodoKEM-640/976/1344` (salted; `eFrodoKEM` retired), `HQC-128/192/256` (hpqc), `HQC-1/3/5` (liboqs, 2025 spec), `mceliece348864` -> `mceliece8192128f`, `sntrup761`, `NTRU-HPS/HRSS`. `BIKE` is retired (liboqs claims only IND-CPA) |
| **DSA (Stateless Signatures)** | `ML-DSA-65/87`, `Dilithium2/3/5`, `SLH-DSA` (Pure & Pre-hashed), `Falcon-padded-512/1024`, `MAYO`, `OV`, `SNOVA`, `CROSS`, `MQOM2` (incl. level-5 `cat5_gf16_fast_r3/r5`, `cat5_gf16_short_r3/r5`) |
| **Stateful DSA (SP 800-208)** | `LMS_H5` -> `LMS_H25` (`lms-go`), `XMSS`, `XMSSMT` (`go-xmssmt`; the `SHAKE256` sets with n = 64 are go-xmssmt parameter sets outside RFC 8391 and SP 800-208) |
| **Dynamic Combiner Hybrids** | Engine dynamically pairs any lattice, code-based, hash-based, or multivariate algorithm with `X25519`, `X448`, `Ed25519`, or `Ed448` via SHA3-512 blenders |
| **AEAD (Symmetric Ciphers)** | `AES-256-GCM`, `ChaCha20-Poly1305`, `XAES-256-GCM`, `XChaCha20-Poly1305`, `AES-256-GCM-SIV`, `AES-256-SIV-CMAC`, `Deoxys-II-256-128`, `Ascon-128/128a/80pq`, `Threefish-256/512/1024-EtM`, `Camellia-256-EtM`, `Serpent-256-EtM` |
| **XOF / Hashing** | `SHAKE128/256`, `SHA3-256/384/512`, `SHA-512`, `KangarooTwelve`, `Skein-256/512/1024`, `BLAKE3-512` |

### Algorithm and Suite IDs

The Core and OQS engines number every algorithm and suite, following the OpenPGP v6 registries (RFC 9580 section 9). The tables are in `internal/crypto/ids_table.go` and `internal/crypto/suites_table.go`.

| Registry | ID size | Entries |
| --- | --- | --- |
| Public-key algorithms: KEMs and signature schemes share one numbering, and each composite (such as `Hybrid-ML-KEM-768+X25519`) has its own ID, as in RFC 9980 | 2 octets | 207, of which 10 are retired (BIKE, eFrodoKEM) |
| AEAD: one ID per complete construction | 1 octet | 15 |
| Hash / XOF | 1 octet | 11 |
| Compression | 1 octet | 3 |

* These are PQPG numbers, not IANA OpenPGP numbers. PQPG's hybrid combiners differ from RFC 9980's, so reusing its numbers would suggest an interoperability that does not exist. The OpenPGP engine uses the real OpenPGP IDs.
* ID 0 is invalid in every registry. `0xFF00`-`0xFFFF` (public-key) and `100`-`110` (one-octet registries) are reserved for experiments and never assigned. An ID is never reused or renumbered, even when its algorithm is retired: `internal/crypto/testdata/ids.golden` and `suites.golden` freeze every entry, and the tests fail if one changes or disappears.
* Each public-key entry records the NIST security category of its post-quantum part, how far it is standardized (standard, selected by NIST, candidate, pre-standard, non-standard) with a reference, the library it comes from, whether it is stateful, and its status: active, deprecated, or retired (refused; its ID is never reused).
* A **suite** is a template for a new identity: a signature scheme for the primary key, a KEM for the encryption key, and the AEAD and hash the identity uses. Suites 1-119 belong to the Core engine and 120-239 to the OQS engine. Each also has a profile name built from its components, such as `hybrid-ml-kem-768-x448_hybrid-ml-dsa-65-ed448_aes-256-gcm_shake256`. The old menus offered two identical entries twice (Core 27 and 29, OQS 28 and 37); each pair is now one suite.
* As in OpenPGP, keys and files never store a suite ID, only their component algorithms' IDs.
* The identity menus mark with `!` the 107 suites that fall short of a rule PQPG takes from OpenPGP: the hash must be as strong as the signature's NIST category needs (87 suites, mostly 128-bit BLAKE3 or KangarooTwelve with category-5 signatures), the AEAD as strong as the KEM's category (7), and pre-standard (31 suites) or non-standard (5) components are flagged. A suite can have several warnings. These suites remain available; choosing one shows its warnings. The full list is `internal/crypto/testdata/suite-warnings.txt`.
* Adding an algorithm or a suite needs the project owner's approval. Append it with the next free ID, then run `go test ./internal/crypto -run 'Frozen|SuiteWarnings' -update` and commit the updated golden files.

---

## Architecture Layout

The codebase strictly adheres to SOLID principles, utilizing Adapter Patterns and dynamic Factory Registries to isolate cryptographic mathematics from network framing, anti-replay state validation, and identity management.

```text
pqc-messenger/
├── cmd/
│   └── messenger/
│       ├── main.go               # Top-level Subsystem Routing (Core, OQS, OpenPGP); arguments run cli.go
│       ├── cli.go                # Command-line mode for scripts: pqpg encrypt, decrypt, sign, verify, ...
│       ├── openpgp-handlers.go   # CLI orchestration for the isolated OpenPGP v6 compartment
│       ├── identity-handlers.go  # Identity generation for the Core and OQS engines
│       ├── menu.go, ui.go        # Menus as tables; unavailable options show the reason
│       ├── suite-menu.go         # Suite browser and chooser with filters, built from the suite table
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
│   │   ├── hpqc-adapter.go       # Abstract Interface Adapter for Katzenpost HPQC
│   │   └── oqs-adapters.go       # C-FFI adapter for liboqs (copies keys across the CGO boundary)
│   ├── aesgcmsiv-noasm/          # RFC 8452 AES-GCM-SIV (Pure Go / Cross-Platform)
│   ├── falcon/                   # Thin wrapper over github.com/algorand/falcon
│   ├── oqs/                      # Open Quantum Safe C-FFI bindings (links liboqs/oqs_static_env)
│   ├── openpgp-pqc/              # OpenPGP engine: RFC 9580 + RFC 9980 via ProtonMail/gopenpgp v3 (testdata: RFC 9980 vectors)
│   ├── spool/                    # Encrypted temporary buffer for unverified output
│   ├── pqkey/                    # Key format v2 (packets, self-signatures, fingerprint, expiry, revocation),
│   │                             # signature v3, message format v4 (PKESK, encrypted data, vault key packets), key protection v2
│   ├── identity/
│   │   ├── keyring.go            # Identities: generation, profiles (verified keys), disk I/O
│   │   ├── sign.go               # The one signing path for keys on disk: expiry/revocation check, reserve-then-sign
│   │   ├── rollback.go           # Anti-rollback canary for LMS/XMSS counters (two copies, fsynced)
│   │   └── session.go            # AES-GCM encrypted BoltDB: address book and anti-replay cache
│   ├── phantom/                  # Per-operation workspace on /dev/shm (refuses to run without tmpfs)
│   └── packet/
│       ├── message.go            # Encrypted, signed messages and personal vaults (seal/open, replay cache, spool)
├── liboqs/                       # liboqs 0.16.0 source tree
│   └── oqs_static_env/           # Prebuilt static liboqs.a (linux/amd64) + headers
├── go.mod                        # All third-party Go libraries (hpqc, lms-go, go-xmssmt, deoxysii, ...)
└── go.sum

```

---

## Installation & Build Guide

### Prerequisites

* **Go 1.27.4 or newer** (the minimum in `go.mod`).
* A **C compiler** (`gcc` or `clang`), because CGO is required.
* **CMake** and **Ninja**, only if you rebuild `liboqs` (Phase 1).
* **Linux with a tmpfs `/dev/shm`** to run PQPG: identity operations use a workspace there and refuse to fall back to a disk directory.
* Network access once, for `go mod download`. All Go dependencies are pinned in `go.mod` and verified against `go.sum`.

### Phase 1 (optional): Rebuild the static `liboqs` archive

The repository already ships the liboqs 0.16.0 source in `liboqs/` and a prebuilt **linux/amd64** static archive in `liboqs/oqs_static_env/` (`lib/liboqs.a` and `include/oqs/`). The Go bindings in `internal/oqs` link that archive through repo-relative `${SRCDIR}` paths, so there is nothing to configure. On amd64 you can skip straight to Phase 2.

Rebuild only to update liboqs, change its options, or target arm64. The archive is static (`.a`) with OpenSSL disabled, so the final binary has no `liboqs.so` or OpenSSL runtime dependency.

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

# ARM64 (needs the arm64 liboqs archive from Phase 1 and a cross compiler)
CGO_ENABLED=1 \
CC=aarch64-linux-gnu-gcc \
GOOS=linux \
GOARCH=arm64 \
go build -trimpath -o pqpg-linux-arm64 ./cmd/messenger
```

Run it with `./pqpg-linux-amd64`.

---

## 📖 Usage Manual

Launch the interactive engine by running `./pqpg` in your terminal. The first menu chooses an engine; each entry shows how many suites it offers and how many identities in the current directory use it:

* **1: CIRCL/HPQC engine:** the native pure-Go engine (every platform).
* **2: Open Quantum Safe engine:** the same operations over `liboqs` (Linux). On other platforms the entry is marked unavailable, with the reason.
* **3: OpenPGP engine:** standard OpenPGP v6 with RFC 9980 post-quantum keys (see *OpenPGP engine* below).
* **4: Browse all suites** of both native engines, and **5: the cryptographic encyclopedia**.

Menus are built from tables: an option that cannot run here is still listed, marked `[unavailable: reason]` (for example, every operation that unpacks a private key needs `/dev/shm` to be a tmpfs). An operation has the same number in the Core and OQS menus: 1 generate an identity, 2 list identities, 3 inspect a public key, 4 browse the engine's suites, 5 import a contact, 6 revoke your identity, 7 apply a revocation certificate, 8/9 send/receive, 10/11 personal vault, 12/13 detached signatures, 14/15 stateful signatures, 16/17 steganography, 98 liboqs diagnostics (OQS only).

**Picking keys:** whenever an operation needs your key or a signer's key, PQPG lists the identities in the `keys_*` folders of the current directory; type a number, or a path to a key folder elsewhere. Keys that cannot do the operation are marked with the reason (a LMS/XMSS key cannot send files, a stateless key cannot make stateful signatures, a revoked or expired key signs and encrypts nothing new). A revoked or expired key can still be picked to decrypt, to unlock a vault, or to verify a signature it made.

**Browsing suites:** the suite browser (engine option 4, main option 4, and the suite choice when generating an identity) opens with the groups and their sizes, then filters with `/` followed by words, all of which must match:

* `/ml-kem-1024 sha3`: words match the KEM, signature, AEAD and hash names, the group and the profile name.
* `/cat=5`: the NIST category of the suite's weaker half (KEM or signature).
* `/clean`: suites without warnings; `/standard`: KEM and signature are final standards.
* `/stateful`, `/stateless`; `/` alone clears the filter, `?` shows this help.

Type a suite ID or profile name to see its components, NIST categories, standardization and warnings (or, when generating an identity, to use it).

### OpenPGP engine

Option 3 reads and writes standard OpenPGP v6 files (RFC 9580) with RFC 9980 post-quantum keys. Wherever a key is needed, PQPG lists the `*_openpgp_keys/` folders in the current directory with their expiry and revocation status; type a number, several numbers for several recipients (`1 3`), or a path to a key file or folder. Keys that cannot be used for the operation (expired, revoked, no private key) are marked with the reason. The menu: 1-5 keys, 6-7 messages, 8-11 signatures.

* **Generate (1):** ML-DSA-65+Ed25519 with an ML-KEM-768+X25519 subkey, or ML-DSA-87+Ed448 with ML-KEM-1024+X448, with a lifetime (default 3 years; `1y`, `18m`, `90d`, or `0` for never). The folder `<name>_openpgp_keys/` gets `public_key.asc`, `private_key.asc` (protected with Argon2 and AES-256-GCM) and `revocation.asc`, a revocation certificate as GnuPG makes one: keep a copy somewhere safe and separate, since it revokes the key even if the private key or passphrase is lost, and anyone holding it can revoke the key. PQPG never overwrites an existing key folder. Leaving the passphrase empty stores the private key unencrypted and must be confirmed by typing `UNPROTECTED`. Changing the expiry of an existing key is not supported yet.
* **Inspect (2):** fingerprint, algorithms, creation and expiry, revocations with their reason, and each user ID with the certifications on it. A certification is shown as verified only if its issuer is one of the local key folders and the signature checks out.
* **Certify (3):** sign someone's user IDs with your key, after confirming their fingerprint with them. A key cannot certify itself, and only public key files can be certified.
* **Revoke (4) and apply a revocation (5):** revoke your key with a reason (compromised, superseded, retired, none) and a short text, confirmed by typing `REVOKE`; or apply a revocation certificate to a key (your stored `revocation.asc`, or one a contact sent you). Only revocations made by the key itself are accepted. Certificates from PQPG, `sq key revoke`, `sq key generate --rev-cert` and GnuPG (a lone signature) all work. A revoked key is refused for encrypting, signing and verifying.
* **Key updates:** certifying and revoking replace the key file atomically (temporary file, fsync, rename) and keep the previous version as `<file>.<UTC time>.bak`.
* **Encrypt & sign (6):** to several recipients and, optionally, to a password (Argon2, AES-256-GCM): anyone with the password can decrypt. "Encrypt to yourself" is on by default. Messages to keys are always signed; a password-only message may be left unsigned. Output is armored and not compressed (RFC 9580 advises against compression).
* **Decrypt & verify (7):** with your key or a password, against one or more sender keys. Decryption holds the plaintext in an encrypted temporary file until the whole message is read and its signature verifies, so nothing is written for a forged, unsigned or damaged message. An unsigned password message (as `sq encrypt --with-password` or `gpg -c` make) opens only after you type `UNSIGNED`: the password then proves only that the sender knew it. Compressed messages from other software are accepted up to 8 GiB decompressed.
* **Post-quantum only:** every key used must consist only of RFC 9980 algorithms (ML-DSA/SLH-DSA signing key, ML-KEM encryption subkeys). Classical keys (RSA, Ed25519/X25519 primary keys, or a classical subkey) are refused.
* **Cleartext signatures (8, 9):** when verifying, paste the whole block from `-----BEGIN PGP SIGNED MESSAGE-----` to `-----END PGP SIGNATURE-----`. PQPG prints the text that was actually signed; text before or after the block is refused.
* **Detached signatures (10, 11):** `file.sig` next to the file; files are streamed, not loaded into memory.
* When verifying, PQPG shows the sender key's fingerprint. Compare it with one you obtained from the sender in person or over another channel.
* **Interoperability** is tested against Sequoia `sq` 1.4 when it is installed: each side decrypts the other's key and password messages and reads the other's revocations and certifications.

Passphrases are not shown on screen while you type them (all engines).

### Command-line mode

With arguments, PQPG runs one command and exits, like `gpg` or `sq`, so it can be used in scripts. It works with the Core engine's key format (`keys_<name>` folders, message format v4). `pqpg help` lists the commands; `pqpg <command> -h` shows one.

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
```

* **Keys:** `-k` takes a `keys_<name>` folder, its `private` folder, or the name; without `-k` the only identity in the current folder is used. A recipient (`-r`, repeatable) is a contact's fingerprint or its last 16 or more hex digits, a part of its user ID that matches one contact only, or a public key file or folder. The sender can be a recipient too.
* **Passphrases:** `--passphrase-fd N` or `--passphrase-file FILE` (the first line), otherwise a prompt on the terminal (`/dev/tty`, so data can come from a pipe). Without a terminal and without either option, the command fails.
* **Input and output:** a missing file argument or `-` means stdin. `encrypt`, `sign` and `vault-lock` write next to the input file by default (stdout for stdin); `decrypt` and `vault-unlock` write to stdout unless `-o` is given. Output files are never overwritten, and a failed command leaves no output file. `decrypt` and `vault-unlock` write nothing unless the whole input authenticated and the signature verified; the signer and the signing time go to stderr. Folders are refused: make an archive first.
* **Exit status:** 0 on success, 1 when the operation failed (bad signature, wrong passphrase, replay, ...), 2 for a wrong command line.
* For an LMS/XMSS key, `sign` reserves the one-time key before signing, as the menu does; `--accept-missing-canary` takes the place of typing `ACCEPT`.

### Application Workflows

The Core and OQS engines run the same workflows with the same file formats; they differ in the suites offered.

#### 1. Establish an Identity (PKI Setup)

Generate a cryptographic profile from a suite (see [Algorithm and Suite IDs](#algorithm-and-suite-ids)): filter the list if you like, then enter its number or profile name. The **Core Engine** offers suites 1-119, built on CIRCL, hpqc, LMS/XMSS and Falcon, while the **OQS Engine** offers suites 120-239, including candidate algorithms like MAYO, OV, SNOVA, MQOM2, CROSS and HQC. After you choose, PQPG shows each component's NIST category, standardization status and any warnings. You also choose a lifetime (default 3 years; `1y`, `18m`, `90d`, or `0` for never). "List local identities" shows the suite, expiry and revocation status of each identity. PQPG refuses to generate an identity whose `keys_<name>` folder already exists. OQS identity profiles use salted FrodoKEM rather than eFrodoKEM, because an identity KEM key is long-lived and receives many ciphertexts.

#### Identity keys, expiry and revocation

`keys_<name>/` holds `public/public_key.asc` (share this), and in `private/` the encrypted `private_key.asc`, a copy of the public key, and `revocation.asc`. The public key follows OpenPGP's structure: a signing primary key, a direct-key self-signature (expiry and algorithm preferences), one user ID with its certification, and an encryption subkey with its binding signature. PQPG verifies every self-signature whenever it loads a key, and refuses the whole key if one fails. The fingerprint is SHA-256 over a label and the primary key alone, shown as 16 groups of 4 hex digits; compare it with its owner over another channel before importing a contact.

* **Expiry:** a key whose lifetime has passed is refused for new messages, vaults and signatures. Signatures made before it expired still verify.
* **Revocation (option 6):** revoke your identity with a reason and a short text, confirmed by typing `REVOKE`. As in OpenPGP, *superseded* and *retired* are soft: signatures made before the revocation stay valid. *Compromised* and *no reason given* are hard: every signature of the key becomes invalid, whenever it was made. Revoking a LMS/XMSS key uses one of its one-time indexes (reserve-then-sign). PQPG writes the revoked key to both copies of `public_key.asc`, keeping the old file as a `.bak`; give the updated public key to your contacts.
* **Revocation certificate (option 7):** `revocation.asc` is a hard revocation made when the identity was generated. Apply it to your identity folder if the private key or its passphrase is lost, or to a contact's key file when they send you theirs. Only revocations made by the key itself are accepted. Keep a copy somewhere safe and separate: anyone holding it can revoke your key.
* **Contacts:** importing a key that your address book already holds adds its new revocations and never drops one, so importing an older copy of a revoked key leaves it revoked. A different key with the same fingerprint is refused.
* Your own revoked or expired key still decrypts files sent to it and unlocks your vaults.
* Messages and detached signatures sign their creation time, and PQPG checks the signer's key at that time. A signature dated more than 10 minutes in the future, or before its key was created, is refused.

#### 2. Encrypted & Signed File Transfer (Options 8 and 9)

Encrypt a file or a whole directory (bundled into a `.tar.gz` first) for a contact from your address book, and sign it. PQPG verifies each contact's key whenever it imports or loads one. Compare a contact's fingerprint with them over another channel before importing it. Each file is a one-shot message (format v4): a fresh session key is encapsulated to the recipient's KEM subkey, and the message uses the recipient's preferred AEAD (AES-256-GCM, which every key implicitly accepts, when several recipients share no preference). The signature is inside the encryption, so only the recipient learns who sent the file; the recipient's subkey fingerprint is visible, as in OpenPGP. The signature names the intended recipients, so a recipient cannot re-encrypt your signed file to someone else as if you had sent it to them.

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

The canary is stored twice: `pqpg_system_canary.asc` next to the key, and `$XDG_STATE_HOME/pqpg/` (default `~/.local/state/pqpg/`). Restoring the key folder from a backup does not roll back the second copy. Restoring your whole home directory defeats both, so do not restore stateful keys from backups. If a key that has already signed has no canary at all, PQPG stops and asks you to type `ACCEPT` before trusting the key's current counter.

---

## Acknowledgements & Upstream Projects

**Cloudflare CIRCL**
The core lattice and ECC mathematics of PQPG are powered by CIRCL (Cloudflare Interoperable, Reusable Cryptographic Library), an advanced open-source engine bringing state-of-the-art post-quantum primitives to Go.

**Katzenpost HPQC**
This library contains highly optimized, native CGO/Assembly Golang implementations of leading quantum-resistant Code-based primitives (McEliece, HQC) and NTRU lattices (SNTRUP). Available at: `https://github.com/katzenpost/hpqc`

**Open Quantum Safe (liboqs)**
The C-FFI pipeline providing hardware-accelerated Stateful Hash-Based Signatures (LMS/XMSS) and experimental MPC-in-the-head/Multivariate algorithms by statically linking `liboqs`, the premier C library for prototyping quantum-resistant cryptography.

**Oasis Protocol & Deoxys-II**
The CAESAR competition-winning Deoxys-II algorithm is powered by the highly audited implementations developed for the Oasis network core, bringing Misuse-Resistant Authenticated Encryption (MRAE) to PQPG.

**MinIO (secure-io) & Fernandezvara**
AES-SIV-CMAC and RFC 8452 AES-GCM-SIV implementations utilize the high-performance logic provided by the MinIO cryptography team and the `fernandezvara` BoringSSL Go ports.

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

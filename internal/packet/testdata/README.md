# Test data for `internal/packet`

`ids/` holds two test identities, `alice` and `bob`, protected with the passphrase `pqpg-test-passphrase`
(the `testPassphrase` constant in `helpers_test.go`). They exist only for tests. Their suites are listed in
`testIdentitySuites`. They were generated as v1 identities and converted to key format v2 (`public_key.asc`,
created 2026-12-08, no expiry) with the same key material, so the files below still open; PQPG itself
no longer reads v1 identities.

`legacy-v1/` holds files written by PQPG before the version 2 envelope and vault formats (commit `e266908`).
They are opened by the tests to check that old files still decode. Their plaintext is
`fixturePlaintext(n)` from `helpers_test.go`, where `n` is the size in the file name.

| File | Format | Notes |
| --- | --- | --- |
| `stateless-alice-to-bob-aes256gcm-shake256-70000.pqc` | envelope v1 | Alice to Bob, AES-256-GCM / SHAKE256, no compression |
| `stateless-alice-to-bob-chacha20-sha3512-zstd-1000.pqc` | envelope v1 | Alice to Bob, ChaCha20-Poly1305 / SHA3-512, Zstd |
| `vault-alice-none-0.vault` | vault v1 | Empty data: v1 wrote no chunks |
| `vault-alice-none-1000.vault` | vault v1 | |
| `vault-alice-gzip-5000.vault` | vault v1 | Gzip |
| `vault-alice-none-65536.vault` | vault v1 | Exactly one chunk of data: v1 wrote no padding chunk |
| `vault-alice-none-131072.vault` | vault v1 | Exactly two chunks of data: v1 wrote no padding chunk |

`legacy-v2/` holds files written by commit `ad6fbc4`, before envelope v3, vault v3, shared vault v2 and
detached signature v2. Bob's identity has a hybrid signature suite, so his files also check that
signatures made before hybrid signatures were domain separated still verify. Same plaintext rule.

| File | Format | Notes |
| --- | --- | --- |
| `stateless-alice-to-bob-none-70000.pqc` | envelope v2 | Alice (ML-DSA-65) to Bob, no compression |
| `stateless-bob-to-alice-zstd-1000.pqc` | envelope v2 | Bob (Hybrid-ML-DSA-87+Ed448) to Alice, Zstd |
| `vault-alice-none-0.vault` | vault v2 | Empty data |
| `vault-alice-none-65536.vault` | vault v2 | Exactly one chunk of data |
| `vault-bob-gzip-5000.vault` | vault v2 | Bob, ChaCha20-Poly1305, Gzip |
| `shared-aes256gcm-shake256-none-70000.vault` | shared vault v1 | 2-of-3; the shares are in the `.shares` file |
| `detached-alice-shake256-1000.sig` | detached signature v1 | Over `fixturePlaintext(1000)` |
| `detached-bob-shake256-1000.sig` | detached signature v1 | Hybrid signature, legacy form |

These files cannot be regenerated with the current code, which writes newer versions. Regenerating
`ids/` (`PQPG_REGEN_TEST_IDS=1`) makes every file in `legacy-v1/` and `legacy-v2/` unreadable, so don't.

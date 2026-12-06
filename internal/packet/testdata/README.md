# Test data for `internal/packet`

`ids/` holds two test identities, `alice` and `bob`, protected with the passphrase `pqpg-test-passphrase`
(the `testPassphrase` constant in `helpers_test.go`). They exist only for tests. Their suites are listed in
`testIdentitySuites`.

`legacy-v1/` holds files written by PQPG before the version 2 envelope format (commit `e266908`).
They are opened by the tests to check that old files still decode. Their plaintext is
`fixturePlaintext(n)` from `helpers_test.go`, where `n` is the size in the file name.

| File | Format | Notes |
| --- | --- | --- |
| `stateless-alice-to-bob-aes256gcm-shake256-70000.pqc` | envelope v1 | Alice to Bob, AES-256-GCM / SHAKE256, no compression |
| `stateless-alice-to-bob-chacha20-sha3512-zstd-1000.pqc` | envelope v1 | Alice to Bob, ChaCha20-Poly1305 / SHA3-512, Zstd |

These files cannot be regenerated with the current code, which writes version 2. Regenerating `ids/`
(`PQPG_REGEN_TEST_IDS=1`) makes every file in `legacy-v1/` unreadable, so don't.

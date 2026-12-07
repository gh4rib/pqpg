# RFC 9980 test vectors

Armored blocks from Appendix A of RFC 9980 (published from
draft-ietf-openpgp-pqc; extracted from draft-ietf-openpgp-pqc-17, whose
vectors are the same), with the page headers and footers of the text
version removed:

- `a1-*`: A.1, v6 Ed25519 primary key with an ML-KEM-768+X25519 subkey.
  Used as a key the engine must refuse (classical primary key).
- `a3-*`: A.3, ML-DSA-65+Ed25519 with ML-KEM-768+X25519.
- `a4-*`: A.4, ML-DSA-87+Ed448 with ML-KEM-1024+X448.

`*-message.asc` is "Testing\n" encrypted to the public key and signed by the
secret key; `*-detached.asc` is a detached signature over "Testing\n". The
secret keys are not passphrase-protected.

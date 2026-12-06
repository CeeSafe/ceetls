# Test vectors

Vectors that are files, with where each came from. The RFCs' and NIST's vectors are short and live in the tests
themselves, each test naming its RFC and section.

## Project Wycheproof

`wycheproof/*.json`, unchanged, from https://github.com/C2SP/wycheproof, `testvectors_v1/`, at commit
`c0cfeee0654850a5f407628a00381e6e685227cd` (2026-12-06). Apache License 2.0.

| File | Cases | Used by |
|---|---|---|
| `hkdf_sha256_test.json` | 86 | `tests/wycheproof_hkdf.cee` |
| `hkdf_sha384_test.json` | 83 | `tests/wycheproof_hkdf.cee` |
| `hmac_sha384_test.json` | 174 | `tests/wycheproof_hmac_sha384.cee` |
| `chacha20_poly1305_test.json` | 325 | `tests/wycheproof_chacha20_poly1305.cee`: the 316 with a 12-byte nonce; the 9 others (`InvalidNonceSize`) do not type-check against the `[u8; 12]` nonce |
| `x25519_test.json` | 518 | `tests/wycheproof_x25519.cee`: every case's shared value from `X25519.scalarMult`; `X25519PrivateKey.sharedSecret` gives it too, or refuses it when it is all zero (31 cases) |

The `.cee` tests are generated from the JSON by `python3 tools/wycheproof_to_cee.py`; after updating a file, run it
and commit both.

## In the tests

| Test file | Source |
|---|---|
| `sha384_tests.cee` | FIPS 180-4's SHA-384 examples (NIST), the one-million-`a` message; digests at the padding's edges from Python's `hashlib`; RFC 4231 §4.2–4.8 (HMAC-SHA-384) |
| `hkdf_tests.cee` | RFC 5869 Appendix A.1–A.3; RFC 8448 §3 (the key schedule and HKDF-Expand-Label's `info` bytes) |
| `chacha20_poly1305_tests.cee` | RFC 8439 §2.5.2, §2.8.2 and every vector of Appendix A (A.1–A.5, Poly1305's edge cases #5–#11 among them), transcribed from the RFC's text by a script and checked against an independent Python model |
| `x25519_tests.cee` | RFC 7748 §5.2 (its two vectors, and the iterated test to 1 000) and §6.1 (Alice and Bob) |

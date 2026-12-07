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
| `ecdh_secp256r1_ecpoint_test.json` | 355 | `tests/wycheproof_p256.cee`: valid points give the shared secret; invalid ones (off the curve, another curve, compressed, badly encoded) are refused; the one acceptable case, a compressed point, is refused too |
| `ecdsa_secp256r1_sha256_test.json` | 484 | `tests/wycheproof_p256.cee`: `verifyDer`, DER signatures |
| `ecdsa_secp256r1_sha256_p1363_test.json` | 262 | `tests/wycheproof_p256.cee`: `verify`, raw r ‖ s |
| `ecdh_secp384r1_ecpoint_test.json` | 790 | `tests/wycheproof_p384.cee`: as for P-256; acceptable cases may be accepted or refused |
| `ecdsa_secp384r1_sha384_test.json` | 504 | `tests/wycheproof_p384.cee`: `verifyDer`, DER signatures |
| `ecdsa_secp384r1_sha384_p1363_test.json` | 280 | `tests/wycheproof_p384.cee`: `verify`, raw r ‖ s |

The `.cee` tests are generated from the JSON by `python3 tools/wycheproof_to_cee.py`; after updating a file, run it
and commit both.

## In the tests

| Test file | Source |
|---|---|
| `sha384_tests.cee` | FIPS 180-4's SHA-384 examples (NIST), the one-million-`a` message; digests at the padding's edges from Python's `hashlib`; RFC 4231 §4.2–4.8 (HMAC-SHA-384) |
| `sha512_tests.cee` | FIPS 180-4's SHA-512 examples, the one-million-`a` message; digests at the padding's edges from Python's `hashlib` |
| `p384_tests.cee` | RFC 6979 §A.2.6: the P-384 key, and its SHA-384 signatures of "sample" and "test" |
| `hkdf_tests.cee` | RFC 5869 Appendix A.1–A.3; RFC 8448 §3 (the key schedule and HKDF-Expand-Label's `info` bytes) |
| `chacha20_poly1305_tests.cee` | RFC 8439 §2.5.2, §2.8.2 and every vector of Appendix A (A.1–A.5, Poly1305's edge cases #5–#11 among them), transcribed from the RFC's text by a script and checked against an independent Python model |
| `x25519_tests.cee` | RFC 7748 §5.2 (its two vectors, and the iterated test to 1 000) and §6.1 (Alice and Bob) |
| `p256_tests.cee` | RFC 6979 A.2.5: the P-256 key pair and the ECDSA signatures with SHA-256 and SHA-384 over "sample" and "test" |

## RFC texts

`rfc/rfc8448.txt` is RFC 8448 ("Example Handshake Traces for TLS 1.3"), from the RFC Editor. `tools/rfc8448_to_cee.py`
makes `tests/rfc8448_vectors.cee` from it.

## PEM certificates and keys (`pem/`)

Made for these tests with OpenSSL (LibreSSL 3.3.6); `tools/pem_to_cee.py` turns them into
`tests/pem_vectors.cee`. The private keys are test fixtures, published here on purpose and used nowhere else:
- P-256 keys a, b and c (a in both SEC 1 and PKCS#8);
- self-signed certificates for `localhost` (key a), `www.example.com` (key b) and `*.example.com` (key c);
- keys the server refuses: P-256 with explicit curve parameters, P-384, and RSA.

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
| `ed25519_test.json` | 210 | `tests/wycheproof_ed25519.cee`: `Ed25519.verify`; valid cases verify and invalid ones do not; the 29 acceptable ones (public keys of small or mixed order) may go either way |
| `ecdh_secp256r1_ecpoint_test.json` | 355 | `tests/wycheproof_p256.cee`: valid points give the shared secret; invalid ones (off the curve, another curve, compressed, badly encoded) are refused; the one acceptable case, a compressed point, is refused too |
| `ecdsa_secp256r1_sha256_test.json` | 484 | `tests/wycheproof_p256.cee`: `verifyDer`, DER signatures |
| `ecdsa_secp256r1_sha256_p1363_test.json` | 262 | `tests/wycheproof_p256.cee`: `verify`, raw r ‖ s |
| `ecdh_secp384r1_ecpoint_test.json` | 790 | `tests/wycheproof_p384.cee`: as for P-256; acceptable cases may be accepted or refused |
| `ecdsa_secp384r1_sha384_test.json` | 504 | `tests/wycheproof_p384.cee`: `verifyDer`, DER signatures |
| `ecdsa_secp384r1_sha384_p1363_test.json` | 280 | `tests/wycheproof_p384.cee`: `verify`, raw r ‖ s |
| `ecdsa_secp521r1_sha512_test.json` | 542 | `tests/wycheproof_p521.cee`: `verifyDer`, DER signatures (ADR 0013) |
| `ecdsa_secp521r1_sha512_p1363_test.json` | 318 | `tests/wycheproof_p521.cee`: `verify`, raw r ‖ s |
| `rsa_signature_2048_sha256_test.json` | 259 | `tests/wycheproof_rsa_pkcs1_2048.cee`: `verifyPkcs1`; the acceptable case (a DigestInfo without its NULL) is refused |
| `rsa_signature_2048_sha384_test.json` | 258 | `tests/wycheproof_rsa_pkcs1_2048.cee`: `verifyPkcs1`; the acceptable case (a DigestInfo without its NULL) is refused |
| `rsa_signature_2048_sha512_test.json` | 259 | `tests/wycheproof_rsa_pkcs1_2048.cee`: `verifyPkcs1`; the acceptable case (a DigestInfo without its NULL) is refused |
| `rsa_signature_3072_sha256_test.json` | 259 | `tests/wycheproof_rsa_pkcs1_3072.cee`: `verifyPkcs1`; the acceptable case (a DigestInfo without its NULL) is refused |
| `rsa_signature_3072_sha384_test.json` | 259 | `tests/wycheproof_rsa_pkcs1_3072.cee`: `verifyPkcs1`; the acceptable case (a DigestInfo without its NULL) is refused |
| `rsa_signature_3072_sha512_test.json` | 260 | `tests/wycheproof_rsa_pkcs1_3072.cee`: `verifyPkcs1`; the acceptable case (a DigestInfo without its NULL) is refused |
| `rsa_signature_4096_sha256_test.json` | 258 | `tests/wycheproof_rsa_pkcs1_4096.cee`: `verifyPkcs1`; the acceptable case (a DigestInfo without its NULL) is refused |
| `rsa_signature_4096_sha384_test.json` | 259 | `tests/wycheproof_rsa_pkcs1_4096.cee`: `verifyPkcs1`; the acceptable case (a DigestInfo without its NULL) is refused |
| `rsa_signature_4096_sha512_test.json` | 259 | `tests/wycheproof_rsa_pkcs1_4096.cee`: `verifyPkcs1`; the acceptable case (a DigestInfo without its NULL) is refused |
| `rsa_signature_8192_sha256_test.json` | 258 | `tests/wycheproof_rsa_pkcs1_8192.cee`: `verifyPkcs1`; the acceptable case (a DigestInfo without its NULL) is refused |
| `rsa_signature_8192_sha384_test.json` | 259 | `tests/wycheproof_rsa_pkcs1_8192.cee`: `verifyPkcs1`; the acceptable case (a DigestInfo without its NULL) is refused |
| `rsa_signature_8192_sha512_test.json` | 259 | `tests/wycheproof_rsa_pkcs1_8192.cee`: `verifyPkcs1`; the acceptable case (a DigestInfo without its NULL) is refused |
| `rsa_pss_2048_sha256_mgf1_0_test.json` | 103 | `tests/wycheproof_rsa_pss.cee`: `verifyPss`, with the group's salt length |
| `rsa_pss_2048_sha256_mgf1_32_test.json` | 108 | `tests/wycheproof_rsa_pss.cee`: `verifyPss`, with the group's salt length |
| `rsa_pss_2048_sha384_mgf1_48_test.json` | 141 | `tests/wycheproof_rsa_pss.cee`: `verifyPss`, with the group's salt length |
| `rsa_pss_3072_sha256_mgf1_32_test.json` | 108 | `tests/wycheproof_rsa_pss.cee`: `verifyPss`, with the group's salt length |
| `rsa_pss_4096_sha256_mgf1_32_test.json` | 108 | `tests/wycheproof_rsa_pss.cee`: `verifyPss`, with the group's salt length |
| `rsa_pss_4096_sha384_mgf1_48_test.json` | 141 | `tests/wycheproof_rsa_pss.cee`: `verifyPss`, with the group's salt length |
| `rsa_pss_4096_sha512_mgf1_32_test.json` | 177 | `tests/wycheproof_rsa_pss.cee`: `verifyPss`, with the group's salt length |
| `rsa_pss_4096_sha512_mgf1_64_test.json` | 179 | `tests/wycheproof_rsa_pss.cee`: `verifyPss`, with the group's salt length |
| `rsa_pkcs1_2048_sig_gen_test.json` | 43 | `tests/wycheproof_rsa_sign.cee`: the 27 cases on SHA-256, SHA-384 and SHA-512, each key loaded from its PKCS#8 and `signPkcs1` giving the signature byte for byte; the groups on SHA-1 and SHA-224 are left out |
| `rsa_pkcs1_3072_sig_gen_test.json` | 26 | `tests/wycheproof_rsa_sign.cee`: likewise, every case |
| `rsa_pkcs1_4096_sig_gen_test.json` | 24 | `tests/wycheproof_rsa_sign.cee`: likewise, every case |

The `.cee` tests are generated from the JSON by `python3 tools/wycheproof_to_cee.py`; after updating a file, run it
and commit both.

## In the tests

| Test file | Source |
|---|---|
| `sha384_tests.cee` | FIPS 180-4's SHA-384 examples (NIST), the one-million-`a` message; digests at the padding's edges from Python's `hashlib`; RFC 4231 §4.2–4.8 (HMAC-SHA-384) |
| `sha512_tests.cee` | FIPS 180-4's SHA-512 examples, the one-million-`a` message; digests at the padding's edges from Python's `hashlib` |
| `p384_tests.cee` | RFC 6979 §A.2.6: the P-384 key, and its SHA-384 signatures of "sample" and "test" |
| `rsa_tests.cee` | a 2049-bit key made for the test, with PSS and PKCS#1 v1.5 signatures by OpenSSL 3 |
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
- keys the server refuses: P-256 with explicit curve parameters, and P-384;
- an RSA-2048 key, in PKCS#8 (`rsa.key`) and PKCS#1 (`rsa.pkcs1.key`, OpenSSL 3's `pkey -traditional`), and
  `rsa.crt`, its self-signed certificate for `rsa.example.com` (OpenSSL 3, SHA-256, serverAuth and clientAuth,
  valid 2026-12-07 to 2046-12-02), for `tests/tls_rsa_tests.cee` and `tools/interop.sh`.

## X.509 certificates

`x509/*.pem`, embedded in `tests/x509_certs.cee` by `tools/x509_certs_to_cee.py`, and read by `tests/x509_tests.cee`:

- `web-*.pem`: web_tls's test certificates, unchanged, from CeeSafe.Web at `ceb684c`, `packages/web_tls/tests/certs/`;
  `web-*.key` are the keys of six of them (`server`, `wronghost`, `expired`, `stranger`, `client`,
  `stranger-client`), from the same place.
  They are P-256, except `web-isrg-root-x2.pem`, Let's Encrypt's ISRG Root X2 (P-384, ecdsa-with-SHA384).
- `rsa-ca.pem`: a 2048-bit RSA CA, self-signed with sha256WithRSAEncryption; `rsa-pss-leaf.pem`: a 3072-bit leaf for
  `rsa.test` that it signed with RSASSA-PSS over SHA-384 (MGF1 with SHA-384, a 48-byte salt). Both were made with
  OpenSSL 3.6 (`openssl req -x509`, then `openssl x509 -req -sigopt rsa_padding_mode:pss`); their keys were not
  kept.
- `chain-*.pem`: chains made by `tools/make_x509_chains.sh` (P-256, OpenSSL 3; the keys are not kept): a root, an
  intermediate and a leaf; the intermediate cross-signed by a second root; a pathLen 0 CA with a CA and a leaf under
  it; a CA permitted only `good.test`, with a leaf inside and one outside; an issuer that is not a CA; and a
  self-signed server certificate. `openssl verify` judges each as `tests/x509_chain_tests.cee` does.


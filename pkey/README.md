# ceetls_pkey

CeeSafeLibs' `pkey` API over ceetls: private keys and signatures with no OpenSSL (ADR 0007). The types, methods and
enum cases are `pkey`'s, with the same meanings, so a package switches by changing its dependency and its imports
(`import pkey.PrivateKey;` becomes `import ceetls_pkey.PrivateKey;`).

- `PrivateKey`: RSA, Ed25519, P-256 or P-384, held as PKCS #8 DER. `generate(kind, bits)`, `fromDer` (PKCS #8),
  `fromPem` (`PRIVATE KEY`, `RSA PRIVATE KEY` or `EC PRIVATE KEY`), `der`, `keyKind`, `isRsa`, `publicKey`
  (SubjectPublicKeyInfo, or Ed25519's raw 32 bytes) and `sign` (RSA PKCS #1 v1.5 over SHA-256; ECDSA over SHA-256 or
  SHA-384, DER; Ed25519 over the data itself).
- `Signatures.verifyRsaSha256`, `verifyEd25519` and `verifyEcdsa`, each giving a `Verdict`; `isGood`.

`der()` and `publicKey()` are the bytes OpenSSL writes for the same key, and RSA PKCS #1 v1.5 and Ed25519 signatures
are equal to OpenSSL's byte for byte: `tests/pkey_tests.cee` is `pkey`'s own test file, only formatted, with its fixtures
made by the openssl command line.

Where it differs from `pkey`:
- RSA private keys are 2048 to 8192 bits with two primes; verification still takes public keys from 1024 bits (DKIM,
  RFC 8301), and smaller ones give `WeakKey`.
- `generate(KeyKind.Rsa, bits)` takes 2048, 3072 or 4096; other sizes give `BadKey`. A generated key's d is e^-1
  modulo φ(n), not the smallest modulo λ(n): ADR 0007 §6 says why.
- `fromDer` takes PKCS #8 only; `fromPem` converts PKCS #1 and SEC 1 keys to it, as OpenSSL does.

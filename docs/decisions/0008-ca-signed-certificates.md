# ADR 0008 — Certificates a CA signs

**Status:** accepted 2026-12-12. The owner said "Yes" to adding CA-signed certificate issuing to ceetls, with an ADR and tests against OpenSSL, and moving ceevpn's panel onto it.

**Builds on:**
- ADR 0004 §2.6: `selfSignedP256`, the self-signed certificate WebRTC's DTLS presents.
- ADR 0007: `ceetls_pkey`, keys and signatures of every kind ceetls has.

**Scope:**
- This repository: core `CertificateWriter`, `ExtendedKeyUsage` and `Pem.append`, and `ceetls_pkey`'s `issueCertificate`, `PrivateKey.publicKeyInfo` and `PrivateKey.appendPem`.
- The first consumer is ceevpn's panel. It moves in its own repository.

## 1. Context

ceevpn's panel issues each node a client certificate that the hub checks in mutual TLS. It does this by running the `openssl` command against the CA directory:
1. `genrsa 2048` makes the node's key.
2. `req -new -subj /CN=<node>` makes a request.
3. `x509 -req -CA ca.pem -CAkey ca.key -set_serial <random> -days 1825` signs it, with `extendedKeyUsage=clientAuth`.

That was the panel's last OpenSSL dependency once its X25519 and PBKDF2 moved off libcrypto.

ceetls could already generate the key (`PrivateKey.generate`) and write a certificate. But the only certificate it wrote was self-signed:
- the issuer and subject are the same name;
- one P-256 key is both the certificate's key and its signer;
- there are no extensions.

A certificate a CA signs needs:
- the issuer's name, taken from the CA's certificate;
- the subject's key and the CA's signature, which may be of different kinds;
- extensions that verifiers check: basicConstraints, keyUsage, extendedKeyUsage and the key identifiers.

## 2. Decision

### 2.1 Core: `CertificateWriter`

The core writes the fields and leaves the signing to the caller, so any key can sign:

- **`CertificateWriter.toBeSigned(issuer, subjectKeyInfo, commonName, serial, notBefore, notAfter, usage, signatureAlgorithm)`** writes a version 3 TBSCertificate:
  - the serial, as a positive INTEGER of 1 to 20 bytes;
  - the issuer's subject, byte for byte;
  - the validity, as UTCTime through 2049 and GeneralizedTime from 2050;
  - one CN as a UTF8String, as `openssl req -subj` writes it;
  - the subject's SubjectPublicKeyInfo.

  Its extensions, in the order OpenSSL writes them:
  - basicConstraints `cA FALSE`, critical;
  - keyUsage `digitalSignature`, critical. That is what TLS 1.3 and ECDHE ask of a key. RSA key transport, which ceetls does not do, would need keyEncipherment.
  - extendedKeyUsage `serverAuth` or `clientAuth`, by `usage`;
  - subjectKeyIdentifier: the SHA-1 of the key's bits (RFC 5280 §4.2.1.2's method 1, OpenSSL's);
  - authorityKeyIdentifier: the issuer's subjectKeyIdentifier, or the SHA-1 of the issuer's key when it has none;
  - for `ServerAuth` only, the CN as a DNS subjectAltName, which verifiers check rather than the CN.

  Bad arguments panic: they are the caller's error. `ceetls_pkey` checks them first.
- **`CertificateWriter.signed(tbs, signatureAlgorithm, signature)`** puts the certificate around the TBSCertificate and its signature.
- **`CertificateWriter.canIssue(issuer)`** applies the issuer rules of ceetls's chain check. The issuer must be either:
  - a version 1 certificate (a trust anchor only); or
  - a CA (basicConstraints cA TRUE) whose keyUsage, if it has one, includes keyCertSign.

  Either way, it must have a subject. A certificate that a CA failing these rules signed would never verify, so issuing from one is refused.
- **`Pem.append(out, label, der)`** writes PEM as OpenSSL does, in lines of 64 characters. Its base64 characters are computed without branches or tables on the bytes, like `Pem.blocks`' decoding, so private keys may pass through.

### 2.2 `ceetls_pkey`: `issueCertificate`

- **`issueCertificate(subjectKeyInfo, commonName, serial, notBefore, notAfter, usage, issuerCertificate, issuerKey, out)`** checks its arguments and returns `IssueError` for:
  - a name that is empty, over 64 bytes or contains control characters, or, for `ServerAuth`, is not a DNS name;
  - a serial that is not 1 to 20 bytes, or is zero;
  - a validity that does not run forwards within 1950 to 9999;
  - a subject key that is not a SubjectPublicKeyInfo;
  - an issuer certificate that ceetls cannot read or that `canIssue` refuses (`BadIssuer`);
  - a CA key that is not the key of the CA's certificate (`KeyMismatch`), compared by their SubjectPublicKeyInfo.

  It then signs with the CA's key, using `PrivateKey.sign`'s algorithms:
  - sha256WithRSAEncryption for RSA;
  - ecdsa-with-SHA256 for P-256 and ecdsa-with-SHA384 for P-384;
  - Ed25519 for an Ed25519 key. ceetls's certificates take only RSA, P-256 and P-384 keys, so an Ed25519 CA is `BadIssuer`.
- **`PrivateKey.publicKeyInfo`** gives the SubjectPublicKeyInfo of every kind of key, Ed25519 included. `publicKey` keeps `pkey`'s raw 32 bytes for Ed25519.
- **`PrivateKey.appendPem`** writes PKCS #8 PEM (`PRIVATE KEY`), as `openssl genpkey` does.

### 2.3 What this does not do

- No certificate requests (CSRs): the panel makes the node's key itself. cee-proxy's `cp_tls` writes them for ACME.
- No CA certificates. A CA is made once, by the operator, with whatever they trust. (Since ADR 0012, `createAuthority` makes one.)
- No subjectAltNames beyond a server's CN, and no name constraints or policies.

## 3. Testing

- **`ceetls_pkey`'s `issue_tests`** use CA fixtures that OpenSSL 3.6 made (`tests/fixtures/ca-*`):
  - From the RSA and P-256 CAs, client certificates for RSA, P-256 and P-384 keys verify under ceetls's chain check for ClientAuth, and fail for ServerAuth.
  - A server certificate verifies for its host, and fails for another host and for ClientAuth.
  - A certificate fails under another CA.
  - Each refusal in §2.2 is checked, an Ed25519 CA among them, and nothing is written when one happens.
  - Keys written with `appendPem` read back the same.
  - `openssl verify` (LibreSSL on macOS, OpenSSL on Linux) accepts client and server certificates for their purpose, and refuses a client certificate as a server's.
- **Core:** `pemAppendRoundTrips` encodes every byte value at each position of a group, and lengths with each kind of padding. `Pem.blocks` reads them back, in lines of at most 64.
- **By hand:** OpenSSL 3.6's `x509 -text` shows the fields and extensions of §2.1 in a certificate that an RSA CA issued for an RSA key. `openssl verify -purpose sslclient` accepts it, and `-purpose sslserver` refuses it.

## 4. Progress

- 2026-12-12: implemented with its tests. ceevpn's panel moves onto it in its own repository.

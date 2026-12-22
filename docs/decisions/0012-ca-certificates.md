# ADR 0012 — A CA's own certificate

**Status:** accepted 2026-12-22. Asked how CeeVM's fleet should get its certificate authority, the owner chose "Fix it in ceetls".

**Builds on:** ADR 0008, certificates a CA signs. This replaces the second point of its §2.3, "No CA certificates".

**Scope:** core `CertificateWriter.authorityToBeSigned`, and `ceetls_pkey`'s `createAuthority`.

## 1. Context

ADR 0008 left the CA's own certificate to the operator: "A CA is made once, by the operator, with whatever they trust." That suited ceevpn's panel, whose CA existed already.

A program that sets up its own private CA has no operator's CA to start from. CeeVM's fleet is the first: its center makes a CA when it is first started, and signs each host's certificates with it. With ceetls as it was, such a program could sign with a CA but not make one:

- `selfSignedP256` writes a version 3 certificate with no extensions;
- `CertificateWriter.canIssue` rightly refuses it, since ceetls's chain check, like every other, takes a version 3 issuer only with basicConstraints cA TRUE.

The program would have to run the `openssl` command once, which is the dependency ADR 0008 removed, or write the DER itself.

## 2. Decision

### 2.1 Core: `CertificateWriter.authorityToBeSigned`

**`CertificateWriter.authorityToBeSigned(subjectKeyInfo, commonName, serial, notBefore, notAfter, signatureAlgorithm)`** writes the version 3 TBSCertificate of a self-signed CA:

- the serial, the validity and the name as `toBeSigned` writes them, the one CN being both issuer and subject;
- the SubjectPublicKeyInfo of the key, which is also the key that signs.

Its extensions, in the order `openssl req -x509` writes them:

- subjectKeyIdentifier: the SHA-1 of the key's bits. Certificates the CA issues name it in their authorityKeyIdentifier, as `toBeSigned` already does.
- basicConstraints `cA TRUE`, critical, with no path length: the CA may sign another CA's certificate, though ceetls writes none.
- keyUsage `keyCertSign` and `cRLSign`, critical.

There is no authorityKeyIdentifier: in a self-signed certificate it says nothing the subjectKeyIdentifier does not (RFC 5280 §4.2.1.1 allows leaving it out).

`CertificateWriter.signed` puts the signature around it, as for any certificate. Bad arguments panic, as `toBeSigned`'s do.

### 2.2 `ceetls_pkey`: `createAuthority`

**`createAuthority(key, commonName, serial, notBefore, notAfter, out)`** checks its arguments as `issueCertificate` does and returns the same `IssueError`:

- `BadName`, `BadSerial` and `BadValidity`, by the same rules. The name need not be a DNS name.
- `BadIssuer` for an Ed25519 key: ceetls's certificates take RSA, P-256 and P-384 keys only, so nothing such a CA signed would verify.

It signs with the key itself, by `PrivateKey.sign`'s algorithms, and appends the DER to `out`. Nothing is written when it refuses.

### 2.3 What this does not do

- No intermediate CAs: `issueCertificate` writes `cA FALSE`.
- No name constraints, path length or policies.
- No revocation lists. The CA's keyUsage allows signing one; ceetls writes none.

## 3. Testing

- **`ceetls_pkey`'s `authority_tests`**, for CAs of RSA, P-256 and P-384 keys made in the test:
  - `canIssue` accepts the CA.
  - Client and server certificates that `issueCertificate` signs with it verify under it in ceetls's chain check, for their purpose and host only.
  - They fail under another CA of the same name and kind.
  - Each refusal of §2.2 is checked, and nothing is written when one happens.
  - `openssl verify` (LibreSSL on macOS, OpenSSL on Linux) accepts the CA itself and its client and server certificates for their purpose.
- **By hand:** `openssl x509 -text` (LibreSSL 3.3.6) shows the fields and extensions of §2.1 for a P-256 CA, and OpenSSL 4.1's `verify -x509_strict` accepts it.

## 4. Progress

- 2026-12-22: implemented with its tests.

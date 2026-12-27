# ADR 0013 — P-521 signatures, verified

**Status:** proposed 2026-12-27, at CeeVM's request: its Terraform provider must check Terraform's client
certificate, which is P-521's. Asked whether to add P-521 to ceetls or to do without checking that certificate, the
owner chose "Add P-521 to ceetls". The owner approves the merge.

**Builds on:** ADR 0003 §2.4 (P-384, and the certificates' key kinds), ADR 0005 §2.1 (verification in variable
time, since its inputs are public). This replaces ADR 0003's "117 of the 118" Mozilla roots: all 118 load.

**Scope:** core only. `P521PublicKey` and `P521` in `src/crypto/p521.cee`; the certificate key kind `P521` and
ecdsa-with-SHA512 in `src/x509/certificate.cee`; the TLS 1.3 scheme `ecdsa_secp521r1_sha512` in
`src/tls/certificates.cee`.

## 1. Context

A program that HashiCorp's go-plugin starts, such as a Terraform or OpenTofu provider, is reached over gRPC with TLS
both ways ("AutoMTLS"): the host makes a key and a self-signed certificate for that one run, passes the certificate
to the plugin in `PLUGIN_CLIENT_CERT`, and shows it in the handshake. The plugin is to accept that certificate and no
other. The key is an ECDSA key on P-521, and the certificate is signed with ecdsa-with-SHA512. Its CertificateVerify
is `ecdsa_secp521r1_sha512` (0x0603).

ceetls verified P-256 and P-384 only. A server that requires client certificates could not take this one: the
certificate was `UnsupportedKey`, and the scheme was not in the CertificateRequest's list.

Mozilla's list has one root with a P-521 key (e-Szigno TLS Root CA 2023), which ceetls skipped for the same reason.

## 2. Decision

### 2.1 The curve: verification only

**`P521PublicKey.fromBytes(bytes)`** takes an uncompressed point (133 bytes: 0x04, x and y as 66 bytes each). It
refuses any other length or first byte, a coordinate not below p, and a point off the curve. `toBytes` gives it
back.

**`verify(digest, signature)`** checks a raw signature r ‖ s of 132 bytes (IEEE P1363). **`verifyDer(digest,
der)`** checks a DER `ECDSA-Sig-Value`.

`P521.signatureFromDer` takes DER exactly. A P-521 signature is often 128 bytes or longer, so its SEQUENCE's length
takes the long form (0x81 and one byte). DER allows that form only for lengths of 128 or more, and the short form only
below.

The digest's leftmost 521 bits are used (FIPS 186-5 §6.4.2). SHA-512's 512 bits are taken as they are.

The arithmetic is P-384's, on nine 64-bit limbs:

- Montgomery multiplication (CIOS) for p = 2^521 − 1 and for n, the generator's order.
- The complete formulas of Renes, Costello and Batina for a = −3.
- A width-5 NAF with shared doublings, as P-256's and P-384's verification have.

The generator's odd multiples are computed for each verification, not kept in a table.

### 2.2 Certificates

- A key on secp521r1 (OID 1.3.132.0.35) is `CertificateKeyKind.P521`.
- ecdsa-with-SHA512 (1.2.840.10045.4.3.4) is read as ECDSA with SHA-512, for an issuer of any of the three curves
  (RFC 5758 §3.2).
- A certificate a P-521 key signs is verified as any other.

Mozilla's 118 roots all load now.

### 2.3 TLS 1.3

- A server asks for `ecdsa_secp521r1_sha512` in its CertificateRequest, after P-384's.
- It verifies a client's CertificateVerify under it when the client's key is P-521's. As for the other curves, the
  scheme must name the key's curve (RFC 8446 §4.2.3).
- The client offers no P-521 in its ClientHello, which is unchanged. So a server's CertificateVerify under 0x0603 is
  refused with illegal_parameter: it is one the client did not offer (§4.4.3).
- TLS 1.2 refuses a P-521 certificate on both sides with unsupported_certificate, at the Certificate message: a
  client's for a server, a server's for a client, even one its roots trust. TLS 1.2's signature schemes do not name a
  curve, and the client lists no secp521r1 (RFC 8422 §5.1). Before this ADR a P-521 certificate could not be read,
  which kept it out; now that it can, TLS 1.2 refuses it itself.

### 2.4 What this does not do

- **No P-521 private key.** There is no signing, no key generation and no ECDH. A ceetls server or client cannot
  have a P-521 certificate of its own.
- **No secp521r1 key share.** The group is not offered or accepted.
- **No P-521 for a TLS 1.2 peer** (§2.3).
- **No precomputed table** for the generator (§2.1).

Each of these can come later in its own ADR, if a program needs it.

## 3. Testing

- **Wycheproof** (`tests/wycheproof_p521.cee`, made by `tools/wycheproof_to_cee.py`):
  - `ecdsa_secp521r1_sha512_test.json`'s 542 DER cases.
  - `ecdsa_secp521r1_sha512_p1363_test.json`'s 318 raw cases.
  - Every valid signature verifies, and every invalid one does not.
- **`tests/p521_tests.cee`**, with fixtures made by Go's crypto/x509 and crypto/ecdsa:
  - a self-signed P-521 certificate, as go-plugin makes one, read as `P521`, and trusted as its own anchor for client
    and server use;
  - a P-256 leaf that it signed (ecdsa-with-SHA512), which verifies under it and fails with one bit of its signature
    changed;
  - a client CertificateVerify under 0x0603 (139 bytes of DER, in the long form), which verifies over its
    transcript and not over another; it is refused from a server, and refused under P-384's scheme;
  - DER's long and short forms, each taken only where DER allows it.
- **`mozillaRootsLoad`** expects all 118 roots.
- **Interop, by hand:**
  - Go's TLS client (go1.27, TLS 1.3) with a P-521 certificate made as go-plugin makes one, against a ceetls_web
    server that requires that certificate: the handshake completes, and the server sees the certificate.
  - The same client with another P-521 certificate is refused with bad_certificate.
  - CeeVM's Terraform provider runs this against OpenTofu itself.

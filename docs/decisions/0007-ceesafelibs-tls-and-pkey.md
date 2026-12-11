# ADR 0007 — Stage 5: CeeSafeLibs' `tls` and `pkey` on ceetls

**Status:** accepted 2026-12-11 (the owner: "I accept ADR 0007 as recommended"): §4's four answers as recommended.
Proposed the same day, at the owner's word ("coordinate with them to migrate CeeSafeLibs to ceetls").
**Builds on:**
- ADR 0001, the plan. Its §1.1 left CeeSafeLibs' `tls` and `pkey` to their owners.
- ADR 0003, parity with `web_tls`, which gave `ceetls_web`.
- ADR 0004 §2.1. Its `ceetls_dtls` took over `dtls`'s API, so that `webrtc` switched by changing one dependency.

**Scope:**
- This repository: two new packages and the cryptography they need.
- Nothing changes in CeeSafeLibs, in CeeSafe.Web or in any consumer. Each consumer moves its own pin when its own owner says so (§2.6).

**Asked of:**
- nats-ceesafe-92 and cee-proxy-6a. Both answered on 2026-12-11; §1.2 and §1.3 are their answers.
- The rest of §1.2 comes from scanning each package's lock file and sources.

## 1. Context

### 1.1 The two packages

- **`tls`** (CeeSafeLibs, 0.1.0; 2 000 lines):
  - TLS over OpenSSL 3's memory BIOs, driven by `AsyncTcpStream`.
  - Its API:
    - `TlsConfig`, server or client: `client`, `clientWithoutRoots`, `server`, `useCertificate`, `trustSystem`, `trustPem`, `verifyPeer`, `enableDane`, `minVersion`, `alpn`, `addServerName`.
    - `SharedTlsConfig`, for hot reload.
    - `TlsStream`: `connect`, `accept`, `acceptWithin`, `connectWithin`, `connectDaneWithin`, `read`, `write`, `shutdown`, `version`, `alpn`, `serverName`, `hasPeerCertificate`, `daneDepth`.
    - `TlsEngine`, a client without I/O: `handshake`, `feed`, `takeOutput`, `read`, `write`, `shutdown`, `peerCertificate`.
    - `TlsCertificates.der`, `Tlsa`, `TlsError` and `TlsErrors.describe`.
- **`pkey`** (CeeSafeLibs, 0.1.0; 625 lines):
  - `PrivateKey` (PKCS #8 DER): `fromDer`, `fromPem`, `generate(KeyKind, bits)`, `der`, `keyKind`, `publicKey` (SPKI) and `sign`.
  - `sign`'s output: ECDSA as DER, with SHA-256 on P-256 and SHA-384 on P-384; RSA as PKCS #1 v1.5 with SHA-256; Ed25519 as 64 raw bytes.
  - `Signatures.verifyRsaSha256`, `verifyEd25519` and `verifyEcdsa`, each returning a `Verdict`.
  - `KeyError`: `BadKey`, `OutOfMemory`, `Failed`.

Two more CeeSafeLibs packages link OpenSSL, `dtls` and `ngtcp2`. `dtls` has been replaced by `ceetls_dtls` (ADR 0004). `ngtcp2` is used only by `web_quic`, which `ceetls_quic` replaces.

### 1.2 Who uses them, and for what

| Consumer | `tls` | `pkey` |
|---|---|---|
| nats-ceesafe (nats_core, server, conformance) | `server`, `clientWithoutRoots`, `trustPem`, `trustSystem` (sync code only), `useCertificate`, `verifyPeer` (mTLS on routes, gateways and leaf nodes); `acceptWithin`, `connectWithin` (host may be an IP literal, so IP SANs must verify), `connect`; `TlsError.Closed`, `TlsErrors.describe` | `verifyEd25519` (JWT, nkeys); `fromDer` of an Ed25519 PKCS #8 seed, `sign`, `publicKey` |
| cee-proxy (main, cp_acme, cp_tls) | none of its own: only through sqlclient | `generate` EcP256 (the default, and the only one in production), EcP384, Rsa 2048/4096 (only if a site sets `key_type`); `fromPem`, `der`, `keyKind`, `publicKey`, `sign` (JWS ES256/ES384/RS256, CSRs, certificates); `KeyError.OutOfMemory` by name |
| sqlclient | `TlsEngine` (the TDS login wraps the handshake in its own packets), `TlsCertificates`, `peerCertificate` (certificate pinning) | via `tls` |
| mailserver, -dav, -eas, -ews | `connectDaneWithin`, `enableDane`, `Tlsa` (outbound SMTP, RFC 7672); `SharedTlsConfig` (certificate renewal); `useCertificate`, `verifyPeer` | `generate(Rsa, 2048)` (ACME account key, live); `verifyRsaSha256`, `verifyEd25519` (DKIM) |
| PostgresClient | `TlsStream` after SSLRequest; `useCertificate` | none |
| httpserver/auth | none | `verifyRsaSha256`, `verifyEd25519`, `verifyEcdsa` (JWT) |
| iMurshisoft/api, cosmostack's showcase | `trustSystem`, streams | sign, verify |

Not used by any consumer: `minVersion`, `TlsVersion` and server-side `addServerName` beyond mailserver. ALPN on `tls` is used by none.

### 1.3 What the two sessions want green before they move

- **nats-ceesafe:**
  - nats_core's 243 tests, including the `--sweep alloc` run;
  - the conformance run against nats-server, 16 suites at "differing 0", among them `tls` and `tlsverify`;
  - the 20 release probes (route, leaf and gateway TLS among them).

  nats-ceesafe-92 offers to run all of these on a ceetls branch.
- **cee-proxy:**
  - check, fmt and build on the release's compiler;
  - conformance 337/337;
  - h3_check, cli_check and reload_check;
  - acme_check on Pebble for an EcP256 account and EcP256, EcP384, Rsa2048 and Rsa4096 certificates, each verified by OpenSSL;
  - JWS ES256, ES384 and RS256 verified by OpenSSL;
  - import_check against binfadel's SQL Server over TDS with TLS, read-only;
  - an A/B timing of ACME issuance on binfadel;
  - `nm out/ceeproxy` showing no libssl or libcrypto.

### 1.4 What ceetls has, and what it lacks

**Has:**
- TLS 1.3 and 1.2, client and server.
- Client certificates both ways; ALPN; SNI.
- Verification of the chain and of the name, IP SANs included (`x509/chain.cee`).
- Trust from the system or from Mozilla's roots.
- ECDSA P-256 and P-384: verify, sign and generate.
- RSA: verify, and sign with PKCS #1 v1.5 and PSS.
- PEM and DER keys: P-256 (SEC 1 and PKCS #8) and RSA (PKCS #1 and PKCS #8).
- Every client and server runs without I/O underneath; `ceetls_web` and `ceetls_dtls` add the I/O.

**Lacks:**

| Gap | Needed by |
|---|---|
| G1. Ed25519: sign, verify, PKCS #8 keys (RFC 8032, RFC 8410) | nats-ceesafe, mailserver (DKIM), httpserver/auth |
| G2. RSA key generation | mailserver (live), cee-proxy (`key_type` only) |
| G3. P-384 private keys from PKCS #8 and SEC 1, and a P-384 server certificate key (`SigningKey` is P-256 or RSA today) | cee-proxy's EcP384 certificates; serving one is also a gap in `ceetls_web` today |
| G4. DANE for SMTP (RFC 7671, 7672): DANE-TA(2) and DANE-EE(3); selectors 0 and 1; matching 0, 1 and 2 | mailserver |
| G5. `TlsEngine`: `tls`'s client without I/O, over ceetls's client | sqlclient |
| G6. `SharedTlsConfig` over `ceetls_web`'s snapshot of the server configuration | mailserver |
| G7. Error values. OpenSSL's packed codes in `Handshake`, `Verify` and `Protocol` have no meaning on ceetls | everyone printing `TlsErrors.describe` |

## 2. Decision

### 2.1 Two packages in this repository

- **`ceetls_tls`** (`tls/`) gives `tls`'s API, and **`ceetls_pkey`** (`pkey/`) gives `pkey`'s.
- Both have the same types, methods and enum cases, with the same meanings. A consumer changes its dependency and `import tls.X` to `import ceetls_tls.X`, and nothing else.
- This is how `ceetls_dtls` worked for `webrtc`.
- `ceetls_tls` is built on `ceetls_web`'s configuration and I/O. It does not run a second TLS stack.

### 2.2 Where the APIs differ

The packages keep everything in §1.1 except the following:

- **Error payloads (G7).** The cases stay. Their payloads become ceetls's own:
  - `Handshake(alert)`: the alert this side sent, or the peer's plus 256, as in `ceetls_dtls`.
  - `Verify(reason)`: ceetls's verification failure. DANE's no-match stays at 65, as `tls` documents it.
  - `Protocol(alert)`.
  - `TlsErrors.describe` gives ceetls's words.

  No consumer matches on a payload's value. mailserver only constructs `Protocol(0)` itself.
- **`trustSystem`.** It is refused in an `async fn` (N0295), as in `ceetls_web`; `trustMozilla` is added. nats-ceesafe calls it only from sync code and through `Async.blocking`.
- **`minVersion`.** It is unchanged: `TlsVersion` already has only `Tls12` and `Tls13`.
- **RSA keys.** The smallest RSA key accepted is 2048 bits for TLS, and 1024 for `verifyRsaSha256` (DKIM, RFC 8301), as today.

### 2.3 The cryptography added to ceetls (G1–G4)

- **G1, Ed25519.**
  - Edwards25519 arithmetic on X25519's field code.
  - Constant-time scalar multiplication and SHA-512.
  - Verification rejects non-canonical S and points that are not canonical. This follows RFC 8032 §5.1.7's checks, and matches OpenSSL's and Go's behaviour on the Wycheproof set.
  - Keys come from PKCS #8 (RFC 8410), both the seed form and the public-key form.
- **G2, RSA key generation.**
  - The probable-prime method of FIPS 186-5 A.1.3, with e = 65537.
  - Miller-Rabin rounds per FIPS 186-5 Table B.1, and a check that p and q differ enough (|p − q| > 2^(nlen/2 − 100)).
  - CRT parameters are computed, and the key is written as PKCS #8.
  - The prime search is variable-time on candidates that are thrown away. The modular exponentiations for the chosen primes use the constant-time ladder (ADR 0005 §2.1's rule).
  - 2048, 3072 and 4096 bits are offered; anything else is `KeyError.Failed`.
- **G3, P-384 keys.**
  - Parsing from PKCS #8 and SEC 1.
  - A `SigningKey.P384` case on the server, signing with ecdsa_secp384r1_sha384. This also lets `ceetls_web` serve P-384 certificates.
- **G4, DANE (SMTP profile).**
  - The client takes TLSA records and the base domain.
  - It accepts the server if any usable record matches:
    - DANE-EE(3): the leaf certificate (selector 0) or its SPKI (selector 1), by full value or by SHA-256 or SHA-512 (matching 0, 1 or 2). The name and the dates are not checked (RFC 7671 §5.1).
    - DANE-TA(2): a certificate or key in the presented chain, which then anchors chain verification, with the name checked against the base domain (RFC 7672 §3.2).
  - PKIX-TA(0) and PKIX-EE(1) are not usable for SMTP (RFC 7672 §3.1.3). They are counted as unusable, as `Tlsa.usableForSmtp` already does.
  - `daneDepth` gives the matched depth.

### 2.4 The API over ceetls (G5, G6)

- **G5, `TlsEngine`.** It wraps ceetls's client state machine: `feed` gives it bytes, `takeOutput` takes records, and `read` returns null when it needs more input. `peerCertificate` gives the leaf's DER. This is the same as `ceetls_dtls` over the DTLS endpoint.
- **G6, `SharedTlsConfig`.** `create`, `replace` and `current` sit over `ceetls_web`'s server snapshot (`ServerConfigSource`). Connections that are already open keep the configuration they started with.

### 2.5 Order

| Step | Content | Unblocks |
|---|---|---|
| 1 | G1 Ed25519 and G3 P-384 keys; `ceetls_pkey` (everything except RSA generation) | nats-ceesafe's and httpserver's `pkey`, and cee-proxy's live (EcP256) path |
| 2 | G2 RSA key generation | mailserver's ACME, and cee-proxy's `key_type` |
| 3 | `ceetls_tls`: `TlsConfig`, `TlsStream` (connect, accept, `*Within`, mTLS), errors | nats-ceesafe, PostgresClient, iMurshisoft/api |
| 4 | G5 `TlsEngine` | sqlclient, then cee-proxy through sqlclient |
| 5 | G4 DANE and G6 `SharedTlsConfig` | mailserver |

Each step is its own PR here, and each is merged at the owner's word. After each merge I tell the sessions it unblocks, and give them the revision to test.

### 2.6 What ceetls does not do

- It does not edit CeeSafeLibs or any consumer.
- Pins move together because of N0326: a consumer that takes both `ceetls_web` (as cee-proxy does) and `ceetls_tls` must take them at one ceetls revision.
- What becomes of CeeSafeLibs' `tls` and `pkey` once nobody uses them is §4 question 4.

## 3. Testing

- **Ed25519:** RFC 8032 §7.1's vectors; Wycheproof's `ed25519_test.json`; signatures cross-checked with OpenSSL (`tools/oracles`), both ways.
- **RSA generation:**
  - Each generated key is checked: p and q are prime by an independent test (Python's `sympy.isprime`), n has the asked bit length, d·e ≡ 1 mod λ(n), and the CRT values are consistent.
  - OpenSSL reads the PKCS #8 (`openssl pkey -check`) and verifies a signature made with it.
  - Times for 2048 and 4096 bits are recorded on the M1 and on hanan.
- **P-384 keys:** OpenSSL-made keys in both forms, and a TLS 1.3 server with a P-384 certificate, tried by OpenSSL's s_client.
- **DANE:**
  - TLSA records for test chains: matching and non-matching records for 2/0/1, 2/1/1, 3/0/1 and 3/1/1, and for matching types 0 and 2.
  - Unusable records only gives `Config`; no match gives `Verify(65)`.
  - mailserver's mqueue tests.
- **`ceetls_pkey` against `pkey`:** a differential tool under `tools/`. The same keys are given to both packages; deterministic outputs (`der`, `publicKey`, RSA and Ed25519 signatures) must be equal, and ECDSA signatures must verify both ways.
- **`ceetls_tls` against `tls`:** loopback tests between the two packages, both ways, covering mTLS, IP-SAN hosts, truncation, close_notify and timeouts.
- **The consumers' own gates (§1.3).** Run by their sessions on a ceetls branch before any pin moves.
- **This repository's gates:** CI's interpreted shards, compiled tests, fmt and fuzz targets for the PKCS #8, TLSA and Ed25519 parsers.

## 4. Questions for the owner

1. **Where the packages live.** ***Recommended: in this repository, as `ceetls_tls` and `ceetls_pkey` (§2.1).***
   - The alternative is swapping the OpenSSL backend inside CeeSafeLibs' `tls` and `pkey`. Every consumer would then take the change on its next fetch, without choosing. It would also mix CeeSafeLibs' GPL with the OpenSSL exception and ceetls's MIT/Apache.
2. **The error payloads (§2.2).** ***Recommended: ceetls's alerts and reasons, keeping 65 for DANE's no-match.*** Imitating OpenSSL's codes would be guesswork, and no consumer reads them.
3. **RSA key generation in ceetls (G2).** ***Recommended: yes.*** mailserver's ACME account key is RSA-2048 on the live path. The alternative, asking mailserver to move to EcP256, is a change to mailserver's ACME and is its owner's decision.
4. **CeeSafeLibs' `tls` and `pkey` afterwards.** ***Recommended: leave them as they are until every consumer has moved, then mark them deprecated in their READMEs.*** They would not be deleted, because old pins still fetch them. That is a CeeSafeLibs change, made then at the owner's word.

## 5. Estimate

| Work | Time |
|---|---|
| Step 1: Ed25519, P-384 keys, `ceetls_pkey`, differential tool | 4 days |
| Step 2: RSA key generation | 2 days |
| Step 3: `ceetls_tls` streams and configuration | 3 days |
| Step 4: `TlsEngine` | 1 day |
| Step 5: DANE and `SharedTlsConfig` | 3 days |
| The consumers' runs (their sessions) | alongside |

About 2½ weeks.

## 6. Progress

- 2026-12-11: proposed. Requirements from nats-ceesafe-92 and cee-proxy-6a (§1.2, §1.3).
- 2026-12-11: nats-ceesafe-92 accepts §2.2's error payloads. Its conformance runs and probes do not compare the text after the colon, so the new wording needs only a touch-up in its docs. It will run nats_core (with `--sweep alloc`), the 16 conformance suites and the 20 release probes on the branches after steps 1 and 3.
- 2026-12-11: the owner accepts the ADR ("I accept ADR 0007 as recommended"). Work starts on step 1.

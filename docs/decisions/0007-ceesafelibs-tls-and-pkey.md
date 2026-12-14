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
- 2026-12-11: steps 1 and 2 (G1, G2, G3, and `ceetls_pkey`), on this branch:
  - **G1, Ed25519** (1b314ad). Extended coordinates on X25519's field. The same 64 rounds of four doublings and
    one addition chosen by masks for every scalar. Scalars modulo L use P-256's Montgomery code.
    - **Verification.** Cofactorless, as Go's and OpenSSL's are: S below L, A canonical, and [S]B − [k]A
      encoded equal to R.
    - **Tests.** RFC 8032's tests 1–3 and SHA(abc), checked against OpenSSL. All 210 Wycheproof cases (the 29
      acceptable ones, small- and mixed-order public keys, may go either way). The differential test against
      OpenSSL 4.0.1.
    - **Speed** on the M1: sign 62 µs, verify 110 µs.
  - **G3, P-384 keys** (0d646cf). PKCS #8 and SEC 1 on the named curve. The TLS 1.3 server signs with
    ecdsa_secp384r1_sha384. So does the TLS 1.2 server, which needs the client to list secp384r1 (RFC 8422 §5.1).
    OpenSSL 3.6's s_client verifies both. This is also what lets `ceetls_web` serve cee-proxy's EcP384 certificates.
  - **G2, RSA key generation** (`RsaPrivateKey.generateDer`):
    - FIPS 186-5's probable primes, with e = 65537. Candidates are sieved by 512 small primes, then tested with
      Miller-Rabin (5 rounds for 1024-bit primes, 4 for larger). |p − q| > 2^(nlen/2 − 100).
    - **Deviation from §2.3.** d is e^-1 modulo φ(n), not the smallest d modulo λ(n). It is made as (φ·k + 1)/e,
      and dP and dQ the same way, so no gcd or long division of secrets is needed. e·d ≡ 1 (mod λ(n)) and d < n
      still hold, as RFC 8017 §3.2 asks, and OpenSSL 3.6's `pkey -check` and `rsa -check` accept such keys.
    - **Checks.** Eight keys of 2048, 3072 and 4096 bits were checked outside ceetls: sympy's primality test,
      the CRT parts, OpenSSL's key check, signatures, and OpenSSL's re-encoding byte-identical to ours.
    - **Speed** on the M1: 2048 bits in 30–90 ms, 4096 bits in 0.5–1.4 s.
  - **`ceetls_pkey`** (a4047cc). `pkey`'s own tests and fixtures pass, formatted but otherwise unchanged:
    - RSA PKCS #1 v1.5 and Ed25519 signatures equal to the openssl command line's;
    - SubjectPublicKeyInfo equal to OpenSSL's;
    - 9,152 differential cases against OpenSSL 4.0.1.

    Where it differs from `pkey`, beyond §2.2:
    - RSA private keys are 2048 to 8192 bits. Verification still takes 1024-bit public keys, for DKIM, and
      smaller ones give `WeakKey`.
    - `generate(Rsa, bits)` takes 2048, 3072 or 4096; other sizes give `BadKey`, as `pkey`'s tests expect for 512.
    - `fromDer` takes PKCS #8 only. `fromPem` converts PKCS #1 and SEC 1 keys to PKCS #8, as OpenSSL does.
  - **Made public in ceetls** for the new package: `Pem.blocks` and `RsaPublicKey.fromComponentsAtLeast`.
- 2026-12-11: step 3 (`ceetls_tls`: `TlsConfig`, `TlsStream`, `TlsError`, `TlsErrors`, `TlsVersion`):
  - **Over ceetls's core, not over `ceetls_web`.** This deviates from §2.1. `ceetls_web`'s configuration maps every
    failure to web_core's `NetError` and brings web_core with it. `ceetls_tls` instead drives `ClientConnection`
    and `ServerConnection` over an `AsyncTcpStream` itself, as `ceetls_web`'s transport does. So nats-ceesafe and
    PostgresClient take no web package, and there is still only one TLS stack.
  - **Two additions to the core:**
    - `ClientConfig.setServerVerification(false)`, for `verifyPeer(false)`. PostgreSQL's `sslmode=require`,
      opportunistic SMTP and nats' `insecure` option use it. Any chain and any name are taken, but the
      handshake's signature is still checked against the leaf that was sent. Sessions made this way are bound
      apart, so a client that verifies never resumes one.
    - `ServerConfig.requireClientCertificatesFrom(TrustStore)`, for a server's `trustSystem` (nats' routes).
  - **`Verify(n)` uses OpenSSL's X509_V_ERR numbers** for ceetls's reasons (20, 10, 62, and so on). §2.2 said
    "ceetls's reason". The numbers keep the payloads consumers' logs already show, and DANE's 65 stays one of them.
  - **Tests:**
    - `tls`'s own test file passes against `ceetls_tls`: all 11 tests, leaving out hot reload and DANE (step 5)
      and `TlsEngine` (step 4).
    - 6 tests of its own.
    - `tools/tls_against_tls` passes its 12 cases against `tls` itself (OpenSSL 3), both ways: data and
      close_notify, by name and by IP address; truncation; mTLS with and without a client certificate; an
      untrusted server; and `verifyPeer(false)`.
- 2026-12-11: step 4 (G5, `TlsEngine` and `TlsCertificates.der`):
  - The engine is a thin layer over `ClientConnection`, which already does no I/O. It keeps the handshake and
    close events, and the failure that ended the session.
  - **One difference from `tls`.** `feed` processes what it is given, so a handshake failure is reported by
    `feed` as well as by the next `handshake`.
  - **Tests:**
    - `tls`'s 2 engine tests pass.
    - 2 more: DER input to `TlsCertificates.der`, and an engine without verification that still pins the
      certificate.
    - `tools/tls_against_tls` adds 2 engine cases against `tls`'s server (OpenSSL), verified and unverified. All
      14 cases pass.
- 2026-12-11: step 5 (G4 DANE, G6 `SharedTlsConfig`):
  - **Core, `x509/dane.cee`:** `DaneRecord` and `daneVerify`.
    - A DANE-EE record matching the leaf authenticates it, with no check of names or dates.
    - A DANE-TA record matching a certificate in the chain makes that certificate the anchor of the path below it.
      That path is checked as any chain is, with the name checked against the TLSA base domain.
    - A bare DANE-TA key (2 1 0) whose certificate is not sent anchors the certificate it signed. That
      certificate's dates are checked too.
    - Unusable records are passed over. No match is the new `ChainError.NoDaneMatch`, which `ceetls_tls` reports as
      `Verify(65)`.
  - **Core, `ClientConnection`:** `setDaneRecords` and `daneDepth`, for TLS 1.3 and 1.2. Sessions from a DANE
    connection are bound apart, so they never resume one that verifies by roots.
  - **Supporting changes:** `TrustStore.verify`'s leaf checks are now `checkLeaf`, which DANE shares.
    `Certificate.publicKeyInfo` is public, and `isSignedByKey` checks a signature against a bare SPKI.
  - **`ceetls_tls`:** `Tlsa`, `enableDane`, `connectDaneWithin`, `daneDepth`, and `SharedTlsConfig` (a mutex over a
    `TlsConfig`).
  - **Tests:**
    - Core: 6 tests, covering every selector and matching type, DANE-TA in the chain and as a bare key, names
      and dates, unusable records, TLS 1.3 and 1.2, and sessions.
    - `tls`'s whole test file now passes, its 5 DANE tests and hot reload included.
    - `tools/tls_against_tls` adds 7 DANE cases in which `ceetls_tls`'s client and `tls`'s (OpenSSL) client judge
      the same records against the same server, and agree in each. All 21 cases pass.
- 2026-12-11: `TlsConfig.client()` trusts Mozilla's built-in roots, not the system's bundle. cee-proxy-6a found
  that reading the bundle made `client()` blocking, so N0295 refused every async caller: sqlclient's
  `MsSqlConfig.parse` in async code, and cee-proxy's `readKv`. `tls`'s OpenSSL read its default paths lazily, out
  of the checker's sight. A CA found only in the system's bundle now needs an explicit `trustSystem`, which blocks,
  or `trustPem`.
- 2026-12-11: a server's first record that no TLS peer sends (a content type outside 20 to 23, or a version other
  than 3.x: plaintext, an SSL 2 hello) gets no alert: the new `TlsError.NotTls`, with nothing written, as Go's and
  OpenSSL's servers do. A TLS-shaped first record (an early ChangeCipherSpec, alert or data) keeps the alert
  tlsfuzzer expects. Found by
  nats-ceesafe-92: nats's conformance case "a plaintext CONNECT is dropped" expected zero bytes, and ceetls wrote
  a decode_error alert. `ceetls_tls` reports it as `Handshake(0)`, its documented "no alert sent". Alerts after a
  TLS-shaped first record are unchanged.
- 2026-12-11: what a server can report of a handshake, and TLS 1.2 clients without the extended master secret.
  Both found by nats-ceesafe's step 28, which writes nats-server's lines for a client's failed TLS handshake.
  - **The extended master secret (RFC 7627).** `TlsConfig.server()` no longer requires it of TLS 1.2 clients.
    `tls`'s OpenSSL did not require it, and neither does Go's crypto/tls. Requiring it refused LibreSSL before 3.6
    (macOS's own Python and curl), which nats-server and nats-ceesafe 1.0.0 take. Such a session uses RFC 5246's
    master secret and is never resumed (ADR 0003 §2.8, amendment 1). `TlsConfig.requireExtendedMasterSecret(true)`
    turns the requirement back on. `ceetls_web` keeps it on.
  - **The cipher suite.** `TlsStream.cipherSuite()` gives the suite's code on the wire, and
    `TlsCipherSuites.name` its IANA name, as Go's `tls.CipherSuiteName` writes it. In the core,
    `ServerConnection.cipherSuiteCode` and `ClientConnection.cipherSuiteCode` give the code for TLS 1.3 and 1.2.
  - **A refused client's certificates.** `TlsStream.acceptWithinReporting` is `acceptWithin` that, when the
    handshake fails, hands back the certificates the client presented, unverified (the core's
    `peerCertificates()` keeps them after a `PeerCertificate` failure). `TlsCertificates.subject` writes a
    certificate's subject in RFC 2253's form. With them, a server can name the certificates verification refused,
    as Go's `CertificateVerificationError` does.
  - **Tests:** `ceetls_tls` adds 3. One sends the ClientHello of macOS's Python (LibreSSL 2.8.3, captured, in
    `tls/tests/fixtures`), which gets a ServerHello by default and a handshake_failure alert when the extended
    master secret is required. The others cover the suite and its name, and a refused client's reported
    certificate and subject.
- 2026-12-12: nats-ceesafe-92 asks for the other side of the same report: a route, gateway or leaf node that dials
  and refuses the server's certificate names it in its log, as nats-server does. `TlsStream.connectWithinReporting`
  is `connectWithin` that, when the handshake fails, hands back the certificates the server presented, unverified
  (the core's `ClientConnection.peerCertificates()` already keeps them). Both reporting handshakes share one copy
  (`keepPresented`). **Test:** `ceetls_tls` adds 1, a client trusting another CA, which gets the server's leaf back.
- 2026-12-12: the client side of the first-record rule. A client whose first record from the server is not
  TLS-shaped now fails with `NotTls` and writes nothing after its ClientHello, as Go's client does (Go says "first
  record does not look like a TLS handshake" and sends no alert). nats-ceesafe found it: a leaf remote with
  `handshake_first` dials a classic hub, which answers with its plaintext `INFO`. ceetls sent decode_error, and
  `ceetls_tls` reported `Handshake(50)` where Go's line is a probe error logged at debug. It is the server's rule
  word for word: a content type outside 20 to 23, or a version other than 3.x. Go's also counts a first
  ChangeCipherSpec or application data record as not TLS; ceetls answers those with an alert, as its server does. A TLS-shaped first record keeps its alert.
  **Tests:** the core's `clientSendsNothingToWhatIsNotTls` (INFO, an HTTP answer, a content type TLS lacks,
  SSL 2's version; an empty ServerHello keeps decode_error). `ceetls_tls`'s `plaintextServerHearsNothingMore` (a
  server answering INFO hears nothing more, and the connect fails with `Handshake(0)`).
- 2026-12-12: `ceetls_tls`'s client takes a TLS 1.2 server without the extended master secret, as `tls`'s OpenSSL
  client did (ADR 0003 §7, 2026-12-12); `requireExtendedMasterSecret(true)` refuses it again. Found by a trial move of
  mailserver: outbound STARTTLS to a LibreSSL 2.8.3 MX failed, so opportunistic delivery went out in plaintext.
  The same trial found that ceetls refuses an EC key with explicit curve parameters, which LibreSSL 2.8.3's
  `openssl req -newkey ec` writes. That refusal stays, as in Go's crypto/x509 (RFC 5480 asks for a named curve); a
  test that makes keys that way needs `-pkeyopt ec_param_enc:named_curve`.
- 2026-12-12: `ceetls_web`'s client takes a TLS 1.2 server without the extended master secret too, as web_tls's
  OpenSSL client did (ADR 0003 §7, the second 2026-12-12 entry).
- 2026-12-13: `TlsCertificates.notAfter(der)` gives a certificate's notAfter in seconds since 1970, beside `subject`,
  for nats-ceesafe's `/varz` `tls_cert_not_after` (nats-server reports the leaf's NotAfter). `tls`'s OpenSSL API had
  no such call; it is an addition, not a difference. **Test:** `certificateNotAfter` (localhost.pem's
  2126-10-11T22:11:07Z; a cut certificate is an error).
- 2026-12-14: `TlsStream.peerCertificate(out)` and `peerCertificateCount()`, beside `hasPeerCertificate`, give the
  peer's own certificate (DER) and how many it presented, on either side, as `ServerConnection.peerCertificate`
  does for the engine; and core's `Certificate.subjectAttributes()` and `subjectAltNames()` give the subject's
  attributes (RDN index, OID, tag, value) and the subjectAltName's GeneralNames as encoded. They are for
  nats-ceesafe's `verify_and_map`, which matches the client's email, DNS and URI names and its subject, formatted as
  Go does, against user names; nats logs when there is more than one peer certificate. Additions, not differences.
  **Tests:** `roundTripLargePayload` and `requiresClientCertificate` (the certificate each end sees through the
  stream is the other's, byte for byte), `subjectAttributesInDerOrder` and `subjectAltNamesInDerOrder` (a
  multi-valued RDN, T61String and IA5String values, and nine names of six kinds).

# ADR 0003 — Stage 3: parity with `web_tls`

**Status:** accepted 2026-12-07 (the owner: "I accept ADR as written"): §4's five answers as recommended. Proposed the same day. Amended 2026-12-10 (§7): the extended master secret may be made optional by a server. **Builds on:** ADR 0001 (the plan; stage 1's cryptography, merged in #1) and ADR
0002 (stage 2's TLS 1.3 server and `ceetls_web`, merged in #2). **Scope:** this repository. CeeSafe.Web does not
change in this stage (§2.1).

## 1. Context

### 1.1 What ADR 0001 asks of stage 3

| Contents | Done when |
|---|---|
| The client and chain checking against the system's roots, RSA, TLS 1.2, client certificates, P-384 | `web_tls`'s 21 tests pass on ceetls |

ADR 0001 estimated 4 to 6 weeks. It also left one decision to this ADR: how `web_tls` chooses between OpenSSL and
ceetls, "either a build option, or a second package with the same surface".

### 1.2 What `web_tls` is

The facts here are from CeeSafe.Web at ceb684c, the revision `ceetls_web` depends on.

- **Size:** 1 064 lines of CeeSafe and a 1 397-line C shim over OpenSSL 3.
- **Public types:** `TlsConfig`, `TlsAcceptor`, `TlsConnector`, `TlsTransport`, `TlsSplit`, `TlsSession` and
  `TlsSetupError`.
- **`TlsConfig`:**
  - `server(chainPem, keyPem)` and `client()`;
  - `trustPem` and `trustSystem`;
  - `setAlpn` and `setCipherSuites13`;
  - `addName`, `removeName`, `reload` and `rotateTicketKeys`;
  - `requireClientCertificates(rootsPem)` and `requestClientCertificates(rootsPem)`;
  - `clientCertificate(chainPem, keyPem)`;
  - `writeKeyLog(path)` (the SSLKEYLOGFILE format);
  - `quicContext()`, which returns OpenSSL's raw `SSL_CTX` for `web_quic`.
- **`TlsTransport`:**
  - `accept`, `connect` and `connectResuming(session)`;
  - `session()`, `resumed()`, `version()` (0x0303 or 0x0304) and `failure(out)`;
  - `split()`, which gives a reader and a writer that work at once;
  - `peerIdentity` for web_transport's server: the client certificate's DER, its subject and its names, as text.
- **Versions:** TLS 1.2 and 1.3, with renegotiation and compression off.
- **Roots, by platform:**
  - **Linux and macOS:** `trustSystem` uses OpenSSL's default locations.
  - **Windows:** the system store.
  - **Android:** the system's root directories, plus Mozilla's list built into the shim (`roots_mozilla.pem`, 118
    roots).
- **Users:** `web_quic`, five CeeSafe.Web examples, and applications: cee-proxy, cosmostore, httpclient,
  CeeSupport, iMurshisoft and CeeUI's apps.

### 1.3 What its 21 tests need

| File | Tests | What they need of ceetls |
|---|---|---|
| `tls.cee` | 9 | handshake and echo; ALPN; an IP address checked against the SAN; bad certificates failing closed (expired, not yet valid, wrong host, a bad signature, an unknown root); a handshake deadline; plaintext and truncated handshakes; an oversized record; bad configurations |
| `stage4.cee` | 6 | SNI, past 64 names; reloading; tickets across one key rotation; client certificates, required and requested; the identity reaching the handler |
| `sendfile.cee` | 3 | sending ranges of a file, past 4 GiB, and a file that ends early |
| `roots.cee` | 2 | Mozilla's roots loading as trust, ISRG Root X2 among them |
| `split.cee` | 1 | reading and writing at once |

Every test certificate is ECDSA P-256, except ISRG Root X2, which is P-384 with SHA-384. **No test needs RSA or
TLS 1.2.** Both are in ADR 0001's list for real peers, not for the tests: most public chains are signed with RSA,
Let's Encrypt's ISRG Root X1 among them, and some servers still speak only TLS 1.2.

### 1.4 What ceetls has

- **Cryptography:** SHA-256 and SHA-384, HMAC and HKDF, AES-GCM, ChaCha20-Poly1305, X25519, and P-256 ECDH and
  ECDSA (sign and verify).
- **The TLS 1.3 server:** sans-I/O, with tickets, SNI and ALPN.
- **PEM, and a DER reader:** enough to take a key and the leaf's public key.

Missing:
- the client;
- an X.509 reader and chain checker;
- P-384;
- RSA;
- TLS 1.2;
- client certificates on either side.

## 2. Decision

### 2.1 How `web_tls` chooses ceetls

`ceetls_web` gets `web_tls`'s public API: the same type names, functions and errors. Two functions are left out:
- `quicContext`, which is OpenSSL's, and stage 4's to replace;
- `opensslVersion`.

The done criterion is `web_tls`'s 21 test files, copied into `web/tests` with `import web_tls` changed to
`import ceetls_web`, passing unchanged otherwise.

How CeeSafe.Web then switches is left to an ADR of CeeSafe.Web's own, after stage 3. A build option inside
`web_tls` would mean CeeSafe.Web carrying both implementations before ceetls has replaced OpenSSL everywhere.
`web_quic` still needs OpenSSL until stage 4. Until then an application switches by changing one dependency and
one import.

### 2.2 Two halves

Stage 3 is the largest stage so far. It splits where the tests do:

- **3a, to the 21 tests:**
  - an X.509 reader and chain checker;
  - P-384;
  - RSA verification;
  - the TLS 1.3 client;
  - client certificates on both sides;
  - the system's roots;
  - the rest of `web_tls`'s API.
- **3b, the rest of parity:**
  - TLS 1.2, server and client;
  - RSA signing, for servers with RSA certificates.

Each half ends merged, with its tests, as stages 1 and 2 did.

### 2.3 X.509 (`ceetls.x509`)

- **The reader:** DER, strict. A certificate is refused when:
  - its lengths are not minimal;
  - it has an unknown critical extension;
  - its version is not 3, or not 1 for an old root.

  It reads:
  - the issuer and subject;
  - the validity times;
  - the public key (P-256, P-384, or RSA from 2048 to 8192 bits);
  - basicConstraints, keyUsage and extendedKeyUsage;
  - subjectAltName, and nameConstraints;
  - the authority and subject key identifiers.
- **Path building:** from the leaf, through the certificates the peer sent, to a trusted root.
  - It follows candidates by name and key identifier, and tries the next one when a path fails. A cross-signed
    intermediate then works whichever root the client has.
  - It stops at 8 certificates, and after 64 signature checks in all.
- **The checks:**
  - every signature;
  - validity at the current time;
  - CA:TRUE and keyCertSign on each issuer;
  - pathLenConstraint;
  - nameConstraints;
  - serverAuth or clientAuth in extendedKeyUsage, when present;
  - the name: a DNS name against the SAN's DNS names, with one leading wildcard label (RFC 6125); an IP address
    against the SAN's IP addresses only. The subject's CN is never used.
- **Signatures:** ECDSA P-256 and P-384 with SHA-256 or SHA-384; RSA PKCS#1 v1.5 and PSS with SHA-256, SHA-384 or
  SHA-512. SHA-1 and MD5 are refused.
- **Revocation:** none, as `web_tls` today (OpenSSL checks none by default). See §4.3.
- **Allocation:** the chain checker allocates for the certificates it holds. Every failure is an error with a
  reason (`ChainError`), which `failure(out)` reports as text.

### 2.4 The cryptography

- **P-384:**
  - field arithmetic in Montgomery form on 6 limbs, written as P-256's is;
  - ECDSA sign (RFC 6979) and verify;
  - ECDH, for the secp384r1 group and ECDSA P-384 certificates.

  The constant-time rule of ADR 0001 §4 applies: wrapping operations, the branch-free scan, the timing test.
- **RSA verification:** public exponent only. It handles no secrets, so it needs no constant time, which makes
  plain big-number arithmetic enough. It covers PKCS#1 v1.5 (the DigestInfo compared whole, never parsed) and PSS
  (RFC 8017 §9.1.2).
- **RSA signing, in 3b:**
  - constant-time Montgomery multiplication with a fixed window;
  - CRT, with the result checked against the public key before it is sent (the fault attack on CRT);
  - blinding;
  - PSS for TLS 1.3, and PKCS#1 v1.5 for TLS 1.2's ServerKeyExchange.

  It gets its own timing targets.
- **SHA-512:** for RSA's and PSS's SHA-512, beside the existing SHA-384, which shares its compression function.

### 2.5 The TLS 1.3 client

- **Shape:** sans-I/O, as the server is: `ClientConnection`, with the same `feed`, `takeOutput`, `read` and `write`.
- **The ClientHello:**
  - x25519 and secp256r1 key shares (x25519 first), with secp384r1 also offered in supported_groups;
  - the three suites;
  - SNI (not for an IP address), ALPN, and a ticket when resuming.
- **What it accepts:** a HelloRetryRequest, compatibility mode, and the server's KeyUpdate.
- **Signatures in CertificateVerify:** ECDSA P-256 and P-384, and RSA-PSS.
- **Sessions:** `TlsSession` holds a ticket and its secret.
  - It is used once (RFC 8446 §C.4).
  - Its lifetime is respected.
  - The connection it resumes checks the same server name.
- **RFC 8448's traces** are replayed from the client's side: §3, §4 and §5, and §6 (client authentication), which
  ADR 0002 left to this stage.

### 2.6 Client certificates

- **The server:**
  - sends a CertificateRequest when `requestClientCertificates` or `requireClientCertificates` is set, listing
    the roots' subjects in certificate_authorities (2026-12-12, as Go);
  - checks the client's chain against the given roots, with clientAuth;
  - checks its CertificateVerify.

  A missing certificate:
  - with "require": certificate_required;
  - with "request": an anonymous connection with an empty `peerIdentity`.
- **The client:** answers with its `clientCertificate` chain, or an empty Certificate. It also sends an empty
  Certificate when the server's certificate_authorities do not name the chain's issuer (2026-12-12, as Go).
- **`peerIdentity`:** the leaf's DER, and the subject and names as text in `web_tls`'s format, so that
  handlers see the same strings.

### 2.7 The system's roots

`trustSystem` reads the platform's bundle, and adds Mozilla's list built in, as `web_tls` does on Android. The
list is generated into a `.cee` file by a tool, and its date is recorded.

| Platform | Where |
|---|---|
| Linux | the first that exists of `/etc/ssl/certs/ca-certificates.crt` (Debian, Ubuntu, Alpine), `/etc/pki/tls/certs/ca-bundle.crt` (Fedora, RHEL), `/etc/ssl/ca-bundle.pem` (openSUSE), `/etc/ssl/cert.pem` |
| macOS, FreeBSD | `/etc/ssl/cert.pem` (128 roots on this machine) |
| Android | `/apex/com.android.conscrypt/cacerts`, else `/system/etc/security/cacerts` |
| Windows, iOS | Mozilla's list only (§4.2) |

### 2.8 TLS 1.2, in 3b

- **The suites:** ECDHE-ECDSA and ECDHE-RSA, with AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305 (RFC 5289,
  RFC 7905).
- **The rest:**
  - extended master secret required (RFC 7627), unless a server turns that off (§7);
  - no renegotiation;
  - session tickets (RFC 5077) under the same ticket keys as 1.3;
  - SNI and ALPN.
- **Downgrade protection:** a TLS 1.3 server that negotiates 1.2 sets RFC 8446 §4.1.3's downgrade sentinel in its
  random, and the client checks it.
- **Left out:** RSA key exchange, CBC, static DH and every export or anonymous suite.

### 2.9 The rest of `web_tls`'s API

- **`split`:** both halves share the connection behind an `AsyncMutex`, held only while sealing or opening, never
  across I/O.
- **`writeKeyLog`:** the NSS key log format, with the five TLS 1.3 secrets, and CLIENT_RANDOM for 1.2.
- **`setCipherSuites13`:** OpenSSL's names, as now in `ceetls_web`.
- **`version`, `failure` and `resumed`:** as `web_tls` documents them.

## 3. Testing

- **X.509:**
  - x509-limbo (C2SP's path-validation suite), the cases within §2.3's scope;
  - `web_tls`'s certificates;
  - generated chains: cross-signed, name-constrained, and over the limits.
- **P-384 and RSA:**
  - Wycheproof's vectors: ECDSA P-384, ECDH secp384r1, RSA PKCS#1 v1.5 and PSS verification, and RSA signing (3b);
  - the differential test against OpenSSL extended to P-384 and RSA.
- **The client:**
  - RFC 8448 §3 to §6 from the client's side;
  - interop with `openssl s_server` on every suite, group and signature, HelloRetryRequest, resumption and client
    certificates;
  - by hand, real servers: Let's Encrypt's, Cloudflare's, Google's and GitHub's, recorded in the progress section.
    CI does not depend on the network.
- **TLS 1.2 (3b):**
  - interop with `openssl s_server` and `s_client`;
  - curl forced to 1.2;
  - tlsfuzzer's TLS 1.2 scripts, run once by hand as in stage 2.
- **Fuzzing:**
  - the stage 2 generator extended to the client (server flights mutated);
  - a second generator for the X.509 reader and chain checker;
  - a million inputs each in CI.
- **Constant time:**
  - P-384 and RSA signing added to the scan and the timing test;
  - the client's Finished comparison.
- **Done:** `web_tls`'s 21 tests pass on `ceetls_web`, compiled; the allocation sweep is clean; and CI's interop job
  covers the client.

## 4. Questions for the owner

1. **The licence.** ADR 0001 §5 asked for a decision before stage 2, and none was made, so COPYING still holds GPL
   v2. Stage 3 makes ceetls a replacement for `web_tls`, so the licence decides who can switch: cee-proxy,
   httpclient, iMurshisoft and CeeUI's apps would all link it.

   For comparison:
   - CeeSafe.Web is GPL v2 with an OpenSSL exception, and an MPL file;
   - rustls is Apache 2.0, MIT or ISC;
   - BoringSSL's new code is ISC.

   *Recommended: Apache 2.0 or MIT (dual, as rustls is), decided now, before applications depend on it. This is
   the owner's call; the ADR records it.*
2. **Windows and iOS roots.** Reading the system store needs the platform's C APIs: crypt32 on Windows, and the
   Security framework on iOS and macOS. ceetls has no C. Without them, roots that an administrator or user added
   are not seen, and on macOS that includes the Keychain's. *Recommended: Mozilla's list on Windows and iOS in
   stage 3, as `web_tls` does on Android. Platform stores later, through CeeSafe's host services, if an
   application needs them.*
3. **Revocation.** OCSP stapling and CRLs are not checked today. *Recommended: none in stage 3, matching
   `web_tls`. Revisit if an application asks.*
4. **The split into 3a and 3b.** *Recommended as §2.2: 3a reaches the 21 tests, and 3b adds TLS 1.2 and RSA
   signing. If TLS 1.2 is not needed (every peer an application talks to speaks 1.3), 3b shrinks to RSA signing.
   Most applications here talk to their own servers and to large APIs, and nearly all of those speak 1.3. The
   exceptions are older payment and government gateways; which of yours need 1.2 decides this.*
5. **How CeeSafe.Web switches.** *Recommended as §2.1: `ceetls_web` with `web_tls`'s API, and the switch in
   CeeSafe.Web left to its own ADR after stage 3.*

## 5. Estimate

| Part | Time |
|---|---|
| **3a** | |
| P-384, and RSA verification with SHA-512 | 5 days |
| The X.509 reader and chain checker, with x509-limbo | 6 days |
| The TLS 1.3 client, against RFC 8448 from the client's side | 5 days |
| Client certificates, both sides | 2 days |
| System roots, and the rest of `web_tls`'s API in `ceetls_web` | 3 days |
| `web_tls`'s 21 tests, interop, fuzzing, timing | 3 days |
| **3b** | |
| RSA signing, constant time | 4 days |
| TLS 1.2, server and client | 6 days |
| Interop, tlsfuzzer, fuzzing | 2 days |

3a is about 5 weeks and 3b about 2½: 7 to 8 weeks in all, more than ADR 0001's 4 to 6. The X.509 checker and RSA
signing carry the risk.

## 6. Progress

- 2026-12-07: accepted.
  - The licence is now Apache 2.0 or MIT, at the user's option: `LICENSE-APACHE` and `LICENSE-MIT` replace
    `COPYING`.
  - The DER reader taken from cee-proxy's `cp_tls` in stage 2 is the owner's own code, and comes under the same
    licence.
  - Next: 3a, starting with SHA-512, P-384 and RSA verification (§2.4).
- 2026-12-07: SHA-512, on SHA-384's engine (FIPS 180-4's examples and the padding's edges).
- 2026-12-07: P-384, ECDH and ECDSA (§2.4), as P-256 on six limbs.
  - RFC 6979 §A.2.6's key and signatures match.
  - Wycheproof's 1 574 P-384 cases pass (ECDH, and ECDSA as DER and raw).
  - The assembly scan finds no new branch.
  - The timing test passes (max |t| 2.31 on arm64, 10 000 samples).
- 2026-12-07: RSA verification (§2.4): PKCS#1 v1.5 and PSS, with SHA-256, SHA-384 and SHA-512, for 2048 to 8192
  bits.
  - Wycheproof's 4 172 cases pass: 3 107 PKCS#1 v1.5 cases in twelve sets, and 1 065 PSS cases in eight. Each
    PKCS#1 set's one acceptable case, a DigestInfo without its NULL, is refused.
  - A 2049-bit key, made for the test and signed by OpenSSL, covers PSS's encoding one byte shorter than the
    modulus.
  - The key is built from its modulus and exponent. Reading it from DER comes with the X.509 reader.
- 2026-12-07: the X.509 reader (§2.3): `src/x509/der.cee`, a strict DER reader, and `src/x509/certificate.cee`.
  - Its fields, signature verification by an issuer, and the name checks (one leading wildcard label; IP addresses
    only against the SAN's).
  - Tested on web_tls's certificates, an RSA CA with an RSA-PSS leaf, and altered DER.
- 2026-12-07: path building and the chain checks (§2.3): `TrustStore` (anchors from DER or PEM) and `verify`.
  - Path building: a depth-first search over the anchors and the peer's certificates. It follows the subject and
    key identifiers, falls back when a path fails, and stops at 8 certificates or 64 signatures.
  - The checks: validity, CA and keyCertSign, pathLen, extendedKeyUsage, the leaf's digitalSignature, DNS and IP
    name constraints, and the host or IP address. A self-issued leaf that is itself an anchor is taken, as OpenSSL
    takes it.
  - Anchors may carry signature algorithms ceetls does not verify, since their own signatures are never checked.
  - Tested on web_tls's failure cases and on generated chains, which `openssl verify` judges the same way.
- 2026-12-07: x509-limbo (§3), at b12423782a88, run by `tools/limbo.py` and in CI.
  - 9 739 of its 9 807 cases are in scope. Left out: CRLs, ML-DSA, directoryName and policy constraints, other
    depth limits, and the checks limbo marks pedantic.
  - 9 711 agree. The 28 that differ are listed with their reasons in `tools/limbo_known.txt`:
    - two where ceetls is stricter: a TLS leaf's keyUsage must have digitalSignature;
    - the rest where it is as lenient as OpenSSL: missing key identifiers, the CN never used, underscores in DNS
      names.
  - Limbo found the following, now fixed:
    - a wildcard SAN under an excluded subtree (CVE-2025-61727);
    - self-issued intermediates counted toward pathLen and name constraints;
    - an unreadable certificate beside the path failing the chain;
    - constraints on other name types not refusing such names;
    - no budget on name comparisons (2048 × 2048 in nc-dos);
    - 16 peer certificates were too few for BetterTLS's path building (now 64);
    - keyCertSign on a non-CA, name constraints in a leaf, a CA with an empty subject, empty subtrees, and
      critical key identifiers.
- 2026-12-07: the TLS 1.3 client (§2.5): `src/tls/client.cee`, with `ClientConfig`, `ClientConnection` and
  `TlsSession`.
  - What it does:
    - it offers x25519 and secp256r1 shares and lists secp384r1;
    - it takes a HelloRetryRequest and compatibility mode;
    - it checks the chain with `TrustStore.verify` and the CertificateVerify (ECDSA P-256 and P-384, RSA-PSS);
    - it takes ALPN, record_size_limit and KeyUpdate;
    - it keeps up to four tickets as sessions, each consumed by the connection that offers it.
  - RFC 8448 from the client's side:
    - §3, §5 and §7 byte for byte, from its ClientHello on;
    - §4 up to the server's Finished, since §4's client also sends 0-RTT data. Its PSK binder, computed from the
      ticket of the §3 replay, is the trace's.
    - The trace tests give it the trace's ClientHellos, whose extensions (NSS's) it does not build itself.
    - They also give it the trace's 1024-bit RSA key in place of a chain.
  - Against ceetls's server, and against OpenSSL's `s_server` (`tools/client_interop.py`, in CI): 40 cases, all
    passing:
    - every suite on every group, with RSA-2048, P-256 and P-384 certificates;
    - a HelloRetryRequest, ALPN, an IP address, and resumption;
    - wrong names, an unknown issuer and an expired certificate, all refused.
- 2026-12-07: client certificates on both sides (§2.6).
  - The server:
    - `requireClientCertificates` and `requestClientCertificates` take the roots as PEM;
    - in a full handshake it sends a CertificateRequest listing the schemes it verifies;
    - it checks the client's chain (clientAuth) and its CertificateVerify;
    - a missing certificate gets certificate_required when one is required, and goes on anonymously when one is
      only requested;
    - `peerCertificates` gives the chain.
  - A ticket carries the client's leaf, so a resumption keeps the identity. A ticket from an anonymous connection
    does not resume where certificates are required.
  - The client: `setCertificate` (P-256, as the server's keys are until RSA signing in 3b). It answers with it when
    the server takes ECDSA P-256, and with no certificate otherwise.
  - Certificate and CertificateVerify handling is shared by the two sides (`src/tls/certificates.cee`).
  - Tests:
    - RFC 8448 §6 byte for byte from both sides. The server is given the client's 1024-bit RSA key; the client
      verifies §6's P-256 server certificate for real.
    - Against the server: web_tls's client certificate, a missing one (required and requested), one from an
      unknown issuer, one without clientAuth, and across a resumption.
    - OpenSSL's `s_server -Verify` takes the client's certificate, also with resumption, and refuses a client
      without one.
    - The server against OpenSSL's `s_client -cert` comes with `ceetls_web`'s API, which configures it.
- 2026-12-07: the system's roots and Mozilla's list (§2.7).
  - `TrustStore.addSystem` reads the first bundle of §2.7's list that exists, else Android's root directories.
    `TrustStore.addMozilla` adds the list built in, and `ClientConfig.trustSystem` adds both.
  - A root already held is not added twice.
  - The list is web_tls's own, curl's extract of Mozilla's data as of 2026-11-05 (118 roots), generated into
    `src/x509/mozilla_roots.cee` by `tools/mozilla_roots_to_cee.py`, which records its date and SHA-256.
  - 117 of the 118 load: e-Szigno TLS Root CA 2023 has a P-521 key, which ceetls does not have. ISRG Root X2 is
    among them.
  - Reading a certificate now checks an RSA key's modulus and exponent without making the key (its Montgomery
    constants), which waits until a signature is verified. Loading the list interpreted went from minutes to 16
    seconds.
- 2026-12-07: `web_tls`'s API in `ceetls_web`, and its 21 tests passing on it (§2.1, §2.9).
  - `ceetls_web` now has `web_tls`'s types: `TlsConfig`, `TlsAcceptor`, `TlsConnector`, `TlsTransport`, `TlsSplit`,
    `TlsSession` and `TlsSetupError`, with its functions and errors. `CeeTlsConfig` and `CeeTlsAcceptor` are gone;
    the https example uses the new names.
  - A server's configuration changes on a copy that replaces the whole, as in stage 2. The lock is held only to
    take the configuration or swap in the next, with `tryLock`, since async code calls both; a version number makes
    a change that raced another start again.
  - `peerIdentity` gives the leaf's DER, its subject as OpenSSL's RFC 2253 form, and its names as
    `GENERAL_NAME_print` writes them, checked against OpenSSL's output on a certificate made to be awkward
    (`Certificate.subjectText`, `namesText`).
  - Failures are classified as `web_tls` classifies OpenSSL's: a chain that did not verify is `Certificate`, an
    alert from the peer `Alert`, our own refusal `Handshake` before the handshake ends and `Protocol` after it.
  - `version()` is 0x0304, `failure(out)` gives the alert or the chain's reason as text, and `session()` gives the
    latest ticket the server sent.
  - Changes to ceetls that the tests found:
    - `close()` on a connected connection now ends only the writing (RFC 8446 §6.1): the peer's records still
      read. `web_tls`'s client reads the server's end after its own close_notify.
    - `addName` takes host names only (letters, digits, hyphens and dots), as `web_tls` does.
    - `ServerConfig.setAlpnFallback`: with no protocol in common, go on without ALPN, as servers on OpenSSL do,
      instead of no_application_protocol. Off by default; `ceetls_web` turns it on, since `web_tls`'s test expects it.
    - `TlsSession.copy`, and `alertCode` made public.
  - The tests are `web_tls`'s files unchanged, except `bad_configurations`, which loses its three lines on
    `opensslVersion`. They run in CI. `roots.cee` reads `web/c/roots_mozilla.pem`, a copy of `web_tls`'s.
- 2026-12-07: `writeKeyLog` (§2.9).
  - ceetls: `setKeyLogging` on `ServerConfig` and `ClientConfig`; their connections keep NSS key log lines for the
    five TLS 1.3 secrets (both handshake traffic secrets, both application traffic secrets, the exporter secret),
    which `takeKeyLog` gives out.
  - `ceetls_web`: `TlsConfig.writeKeyLog(path)` turns it on, and refuses a file it cannot open with `BadSetting`.
    Each connection appends its lines after the handshake, on a worker thread (`Async.blocking`).
  - Tests: the server's lines for RFC 8448 §3 carry the trace's own secrets; a client's lines equal its server's;
    no lines without the setting; in `ceetls_web`, both sides' files agree, and an unopenable path is refused.
  - Every function of `web_tls`'s API that §2.1 keeps is now in `ceetls_web`.
- 2026-12-07: the client and X.509 fuzzed (§3).
  - `fuzzClientInput` (tests/tls_client_fuzz_tests.cee) turns stage 2's generator on the client: the seeds are
    RFC 8448's five server flights, each fed to a client replaying its side of the trace, so mutations reach every
    client state. The invariants are the server's (an alert on every error, `Closed` after it, bounded buffers),
    plus at most 1 MiB written and no write after close.
  - `fuzzX509` (tests/x509_fuzz_tests.cee) mutates the DER of four chains that verify (web_tls's server and client
    certificates, a leaf through an intermediate, an RSA-PSS leaf): whatever still parses must give its text and
    answer names without panicking, and a chain whose bytes changed must never verify.
  - `mutate` now takes a pool of flights, so both TLS fuzzers share it; the trace tests' §5, §6 and §7 clients are
    helpers both use.
  - CI's fuzz job runs a million inputs of each (timeout 180 minutes). 200 000 of each, seed 11, found nothing:
    the client's run sent alerts 10, 20, 22, 47, 50, 70, 80, 109 and 110, and 1 900 unchanged chains verified.
  - Both fuzzers pass the allocation sweep at 40 inputs, and pass interpreted.
- 2026-12-07: real servers, by hand (§3). `python3 tools/client_interop.py --real <host>…` runs the client against
  each host on port 443, trusting the system's roots (macOS's keychain export), on each TLS 1.3 suite and then
  with a second connection offering the first one's ticket.
  - letsencrypt.org, www.cloudflare.com, www.google.com and github.com: every suite connected, with the chain
    checked and the name matched, ALPN http/1.1 chosen, and the response read.
  - Resumption: Cloudflare and Google resumed. Let's Encrypt sent no ticket, and GitHub declined the one offered,
    as both do for OpenSSL 3.5's s_client too.
  - The harness had a race: a server that closes TCP right after its close_notify left an end-of-stream frame
    for the next connection to read. A close is now acknowledged (0xffffffff), and the tool drains to it.
  - The client's Finished is compared with `ConstantTime.equal`, as the server's is, so the branch-free scan
    covers it.
- 2026-12-07: 3b begins, on branch stage-3b (3a is PR #3). RSA signing (§2.4).
  - `RsaPrivateKey` (src/crypto/rsa_sign.cee): from RSAPrivateKey (PKCS#1) or PKCS#8, 2048 to 8192 bits.
    - The private operation is constant time: Montgomery multiplication with a masked final subtraction, and a
      fixed 4-bit window whose table entry is selected by a scan.
    - It uses CRT, with the base blinded by r^e and unblinded modulo each prime by r^(p - 2), so no gcd branches.
    - Every signature is checked with the public key before it is given out.
    - Both primes use the larger one's limb count, so a 2049-bit key (primes of 1025 and 1024 bits) works.
    - Loading checks p·q = n and the ranges of dP, dQ and qInv, then signs 2 (unblinded) and verifies it.
  - `signPkcs1`, and `signPss` with a random salt as long as the digest. The PKCS#1 v1.5 encoding and MGF1 are
    shared with verification.
  - TLS 1.3: a certificate's key may be RSA (`PRIVATE KEY`, or `RSA PRIVATE KEY`), on the server and the client.
    It signs its CertificateVerify with the first of rsa_pss_rsae_sha256, sha384 and sha512 that the peer offers.
    A P-256 key still signs with ecdsa_secp256r1_sha256.
  - Tests:
    - Wycheproof's rsa_pkcs1_{2048,3072,4096}_sig_gen sets: 77 cases on SHA-2, each signature equal byte for
      byte.
    - A 2049-bit key: OpenSSL's PKCS#1 v1.5 signature, and a PSS known answer computed apart (Python) and
      verified by OpenSSL; damaged keys are refused.
    - TLS: an RSA server (PKCS#8 and PKCS#1 keys) and an RSA client certificate, against ceetls's own client
      and server.
    - Interop: `s_client` verifies the server's RSA-PSS under each of the three hashes, and `s_server`
      verifies an RSA client certificate (44 cases in all).
  - Constant time:
    - The timing targets `rsa-sign` (two keys, the digest fixed) and `rsa-sign-message` (one key, the digest
      fixed or random): |t| 2.03 and 2.78 with 10 000 samples, 2048 bits, arm64.
    - The scan lists the Montgomery functions and the private operation. Clang's branches there are on limb
      counts and loop bounds only, and the table scan compiles to `csel`.
  - A 2048-bit signature takes some 5 to 6 ms, compiled. Interpreted it is slow: some 30 s at 2048 bits and
    three minutes at 4096. Wycheproof's signing tests run two cases each (some 11 minutes at 4096 bits), and the cases sign with PKCS#1 v1.5 only.
  - The interpreted run of the 8192-bit verification tests: six exited with status 1 when run six at a time. The
    one tried alone passed (184 s), so the cause looks like the load, not the code.
- 2026-12-07: TLS 1.2 (§2.8), server and client: src/tls/tls12.cee, server12.cee and client12.cee, reached from the
  TLS 1.3 code once the hellos say TLS 1.2.
  - The record layer: AES-GCM with its 4-byte salt and the sequence number as explicit nonce (RFC 5288), and
    ChaCha20-Poly1305 with TLS 1.3's nonce (RFC 7905). The PRF is P_SHA256, or P_SHA384 for AES-256-GCM's suites.
  - The suites: ECDHE-ECDSA and ECDHE-RSA with AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305, on x25519,
    secp256r1 and (the client) secp384r1. The server prefers AES-128-GCM, then AES-256-GCM, then ChaCha20.
  - Signatures: the server signs its ServerKeyExchange with ECDSA (SHA-256 or SHA-384) or RSA, PSS first, else
    PKCS#1 v1.5. The client verifies those and P-384's. SHA-1 is neither made nor taken.
  - The extended master secret is required on both sides (handshake_failure without it). Renegotiation is answered
    with a no_renegotiation warning. TLS_FALLBACK_SCSV gets inappropriate_fallback.
  - Tickets (RFC 5077): the server seals the master secret under the TLS 1.3 ticket keys, with a version byte of
    its own, so neither version resumes the other's. The client keeps them as `TlsSession`s, which it offers in
    session_ticket with a session ID of its own.
  - Downgrade protection: the server's random ends with DOWNGRD 01 whenever it speaks TLS 1.2, since it speaks
    1.3. The client refuses that sentinel, and DOWNGRD 00, with illegal_parameter.
  - Client certificates (§2.6) in TLS 1.2 as in 1.3.
    - The server's CertificateRequest lists ECDSA, RSA-PSS and PKCS#1 v1.5 schemes.
    - The CertificateVerify signs the handshake's messages themselves, which both sides keep until it is sent.
    - A required certificate that is missing gets handshake_failure, TLS 1.2 having no certificate_required.
    - Tickets carry the client's leaf, as in TLS 1.3.
  - The key log has a CLIENT_RANDOM line for a TLS 1.2 connection. `version` gives 0x0303.
  - `ServerConfig.setTls12` and `ClientConfig.setTls12` turn it off; it is on at first, as in web_tls.
  - Tests:
    - The PRF against the RFC 5246 vector posted to the TLS list, and P_SHA384 computed apart (Python).
    - The client, offering TLS 1.2 alone (a test hook), against the server: every suite, the RSA certificate,
      resumption, ALPN and the key log. The server's refusals. The client's refusal of the sentinel.
    - tools/interop.sh: `s_client -tls1_2` on every suite, group and signature scheme, both certificates; curl
      forced to TLS 1.2; resumption; the fallback, no-EMS and renegotiation refusals.
    - tools/client_interop.py: `s_server -tls1_2` with RSA, P-256 and P-384 certificates on every suite and group,
      resumption, ALPN, PKCS#1 v1.5, P-256 and RSA client certificates; servers without the extended master
      secret or with SHA-1 are refused (84 cases in all).
    - tools/interop.sh: `s_client` presenting a client certificate to a server that requires one (the https
      example's fourth argument), in TLS 1.3 and 1.2, and refused without one.
    - The fuzzers: a whole TLS 1.2 connection, the client's records seeding the server's fuzzer and the server's the
      client's.
    - tlsfuzzer's TLS 1.2 scripts, run by hand: three faults found and fixed (ec_point_formats in the ServerHello,
      server names that are not DNS names, an empty extensions list); the run is in `docs/tlsfuzzer.md`.

- 2026-12-11: `trustSystem` blocks, where web_tls's did not appear to (found by cosmostore's trial move). web_tls
  reads the system's bundle inside OpenSSL's C, where the checker cannot see it. ceetls_web reads it in CeeSafe
  (§2.7), so an async fn that calls `trustSystem` is refused with N0295 (the call may block).
  - **Documented** on `TlsConfig.trustSystem` and `ClientConfig.trustSystem`: async code builds the configuration
    in `Async.blocking`, or calls the new `trustMozilla`.
  - **`trustMozilla`** (`TlsConfig` and `ClientConfig`; not in web_tls) trusts Mozilla's list built in and nothing
    from the system. It reads no file, so async code may call it. A host whose own CAs are only in the system's
    bundle still needs `trustSystem` or `trustPem`.
  - **Tests:** `mozilla_roots_are_trusted_in_async_code` (ceetls_web, an async test, at least 100 roots). The same
    test with `trustSystem` fails the check with N0295. `mozillaRootsAlone` (the core).

- 2026-12-12: certificate_authorities in the CertificateRequest (§2.6), as Go's crypto/tls (found by
  nats-ceesafe's route TLS against nats-server).
  - **The difference.** A Go server lists its ClientCAs' subjects. A Go client whose chain none of them issued
    sends an empty Certificate, and the server fails with "client didn't provide a certificate". ceetls's list was
    empty, so a Go client sent such a chain anyway and ceetls refused it in verification. The handshake failed
    either way, but with another reason and other reported certificates.
  - **The server** lists each client root's subject once, in TLS 1.3's certificate_authorities extension
    (RFC 8446 §4.2.4) and TLS 1.2's list (RFC 5246 §7.4.4). The list is built when the roots are set
    (`ServerConfig.clientAuthorities`). It is left empty when it would pass 65533 bytes, and the RFC 8448 trace
    tests send none.
  - **The client** reads the list, in either version. When the list is not empty and no certificate of its chain
    names one of the listed subjects as its issuer, it answers with no certificate, as Go's
    `SupportsCertificate` decides. A malformed list is a decode_error.
  - **Tests:** the list's bytes; an unlisted issuer withheld (requested: anonymous; required:
    certificate_required) in TLS 1.3 and 1.2. A server listing nothing still refuses an unknown issuer.
    `ceetls_tls`'s reporting test now uses a CA with the test CA's name and another key
    (`fixtures/impostorca.pem`). By hand: Go 1.27's client against the https example reads the CA, sends nothing
    from a stranger, and gets certificate_required; on main it sent the stranger's chain and got unknown_ca.

## 7. Amendment 1: the extended master secret, optional on a server's word (2026-12-10)

The owner, 2026-12-10, on the switch recommended here: "Yes, add the switch as recommended."

- **Why.** §2.8 requires the extended master secret (RFC 7627) of every TLS 1.2 peer. OpenSSL's server does not:
  it takes a client without it. cee-proxy's trial on `ceetls_web` found clients that do not send it, all refused
  with handshake_failure: macOS's LibreSSL 2.8.3 and 3.3.6 (its curl and Python), and so old TLS 1.2-only stacks
  generally. A reverse proxy moving from OpenSSL to ceetls would lock them out.
- **Decision.** `ServerConfig.setRequireExtendedMasterSecret(on)`, and `TlsConfig`'s in `ceetls_web`, **on by
  default**, so §2.8 holds unless a server turns it off. Off, a client without it connects with RFC 5246 §8.1's
  master secret, and the ServerHello does not carry the extension.
- **What stays closed.** The triple handshake (the attack RFC 7627 answers) needs renegotiation or resumption
  across connections. Renegotiation is refused already (§2.8). A session without the extended master secret is
  never resumed: it gets no ticket and no session ID, and a ticket offered with a ClientHello that lacks the
  extension is not taken (a full handshake follows, as RFC 7627 §5.3 asks). Sessions with it resume as before.
- **The client** still requires it of servers: no server ceetls has met lacks it, and nothing asks for a switch.
- **Tests.** A unit test (the first flight without the extension and without a ticket, when optional), and
  `tools/interop.sh` (where OpenSSL has `-no_ems`): three suites without it, SHA-256 and SHA-384 PRFs, nothing to
  resume. By hand: macOS's LibreSSL curl gets 200 with it off and is refused with it on.
- **Found on the way.** interop.sh's existing no-EMS check exited the script under `set -e` (s_client's failure
  is the substitution's status), unseen because CI's OpenSSL 3.0 skips it; it now takes the status.
- **2026-12-12: the client side.** The client's requirement now has a switch too:
  `ClientConfig.setRequireExtendedMasterSecret(on)`, **on by default**, so the core keeps §2.8 as it was.
  - **Why.** Moving mailserver from CeeSafeLibs' `tls` to `ceetls_tls` (ADR 0007), its outbound SMTP did not get
    TLS from a mail server on LibreSSL 2.8.3 (macOS's Python, in its conformance suite's fake MX). That server has
    no extended master secret. OpenSSL's client takes such a server, and so does Go's. ceetls refused it: an
    opportunistic delivery fell back to plaintext, and an MTA-STS or DANE delivery failed. A mail server delivers to
    whatever MX a domain has, old stacks included.
  - **Off,** a TLS 1.2 server without it is taken with RFC 5246 §8.1's master secret. The session is never kept
    (its ticket is dropped), and a resumption whose ServerHello lacks it is refused with handshake_failure (RFC 7627
    §5.3). The client offers the extension either way.
  - **`ceetls_tls`** (ADR 0007) turns it off for its clients, as `tls`'s OpenSSL client takes such servers, and its
    `requireExtendedMasterSecret` now applies to clients too. `ceetls_web` is unchanged.
  - **Tests.**
    - The core's `tls12WithoutExtendedMasterSecret`, against a server that never agrees (a test-only
      `replayWithoutEms`): refused by default; taken when optional, with the same key log on both sides, data both
      ways and no session kept.
    - `tools/client_interop.py`: against OpenSSL's `s_server -no_ems`, two connections with data and no
      resumption. It is skipped where OpenSSL lacks `-no_ems`, as CI's 3.0 does; the unit test covers CI.
    - By hand: `ceetls_tls` over STARTTLS to the LibreSSL fake MX.
- **2026-12-12: `ceetls_web`'s client too.** `TlsConfig.client()` turns the requirement off, as `ceetls_tls` does,
  and `setRequireExtendedMasterSecret` now applies to a client's configuration as well (before connections share
  it). web_tls's OpenSSL client takes such servers, so the earlier entry's "`ceetls_web` is unchanged" left a gap
  for every program moved from web_tls.
  - **Found by** moving iMurshisoft's api, whose ZATCA and mail clients are web_client over `ceetls_web`. Its
    HTTPS path reached `tls-v1-2.badssl.com:1012` (TLS 1.2, no extended master secret) only after this change;
    curl and OpenSSL reach it.
  - **Tests.** `ceetls_web`'s `bad_configurations` sets it both ways on a client. The core's
    `tls12WithoutExtendedMasterSecret` covers the handshake. By hand, api's client path: the TLS 1.2 site and
    example.com reached; expired, self-signed, wrong-host and untrusted-root certificates refused.

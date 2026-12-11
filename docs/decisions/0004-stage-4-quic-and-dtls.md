# ADR 0004 — Stage 4: QUIC's TLS and DTLS 1.2

**Status:** accepted 2026-12-07 (the owner: "I accept the ADR as written"): §4's five answers as recommended. Proposed the same day. Amended 2026-12-10 (§7): HTTP/3 on `ceetls_quic`, at the owner's word. **Builds on:** ADR 0001 (the plan), ADR 0002 (the TLS 1.3 server) and ADR 0003
(parity with `web_tls`; 3b, TLS 1.2, is PR #4). **Scope:** this repository. CeeSafe.Web and CeeSafeLibs do not
change in this stage (§2.1); one addition to CeeSafe's lib/std is asked for (§2.5, §4 question 2).

## 1. Context

### 1.1 What ADR 0001 asks of stage 4

> | 4 | QUIC's TLS interface for `web_quic`, and DTLS 1.2 for `webrtc` | 3 to 4 weeks | `web_quic`'s and `webrtc`'s tests pass on ceetls |

These are the last two users of OpenSSL in ADR 0001 §1.1, beside CeeSafeLibs' `tls` and `pkey`, which ADR 0001
leaves to their own owners.

### 1.2 What `web_quic` is

- **The package:** CeeSafe.Web's `packages/web_quic` (0.6.0): about 2 200 lines of CeeSafe over CeeSafeLibs'
  `ngtcp2` package. That package is ngtcp2 1.26.0, vendored, with its OpenSSL backend (`crypto/ossl`) and
  `c/quic_shim.c`, 1 476 lines (Web ADR 0014).
- **Its TLS:** a `QuicTls` made from `web_tls`'s `TlsConfig`, which is an OpenSSL `SSL_CTX`. The shim makes an
  `SSL` per connection and hands it to ngtcp2's OpenSSL backend, which drives OpenSSL's QUIC TLS API (3.5 or later).
- **The shim's contract (Web ADR 0014 §3.4):** CeeSafe is never called from C. ngtcp2's callbacks queue events,
  and CeeSafe drains the queue after every call.
- **0-RTT:** on when configured (Web ADR 0014 §3.7, amendment 9). Tickets come from `web_tls`'s ticket keys, with a
  replay window.
- **Its tests:** 27, in 9 files: loopback handshakes, 0-RTT held and replayed, Retry tokens, migration, resets,
  closing, and a server serving files.

### 1.3 What ngtcp2 asks of a crypto backend

ngtcp2 has no TLS of its own. A backend (`crypto/ossl/ossl.c`, 1 307 lines) gives it:

- **Cryptography, called for every packet:** AEAD seal and open (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305),
  the header-protection mask (AES-ECB of one block, or ChaCha20), HKDF on SHA-256 and SHA-384, and randomness.
  ngtcp2's `shared.c` builds Initial secrets, Retry tokens, stateless reset tokens and key updates on these.
- **The handshake:** `ngtcp2_crypto_read_write_crypto_data` takes CRYPTO frames' bytes at an encryption level,
  runs TLS, and gives back handshake bytes (`ngtcp2_conn_submit_crypto_data`) and secrets, which it installs
  (`ngtcp2_crypto_derive_and_install_*_key`). The quic_transport_parameters extension goes both ways.
- **When:** synchronously, inside `ngtcp2_conn_read_pkt` and `ngtcp2_conn_write_pkt`. ngtcp2 checks for new keys
  as soon as a callback returns, and replays the packets it buffered for want of them (`ngtcp2_conn.c`,
  `conn_process_buffered_handshake_pkt`, `conn_process_buffered_protected_pkt`). Keys installed after the call
  returns would leave those packets until the next datagram.

### 1.4 What `dtls` and `webrtc` are

- **`dtls`** (CeeSafeLibs, 588 lines): OpenSSL's DTLS 1.2 behind a sans-I/O `DtlsEndpoint`: `create`, `feed`,
  `advance`, `tick`, `close`, `takeDatagram`, `peerFingerprint`, `srtpKeys`.
  - One suite, ECDHE-ECDSA-AES128-GCM-SHA256.
  - A self-signed P-256 `DtlsCertificate` made per call (RFC 8827 §6.5), with its SHA-256 fingerprint.
  - The server's cookie exchange (HelloVerifyRequest).
  - use_srtp with SRTP_AES128_CM_HMAC_SHA1_80, and the SRTP keys from the exporter, "EXTRACTOR-dtls_srtp"
    (RFC 5764 §4.2).
  - Any peer certificate is accepted; the application checks its fingerprint against the SDP.
  - 2 tests.
- **`webrtc`** (CeeSafeLibs, 1 138 lines): ICE, DTLS, SRTP and SDP put together; 4 tests.

### 1.5 What ceetls has

- **TLS 1.3, server and client:** HelloRetryRequest, tickets under rotating keys, client certificates, ALPN, SNI.
  Early data is skipped, never accepted (ADR 0002 §4, "revisit with QUIC in stage 4").
- **TLS 1.2, server and client:** ECDHE with the AEAD suites, the RFC 5246 PRF, the extended master secret,
  tickets (PR #4).
- **The cryptography:** AES-GCM through lib/std's `Aes128Gcm` and `Aes256Gcm`, which expose GCM only, not the
  block cipher. ChaCha20 as a bare stream, kept for QUIC's header protection (ADR 0001 §6). Poly1305, HKDF, SHA-2,
  X25519, P-256 and P-384, and RSA.
- **No X.509 writer:** ceetls reads certificates and checks chains, but does not make them.

## 2. Decision

### 2.1 How the users choose ceetls

As in ADR 0003 §2.1, this repository carries the packages, and the users switch by their own decisions later.

- **`ceetls_dtls`:** `dtls`'s API over ceetls, so that `webrtc` switches by changing one dependency.
- **`ceetls_quic`:** an ngtcp2 crypto backend over ceetls, with `web_quic`'s API. It takes `ceetls_web`'s
  configuration where `web_quic` takes `web_tls`'s. How it shares code with `web_quic` is §4 question 3.

### 2.2 Two halves

- **4a, DTLS 1.2.** All of it is CeeSafe, it needs nothing from outside this repository, and it is the smaller
  half.
- **4b, QUIC.** It needs the AES block cipher in lib/std (§2.5), and C in the bridge to ngtcp2 (§2.4).

Each half ends merged, with its tests, as the stages before it did.

### 2.3 QUIC's TLS interface (`ceetls.tls`, RFC 9001)

The TLS 1.3 core gains a QUIC mode, beside the record mode, on both sides.

- **No records.** Handshake messages go in and out per encryption level (Initial, Handshake, 1-RTT). Secrets go out
  per level and direction, and the caller derives the packet keys (RFC 9001 §5).
- **quic_transport_parameters (0x39):** the caller's go out opaque, and the peer's come back opaque. A peer
  without them gets missing_extension (§8.2).
- **What QUIC removes:**
  - no ChangeCipherSpec, and no compatibility mode (§8.4);
  - no KeyUpdate message: QUIC updates its own keys (§6);
  - no EndOfEarlyData (§8.3);
  - ALPN is required; a peer without a common protocol gets no_application_protocol (§8.1).
- **0-RTT:**
  - The server accepts early data, which the stage 2 core only skips. Tickets carry max_early_data_size
    0xffffffff (§4.6.1).
  - Replay is bounded as `web_tls` bounds it (Web ADR 0014 §3.7): a time window, and a bounded set of the ticket
    identities seen in it.
  - The client sends early data with a ticket. The session keeps what 0-RTT needs to resume: the suite, ALPN, and
    the server's transport parameters, which are opaque to ceetls.
  - Early data over TCP stays off. `web_tls` does not offer it.

### 2.4 The bridge to ngtcp2 (`ceetls_quic`)

ngtcp2's backend is C, and it calls for TLS and cryptography synchronously (§1.3). Three ways to answer it:

| | A. Leaf exports (proposed) | B. Deferred TLS | C. QUIC in CeeSafe |
|---|---|---|---|
| How | a C backend calls `@export` functions of ceetls, each of which returns without calling C | ngtcp2's callbacks queue CRYPTO data, and CeeSafe runs TLS after `read_pkt` returns | no ngtcp2 |
| C ↔ CeeSafe | C calls CeeSafe, never re-entrantly | CeeSafe calls C only, as today | none |
| Works with ngtcp2 as released | yes | no: buffered packets wait for the next datagram (§1.3), unless ngtcp2 is patched | — |
| Size | a backend of about 800 lines of C, and about 300 of exports | the same backend, and a patched ngtcp2 to keep | a QUIC stack: months, and a new one to audit |

**A is proposed.** Web ADR 0014 refused C-to-CeeSafe calls because a callback could re-enter ngtcp2. Leaf exports
cannot: each takes byte buffers, does cryptography or one TLS step, and returns. The C backend then makes the ngtcp2
calls itself (submit, install keys).

- **What is C:** the backend (`crypto/ceetls.c`, in the shape of ngtcp2's other backends) and the shim's TLS half.
  ceetls's own sources stay CeeSafe; the C is ngtcp2's glue, in a `trusted` package as `web_quic` is.
- **Allocation:** the exports allocate through CeeSafe, so the allocation sweep and the leak check reach them.
- **Errors:** a TLS alert becomes ngtcp2's CRYPTO_ERROR, 0x100 plus the alert (§4.8).

### 2.5 The AES block cipher

QUIC's header protection for the AES suites is AES-ECB of one 16-byte sample (RFC 9001 §5.4.3). lib/std's GCM
types cannot give it, since GCM's counter blocks end in a counter, and a sample is any 16 bytes.

- **Proposed:** lib/std adds `Aes128` and `Aes256`, with `encryptBlock`, over the same AES-NI, ARMv8 and
  constant-time fallback code as the GCM types. That is a CeeSafe ADR of its own; §4 question 2 asks.
- **Otherwise:** ceetls writes a bitsliced constant-time AES in CeeSafe. That is about a week of work, and much
  slower than the instructions.

### 2.6 DTLS 1.2 (`ceetls.tls`, RFC 6347)

On TLS 1.2's handshake, which PR #4 adds:

- **The record layer:** an epoch and a 48-bit sequence number in each record, explicit; a replay window of 64
  (§4.1.2.6); records that do not open are dropped, not fatal (§4.1.2.7).
- **Handshake messages:** message_seq, fragment offset and length; fragmented to fit the MTU (`dtls`'s 1 200); and
  reassembled, out of order.
- **Flights:** each flight is retransmitted on a timer, from 1 s, doubling to 60 s (§4.2.4). `tick` drives it, as
  `dtls` does today.
- **The server's cookie:** HelloVerifyRequest, with a cookie that is an HMAC of the client's address and hello
  under a key that rotates (§4.2.1).
- **use_srtp (RFC 5764):** SRTP_AES128_CM_HMAC_SHA1_80, and the keys from the exporter (RFC 5705) on the TLS 1.2
  PRF.
- **The suite:** ECDHE-ECDSA with AES-128-GCM only, as `dtls` offers. The extended master secret is required:
  Chrome and Firefox send it.
- **Certificates:** `ceetls_dtls` makes a self-signed P-256 certificate, so ceetls gains a small X.509 writer:
  one name, a validity, a P-256 key, and an ECDSA signature. Its fingerprint is SHA-256 over the DER. A peer's
  certificate is checked only for its signature on the handshake; the fingerprint is the application's to compare.

### 2.7 What is not in stage 4

- DTLS 1.3 (RFC 9147): neither browser requires it for WebRTC.
- DTLS's other suites, and SRTP's AEAD profiles.
- Early data over TCP.
- Switching CeeSafe.Web or CeeSafeLibs: their own decisions, after stage 4.

## 3. Testing

- **The QUIC interface:**
  - RFC 9001 Appendix A's Initial packets, client and server, byte for byte: secrets, keys, header protection;
  - a handshake between ceetls's client and server in QUIC mode, with and without 0-RTT and HelloRetryRequest.
- **`ceetls_quic`:**
  - `web_quic`'s 27 tests;
  - interop with ngtcp2's own client and server (OpenSSL backend), and curl's HTTP/3;
  - the quic-interop-runner's handshake, resumption, zerortt, retry and keyupdate cases, run once by hand as Web
    ADR 0014 amendment 7 ran them.
- **DTLS:**
  - `dtls`'s 2 tests and `webrtc`'s 4, on `ceetls_dtls`;
  - interop with OpenSSL's DTLS (`s_server -dtls1_2` and `s_client -dtls1_2`), with loss, reordering and
    duplication injected;
  - by hand, a WebRTC call with Chrome and with Firefox through `webrtc`, recorded in the progress section.
- **Fuzzing:**
  - the server fuzzer gets QUIC-mode and DTLS scenarios;
  - the client fuzzer gets the same;
  - a million inputs each in CI.
- **The AES block:** FIPS 197's vectors, and Wycheproof's where they apply, if lib/std's is new (§2.5).
- **Throughout:** compiled, interpreted, and under the allocation sweep, as before.

## 4. Questions for the owner

1. **The bridge.** *Recommended as §2.4: A, a C backend over leaf exports.* It reverses Web ADR 0014's "CeeSafe is
   never called from C" for one package, and only for calls that cannot re-enter ngtcp2.
2. **The AES block cipher.** *Recommended: lib/std's `Aes128` and `Aes256` with `encryptBlock`, under a CeeSafe ADR
   (§2.5).* ceetls then waits on it for 4b. 4a goes first and does not wait.
3. **Code shared with `web_quic`.** `web_quic`'s CeeSafe is about 2 200 lines, and only its TLS half changes. Two
   ways:
   - a copy of `web_quic` in `ceetls_quic`, with the TLS half replaced, as `ceetls_web` stands beside `web_tls`
     (simple, but two copies to keep);
   - or a seam in `web_quic` that takes either TLS, a change in CeeSafe.Web.

   *Recommended: the copy now, and the seam in CeeSafe.Web's own ADR when it switches, which then deletes the
   copy.*
4. **The order.** *Recommended as §2.2: DTLS first (4a), then QUIC (4b).* ADR 0001 lists QUIC first, but DTLS
   needs nothing from outside.
5. **DTLS's extended master secret.** *Recommended: required, as for TLS 1.2.* Both browsers send it. A WebRTC peer
   that does not would be refused.

## 5. Estimate

| Part | Time |
|---|---|
| **4a** | |
| The DTLS record layer, fragmentation, reassembly and retransmission | 5 days |
| The cookie exchange, use_srtp, the exporter, and the X.509 writer | 3 days |
| `ceetls_dtls`; `dtls`'s and `webrtc`'s tests; OpenSSL interop with loss; the browsers | 3 days |
| **4b** | |
| QUIC mode in the TLS 1.3 core, both sides, and RFC 9001's vectors | 4 days |
| 0-RTT, both sides, with the replay window | 4 days |
| The ngtcp2 backend and the leaf exports | 5 days |
| `ceetls_quic`, `web_quic`'s 27 tests, interop and the runner | 4 days |
| Fuzzing, both halves | 2 days |

4a is about 2 weeks, and 4b about 3½, not counting lib/std's AES. That is 5 to 6 weeks in all, more than ADR
0001's 3 to 4. The risk is in the bridge, and in 0-RTT's replay window.

## 6. Progress

- 2026-12-07: proposed, on branch stage-4 (from stage-3b, which is PR #4), and accepted. 4a (DTLS) begins.
- 2026-12-07: 4a's code (branch stage-4):
  - `selfSignedP256` (`src/x509/write.cee`): version 3, one common name, a validity, ECDSA with SHA-256. ceetls's
    reader and OpenSSL take it.
  - `DtlsConnection` (`src/tls/dtls.cee`): DTLS 1.2 as §2.6 has it, without I/O, the time given by the caller.
    - Records: the epoch and sequence number, a replay window of 64; records that do not open, or come in another
      epoch, are dropped.
    - Handshake messages: fragmented to fit 1 200 bytes, reassembled in any order up to 8 messages ahead.
    - Flights: sent again on a timer from 1 s doubling to 60 s, or when the peer sends its last flight again.
    - The cookie: an HMAC of the client's random under a key of the server's.
    - Both sides present a certificate; the server asks for the client's and requires it.
    - `exportKeyingMaterial` is RFC 5705's exporter on the TLS 1.2 PRF.
  - `ceetls_dtls` (`dtls/`): `dtls`'s API over it.
    - `dtls`'s 2 tests pass as they are.
    - `webrtc`'s 4 pass on it, by hand, with its dependency and its one `import dtls` changed to `ceetls_dtls`. A
      dependency cannot be renamed (N0322), so switching `webrtc` changes those two lines, not one.
  - Tests:
    - a handshake in memory; a lost flight sent again at 1, 3 and 7 s; 12 seeds of a network that loses one
      datagram in four, doubles one in eight, and reorders the rest;
    - the fuzzer (`tests/dtls_fuzz_tests.cee`): a replayed handshake's datagrams mutated and fed to a fresh client
      and server. 30 000 inputs a side, clean, and a third of them still connect;
    - `tools/dtls_interop.py`: OpenSSL 3.6's `s_server` (with and without `-listen`) and `s_client`, both ways, with
      ceetls losing none, or 1 in 2, 3 or 4 of its datagrams: 12 of 12, with the same SRTP keying material on both
      sides and each side's certificate seen by the other.
  - The browsers, by hand: a call between `cee-peer` (Marivil's CeeUI tools, built on `webrtc` over `ceetls_dtls`) and
    a page in Chrome and in Firefox, each both as DTLS client and as DTLS server. Each reported DTLS 1.2 (FEFD),
    TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 and SRTP_AES128_CM_HMAC_SHA1_80, and audio crossed both ways:
    `cee-peer` heard Chrome's 440 Hz tone, and each browser received `cee-peer`'s. Firefox's own tone stayed silent
    without a click, but its packets came and opened.
  - Left: `cee-peer` on ceetls still links OpenSSL's libcrypto, for CeeSafeLibs' `srtp`, which is not stage 4's.
- 2026-12-07: 4a merged (PR #5, 457767a), after PR #4 (stage 3b). lib/std's AES block cipher (§2.5, §4 question 2)
  is CeeSafe's ADR 0329, accepted as written and released in ceesafec 0.95.68: `Aes128` and `Aes256`, `create` and
  `encryptBlock`. 4b waits on nothing more.
- 2026-12-08: 4b's first step (branch stage-4b), QUIC's mode in the TLS 1.3 core (§2.3, `src/tls/quic.cee`):
  - `ServerConnection.createQuic(config, transportParameters)` and `ClientConnection.createQuic(config, host,
    session, transportParameters)`. Handshake bytes go through `feedHandshake(level, bytes)` and
    `takeHandshake(level)` per `QuicLevel`. Bytes at a level other than the reading one get unexpected_message.
  - Each traffic secret goes out once through `takeQuicSecret()`, with its level and direction. The client gives
    both Handshake secrets at the ServerHello, since QUIC acknowledges the server's Handshake packets.
  - quic_transport_parameters (0x39) goes out opaque in the ClientHello and EncryptedExtensions. One missing from
    the peer gets missing_extension (§8.2). ALPN is required both ways (§8.1): `createQuic` refuses a client
    configuration without it, and a server without a common protocol sends no_application_protocol even with
    `setAlpnFallback`.
  - The rest of QUIC's rules:
    - no records, no ChangeCipherSpec, and no compatibility mode: a non-empty legacy_session_id gets
      illegal_parameter (§8.4);
    - no KeyUpdate (unexpected_message, §6);
    - no alert bytes: the error is the alert;
    - no application data through TLS;
    - TLS 1.3 only.
  - `tests/quic_tests.cee`: a handshake (four secrets a side, in QUIC's order, each direction's equal on both
    sides; the parameters cross; the ticket comes at the 1-RTT level), a resumption, a HelloRetryRequest, ALPN's
    refusals, and the refusals above. They pass compiled, interpreted and under `--sweep alloc` (843 runs).
  - Next: 0-RTT (§2.3), then the ngtcp2 backend and `ceetls_quic` (§2.4).
- 2026-12-08: 4b's second step, 0-RTT (§2.3, RFC 9001 §4.6):
  - **Switches:** `ServerConfig.setQuicEarlyData` and `ClientConfig.setQuicEarlyData`, both off at first.
  - **Tickets:** a QUIC server's tickets carry early_data with max_early_data_size 0xffffffff, and the SHA-256 of the
    connection's early data context (`ServerConnection.setEarlyDataContext`: the transport parameters RFC 9000
    §7.4.1 names, and the application's settings). Ticket versions are now 4 and 5, so older tickets no longer open
    and their clients do a full handshake.
  - **Acceptance:** the server takes early data only when all of these hold:
    - the ticket is the client's first PSK and allows early data;
    - its context and ALPN protocol match;
    - there was no HelloRetryRequest;
    - its age is within 10 s of the server's (RFC 8446 §8.3);
    - the configuration has not taken that ticket before (§8.2).
  - **The record of taken tickets:** an `Arc<Mutex<EarlyDataRecord>>` that a configuration's copies share. It
    holds at most 16 384 tickets, each for two windows; when full it refuses early data. A handshake takes it with
    `tryLock`, since the handshake runs in async code (ceetls_web's), where `lock` may not wait. If another
    connection holds it, the early data is refused, and the client sends it again at 1-RTT. This replaces web_quic's
    OpenSSL single-use cache. The remaining replay is RFC 9001 §9.2's: a copy that arrives before the client's own.
  - **Client:** it offers 0-RTT on a resumption whose ticket allows it and whose ALPN protocol it still speaks. The
    EarlyData write secret comes with the ClientHello, and the server's EarlyData read secret comes first among
    its own. The client refuses an acceptance with another ticket, suite or protocol (illegal_parameter), and a
    QUIC ticket whose max_early_data_size is not 0xffffffff.
  - **Session:** `TlsSession` keeps the server's transport parameters, `transportParameters()`, as RFC 9000 §7.4.1
    remembers them.
  - **Fixed:** the client's obfuscated ticket age is a wrapping sum. It had been `+`, which panics on overflow.
  - **Tests:** `quicEarlyData` and `quicEarlyDataRefusals` cover:
    - acceptance with equal secrets;
    - a replay, both to the same configuration and to a copy;
    - another context, 0-RTT off, a stale ticket, and a HelloRetryRequest;
    - a client that does not offer it.
- 2026-12-08: 4b's third step, the ngtcp2 backend and `ceetls_quic` (§2.4), in `quic/`:
  - **Vendored:** `tools/vendor_ngtcp2.py --from <CeeSafeLibs>` copies ngtcp2 1.26.0 (its lib and the crypto
    library's shared.c), checking the tarball's SHA-256 in CeeSafeLibs' README, and writes `quic/upstream/README.md`
    with each file's SHA-256, the wrappers in `quic/c/vendor`, and the manifest's `c` list. There is no OpenSSL.
  - **Backend** (`quic/c/ceetls_crypto.c`): ngtcp2's crypto interface, over CeeSafe exports in `quic/src/tls.cee`.
    The AEADs, header protection, HKDF and random bytes come from lib/std. The handshake goes to the core's
    `feedHandshake`. Each connection's TLS is an entry on the heap, which its `QuicConnection` owns. The C knows the
    entry by its address, so there is no shared table and no lock. A static `Mutex` would panic under the allocation
    sweep, since it allocates its lock at first use.
  - **Transport parameters:** TLS needs them at the ClientHello, but ngtcp2 completes a server's only at the
    Handshake key. The backend encodes a server's early, adding the two fields ngtcp2 adds later: its first
    connection ID and the client's chosen version. When ngtcp2 hands them over, the two encodings must match.
  - **ceetls_quic:** web_quic's CeeSafe code and shim (CeeSafe.Web `packages/web_quic`), with the TLS half
    replaced. `QuicTls` holds `ceetls_web`'s configurations (`TlsConfig.serverConfiguration`,
    `clientConfiguration`, `keyLogFile`). A ticket is `TlsSession.encode` plus ngtcp2's 0-RTT transport
    parameters. The key log is written from the TLS step.
  - **Core additions:** `TlsSession.encode`, `decode` and `disallowEarlyData`; `ClientConfig.copy`; each
    `QuicSecret` carries its suite.
  - **Tests:** web_quic's 25 tests, unchanged except where OpenSSL showed:
    - the version test;
    - the tests of a ClientHello in two datagrams. These use a client whose ALPN list is long, standing in for
      OpenSSL's X25519MLKEM768 key share.
- 2026-12-08: 4b's interop (§3), with `tools/quic_interop.py`:
  - **`h3`:** curl 8.19's HTTP/3 against CeeSafe.Web's examples/h3 on ceetls_quic, with Homebrew's curl over
    ngtcp2 1.25 and OpenSSL 3.6. The script copies ceetls_web and ceetls_quic as web_tls and web_quic, builds the
    example with a `[patch]` naming them (CeeSafe ADR 0174), and runs CeeSafe.Web's `tests/interop/curl_h3.py`.
    It passed **10 of 10**: GET, 8 MiB, three requests on one connection, four in parallel, a 3 MB echo, 405,
    HEAD, and 50 connections in turn, with the certificate verified against the test CA. CeeSafe.Web is only
    read.
  - **`probe`:** ceetls_quic's client (`quic/examples/probe`) against public HTTP/3 servers, verified with the
    system's roots: a full handshake and a ticket, then a resumption offering 0-RTT where the ticket allows it.
    **5 of 5** passed:
    - Cloudflare (quiche), Google and Meta (mvfst) resumed and accepted 0-RTT;
    - nginx and LiteSpeed resumed. Their tickets allow no early data, so it was not offered.
  - **Retries:** Cloudflare, and Google once in six, sometimes answer a resumption with a full handshake. Their
    anycast can send the second connection to a machine that cannot open the ticket. A wrong binder would fail the
    handshake instead, so each server gets three tries.
  - **Not done:** ngtcp2's own example client and server, and the quic-interop-runner. Both need sources or
    images that are not on this machine or hanan, and so a download.
  - **Test count:** web_quic now has 26 tests, not 27. ceetls_quic runs 25, without the OpenSSL version test.
- 2026-12-08: 4b's fuzzing (§5's last row) and RFC 9001's vectors (§3):
  - **Vectors:** `quic/tests/rfc9001.cee` checks RFC 9001 Appendix A byte for byte through the backend's exports,
    the functions ngtcp2 calls for every packet:
    - A.1's Initial secrets, keys, IVs and header protection keys, with the labels;
    - A.2's 1200-byte client Initial and A.3's server Initial, protected from their plaintext and opened again;
    - A.4's Retry integrity tag, with §5.8's key and nonce derived from its fixed secret;
    - A.5's ChaCha20-Poly1305 short-header packet.
  - **The core's half:** `tests/quic_fuzz_tests.cee` records two conversations whose sides replay recorded
    randomness: a full handshake, and a resumption with 0-RTT accepted. It feeds fresh replaying servers and
    clients mutated messages in random pieces. The mutations change, cut, grow, drop, repeat and reorder
    messages, and move them to another level. The invariants:
    - no panic;
    - an error closes the side, and the side takes no more input;
    - at most 1 MiB of output, and secrets of 32 or 48 bytes;
    - a side that is done chose h3, has the peer's parameters, and accepted 0-RTT only on a resumption.
    8000 inputs with seed 7 broke none; 1716 of them still completed a handshake.
  - **The bridge's half:** `quic/tests/fuzz.cee`. An Initial's keys come from its destination ID alone, so the
    fuzz opens a real Initial and mutates the TLS message in its CRYPTO frames. A ClientHello's mutations land
    inside quic_transport_parameters 60% of the time; ngtcp2 decodes those through the backend. The fuzz then
    protects the packet again and feeds it to a fresh server; the ServerHello side does the same to a fresh client.
    Every connection must still answer or fail cleanly, with datagrams within size. Two runs of 2000 inputs a
    side (seeds 3 and 11) broke nothing; about a quarter of the ClientHellos and 40% of the ServerHellos were
    still taken.
  - **Found and fixed:** the allocation sweep of the bridge's fuzz found that a connection ngtcp2 had failed could
    still be asked for a datagram. The case was a failed allocation while reading a client's Initial: no Initial
    write key was installed, so ngtcp2's `conn_write_handshake_pkt` failed an assertion and aborted the process
    from a safe call. The shim (`c/quic_shim.c`) now keeps the error that ended a connection: in `read_pkt`, in
    `handle_expiry`, or a fatal one from a write. After it, `qs_read`, `qs_write`, `qs_handle_expiry` and
    `qs_migrate` return that error; only `qs_close`'s CONNECTION_CLOSE is still written. web_quic's shim has the
    same gap, which is CeeSafe.Web's to fix.
  - **A lesson:** ngtcp2 asserts that its clock never goes back (`conn_update_timestamp`), an abort rather than an
    error. A caller of `QuicConnection` must keep `now` monotonic. QuicServer does, from `Clock.monotonicNanos`.
- 2026-12-08: 4b's interop with ngtcp2's own client and server (§3), with `tools/quic_interop.py`:
  - **The programs:** ngtcp2 1.26.0's examples, from the release tarballs (SHA-256 `7804aa0f…` for ngtcp2 and
    `228e17f5…` for nghttp3, as CeeSafe.Web recorded them), built on macOS with Homebrew's OpenSSL 3.6.4 and libev
    4.33. `osslclient` and `osslserver` are upstream's (h3). `osslhqclient` and `osslhqserver` use the hq-interop codec
    and are built by hand: upstream wires that codec only for wolfSSL. CeeSafe.Web's docs/milestones/M10.md has the
    client's commands; the server's add `-I../third-party`, `http.cc`, `siphash.cc` and `libhttp-parser.la`.
  - **`hq`:** `osslhqclient` against CeeSafe.Web's examples/hq on ceetls_quic, with its tests/interop/quic.py:
    **13 of 13**. The checks: transfers of 1000 B and 5 MB and edge sizes, 32 MiB at 108 MiB/s, 250 streams on one
    connection, loss of 10% each way and 25% both ways, refused paths, 200 connections in turn and 20 at once.
  - **`ngtcp2-h3`:** `osslclient` against examples/h3 with tests/interop/h3.py: **11 of 11**. The checks: GET of
    8 MiB, a 3 MB POST echoed, 405, 150 requests on one connection, loss each way and both, and 200 and 20
    connections.
  - **`ngtcp2-servers`:** ceetls_quic's client (`quic/examples/probe`, which now takes the roots to trust and
    the ALPN) against `osslserver` and `osslhqserver`, each with and without Retry (`-V`). **4 of 4**: in each, a
    full handshake, a ticket, a resumption, and 0-RTT accepted; with `-V`, the client followed a Retry first.
- 2026-12-08: 4b's quic-interop-runner run (§3), on hanan (docs/quic-interop-runner.md has the commands and the
  matrix):
  - **The server:** CeeSafe.Web's runner endpoint built on ceetls_quic (`tools/quic_interop.py endpoint --image`). Its
    image links nothing but libc: no OpenSSL.
  - **Found on the way:** CeeSafe.Web's endpoint calls `TlsConfig.writeKeyLog` in an async fn. web_tls allows that
    (its C opens the file); ceetls_web refused it (N0295: the open may block). ceetls_web's `writeKeyLog` now only
    records the path. The file is opened when secrets are written, on a worker thread, and a failed write is
    skipped rather than failing the connection.
  - **The matrix:** 22 cases against ngtcp2, quic-go, quiche, picoquic and aioquic. §3's five (handshake,
    resumption, zerortt, retry, keyupdate) passed with every client, keyupdate with every client that does it
    (quiche does not). ngtcp2 and aioquic passed all 19 cases the endpoint supports.
  - **picoquic's keyupdate** failed in the matrix and in one of three reruns, on the runner's reading of the
    capture ("Failed to read key phase bits"). That capture decrypts with either side's key log, 2756 packets in
    key phase 1, so the update was right. The other two reruns passed.
  - **The other failures** are those CeeSafe.Web's endpoint had on OpenSSL: rebind-port and rebind-addr with
    quic-go and picoquic (path validation, which ngtcp2's own server fails with them too) and quiche's
    multiplexing (its client ran out of file descriptors).
  - With this, §3's QUIC interop is done: ngtcp2's client and server, curl, the public servers, and the runner.
- 2026-12-11: a server's `QuicTls` follows its `TlsConfig`, as web_quic's did. cee-proxy found that a renewed
  certificate did not reach HTTP/3 without a restart: `QuicTls.of` had taken `serverConfiguration()` once, while
  web_quic shared OpenSSL's `SSL_CTX`, so `reload`, `addName` and `removeName` reached its new handshakes.
  - **ceetls_web:** `TlsConfig`'s slot (§2.1 of ADR 0003: each change is made on a copy that replaces the whole) is
    now shared through an `Arc`. `TlsConfig.serverSource` gives a `ServerConfigSource` on it, whose `current` is
    the configuration a new connection takes now.
  - **ceetls_quic:** a server's `QuicTls` holds the source and takes `current` for each new connection.
    Connections already made keep theirs. `allowEarlyData` turns on `setQuicEarlyData` in the slot itself
    (`ServerConfigSource.allowQuicEarlyData`), so every later change copies it. That copy shares the record of
    tickets whose early data was taken, so a ticket's early data is still taken once across reloads. Early data
    is QUIC's only, so the `TlsConfig`'s TCP connections are unchanged.
  - **Tests:** `server_context_follows_its_configuration` (`reload` and `addName` with the test CA's "wronghost"
    make new handshakes fail, then `reload` with "localhost reloaded" and `removeName` make them complete) fails
    on the old `QuicTls`. `early_data_once_per_ticket_across_reloads` checks the second point. ceetls_quic 35
    tests, ceetls_web 24, ceetls_http3 16.

## 7. Amendment 1: HTTP/3 on ceetls_quic (`ceetls_http3`), 2026-12-10

The owner, 2026-12-10: "We need ceetls_quic route for HTTP/3." cee-proxy, moving its TCP TLS to `ceetls_web`, had
to keep HTTP/3 on OpenSSL: `web_http3` depends on `web_quic`.

- **The facts.** `web_http3` (CeeSafe.Web 63dbf26, 1 641 lines and 6 test files) reaches QUIC only through
  `web_quic`'s API: `QuicServer.serve`, `QuicLink`, `QuicEvent`, `QuicApplication`, and an `H3Streams` interface
  of its own over them. It never makes a `QuicTls`; its caller hands it one. `ceetls_quic` has that API (§2.4,
  §4 question 3's copy): its `server.cee` and `hq.cee` are `web_quic`'s, and `connection.cee` differs only in how
  a `QuicTls` is made. `web_http3` compiled against `ceetls_quic`, with `import web_quic;` changed to
  `import ceetls_quic;` and nothing else, passes all 16 of its tests: requests over UDP, large bodies both ways,
  trailers, 0-RTT's safe requests only, loss, drain and GOAWAY, rapid reset, the reserved-frame flood, QPACK's
  blocked-stream limit, and F33's body limit.
- **Decision: a copy, as for `ceetls_quic`.** `ceetls_http3`, in `http3/`, is `web_http3` with that one line
  changed in each file that has it. `tools/http3_sync.py` checks it against CeeSafe.Web at the revision
  `http3/ceesafe.lock` pins, file for file, in CI; moving to a new revision is `--update` and the tests. Its
  sources are not reformatted, so that they stay byte for byte upstream's: CI checks `src/`'s format only
  (upstream's `tests/memory.cee` is not in canonical format).
- **Not taken: `[patch]` (CeeSafe ADR 0174).** A patch replaces a package by its name, and `ceetls_quic` is not
  named `web_quic`. Naming it so would make two different packages answer to one name in lock files and N0326
  reports.
- **Not taken now: a seam in CeeSafe.Web.** `web_http3` over a QUIC interface that either package implements is
  CeeSafe.Web's own decision (§2.7), the same seam §4 question 3 leaves to it for `web_quic`. When it lands, both
  copies go.
- **One QUIC per program.** `ceetls_quic` and `web_quic` both link ngtcp2 and a shim with the same C names, so a
  program uses one or the other: a server moves its HTTP/3, and any other QUIC, to ceetls at once.
- **Use.** Depend on `ceetls_http3` and `ceetls_quic` in place of `web_http3` and `web_quic`, import them in their
  place, and make the `QuicTls` with `ceetls_quic`'s `QuicTls.serverFromPem` (or from a `ceetls_web` config).
  `Http3Server.serve` is unchanged.

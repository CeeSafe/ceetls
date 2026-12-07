# ADR 0002 — Stage 2: a TLS 1.3 server

**Status:** accepted 2026-12-06 (the owner: "I accept ADRs"): §4's five answers as recommended. Proposed the same
day. **Builds on:** ADR 0001 (the plan, and stage 1's cryptography,
on branch `stage-1`, PR #1). **Scope:** this repository: the protocol in `ceetls`, and a second package that
connects it to CeeSafe.Web's transports.

## 1. Context

### 1.1 What stage 2 must deliver

ADR 0001 §2.2: "A TLS 1.3 server: record layer, handshake, SNI, ALPN, tickets (RFC 8446)". It is done when RFC
8448's traces are reproduced byte for byte; curl, Chrome, Firefox, h2load and `openssl s_client` connect; the
protocol has been fuzzed; and httpserver serves HTTPS with it. ADR 0001 §5 q5 (accepted): the server's
certificates are ECDSA P-256 only until stage 3 brings RSA.

### 1.2 What stage 2 has to work with

| Need | Where |
|---|---|
| X25519, P-256 ECDH and ECDSA, SHA-384, HKDF and Expand-Label, ChaCha20-Poly1305 | ceetls stage 1 |
| SHA-256, HMAC-SHA-256, AES-128-GCM, AES-256-GCM, `ConstantTime.equal`, `Random.fill` | lib/std (AES with the CPU's instructions, or a constant-time fallback) |
| PEM blocks; DER TLVs; a certificate's fields | cee-proxy's `cp_tls` (`pem.cee`, `x509.cee`): pure CeeSafe, about 1 050 lines, no `extern` |

So all three TLS 1.3 cipher suites are within reach: TLS_AES_128_GCM_SHA256 (which RFC 8446 §9.1 makes
mandatory), TLS_AES_256_GCM_SHA384, and TLS_CHACHA20_POLY1305_SHA256. Both groups RFC 8446 names first are
available: secp256r1 (mandatory) and x25519.

### 1.3 What the server must plug into

- **web_tls** (CeeSafe.Web `packages/web_tls`, over OpenSSL through a 1 400-line C shim). Its server side:
  - `TlsConfig.server(chainPem, keyPem)` takes PEM bytes in memory, the leaf first.
  - `setAlpn(Slice<Alpn>)`: the server picks its own first protocol that the client also offers.
  - `addName(name, chainPem, keyPem)`: a table of exact and `*.` names, the exact match winning. `removeName`
    takes a name out.
  - `reload(chainPem, keyPem)` replaces the default certificate.
  - `rotateTicketKeys()` is its only ticket setting.
  - `TlsAcceptor` implements web_transport's `Acceptor`, whose `accept(stream, deadline)` returns a
    `Box<dyn Transport>` with `read`, `write`, `writeVectored`, `sendFile`, `shutdownWrite` and `alpn`.
  - Errors are web_core's `NetError` and `TlsReason`. Its handshake input is capped at 64 KiB.
- **httpserver** has no TLS of its own. `App.run(incoming, acceptor, …)` takes any `Acceptor`, and its README
  tells users to pass web_tls's. It serves HTTP/2 when `alpn()` is `Http2`.
- **The sans-I/O shape** that ADR 0001 §2.1 chose has a model in CeeSafeLibs:
  - `tls.TlsEngine` (client-only, over OpenSSL): `feed(bytes)`, `takeOutput(out)`, `read`, `write`, `alpn`.
  - `dtls.DtlsEndpoint`: `feed`, `takeDatagram`, `tick`.

### 1.4 What RFC 8448's traces need

RFC 8448 has five traces:

| Section | Trace | What it needs |
|---|---|---|
| §3 | Simple 1-RTT | TLS_AES_128_GCM_SHA256 and x25519; the server signs with **RSA-PSS** |
| §4 | Resumed 0-RTT | the client sends early data, and the server accepts it |
| §5 | HelloRetryRequest | the client's first share is not one the server takes |
| §6 | Client authentication | the server has an ECDSA certificate and asks for the client's (RSA) certificate |
| §7 | Compatibility mode | a legacy session id, and ChangeCipherSpec records |

Two things in these traces no server can reproduce on its own:
- **The server's CertificateVerify signature.** RSA-PSS is randomised, and RFC 8448 does not give the salt.
- **The NewSessionTicket's ticket.** It is the trace server's own encryption of its state.

Everything else follows from the randomness (`random`, the ephemeral private key, the ticket's nonce and
age_add) and the keys, which the traces give.

## 2. Decision

### 2.1 Two packages

- **`ceetls`** gains `ceetls.tls`: the protocol, sans I/O, depending on nothing but lib/std and its own
  cryptography. QUIC can later use the same core (stage 4).
- **`ceetls_web`** is a new package in this repository (`web/`). It depends on ceetls, web_core and web_transport,
  and makes the core a web_transport `Acceptor`, so httpserver gets HTTPS with no change of its own: users pass
  `CeeTlsAcceptor` where they now pass web_tls's `TlsAcceptor`. It keeps ceetls free of the web stack.

### 2.2 The protocol core: `ceetls.tls`

The shape, in outline (the exact types are settled in code: how the config is shared, for one):

```ceesafe
public struct ServerConfig { … }            // certificates, SNI, ALPN, suites, groups, tickets, limits
public struct ServerConnection {
    public fn create(config: Arc<ServerConfig>) -> Result<ServerConnection, TlsError>;
    public fn feed(borrow mut this, bytes: Slice<u8>) -> Result<usize, TlsError>;  // bytes taken from the peer
    public fn pendingOutput(borrow this) -> usize;
    public fn takeOutput(borrow mut this, into: SliceMut<u8>) -> usize;            // bytes for the peer
    public fn next(borrow mut this) -> TlsEvent?;                    // HandshakeDone, Data, PeerClosed, KeyUpdated
    public fn read(borrow mut this, into: SliceMut<u8>) -> usize;    // decrypted application data
    public fn write(borrow mut this, data: Slice<u8>) -> Result<usize, TlsError>;
    public fn close(borrow mut this);                                // close_notify
    public fn alpn(borrow this) -> StringView?;
    public fn serverName(borrow this) -> StringView?;
    public fn resumed(borrow this) -> bool;
}
public enum TlsError { Alert(AlertDescription), OutOfMemory, LimitExceeded, Closed }
```

- **The record layer** (RFC 8446 §5) handles the following:
  - plaintext records, then protected ones; inner content types and padding;
  - records of at most 2^14 bytes of plaintext out, and refusing anything over 2^14 + 256 coming in;
  - sequence numbers and per-record nonces;
  - a key update when the sequence number nears the AEAD's limit;
  - refusing anything after close_notify.
- **The handshake** (RFC 8446 §4), the server side:
  - ClientHello parsed strictly: duplicate extensions, bad lengths and anything after the end are refused with
    `decode_error`.
  - Supported versions: TLS 1.3 only. A client that offers only TLS 1.2 gets `protocol_version`.
  - Key share: x25519 or secp256r1. The server prefers x25519, and P-256's point is checked as stage 1 does. A
    client that offers neither as a share but supports one gets a HelloRetryRequest with a cookie-free
    `key_share`; a second one gets `illegal_parameter`.
  - The cipher suite is the server's first choice among the client's. The default order is AES-128-GCM, then
    ChaCha20-Poly1305, then AES-256-GCM, and it can be configured.
  - Then: EncryptedExtensions (ALPN, SNI acknowledged), Certificate, CertificateVerify (ecdsa_secp256r1_sha256),
    and Finished; the client's Finished is checked with `ConstantTime.equal`.
  - Middlebox compatibility mode (RFC 8446 §D.4): echo `legacy_session_id`, send one ChangeCipherSpec, and accept
    and drop the client's. Chrome and Firefox both use this mode.
- **SNI:** the name is read from `server_name` and chosen from an exact and `*.` table, as web_tls does. An unknown
  name gets the default certificate. The table is copied on change and swapped whole, so connections already
  under way keep the one they started with.
- **ALPN:** the server's first protocol that the client also offers. If the client offers ALPN and nothing
  matches, the alert is `no_application_protocol`, which RFC 7301 §3.2 allows the server to send. If the client offers none, there is no ALPN.
- **Tickets and resumption (PSK):**
  - After the handshake the server sends one NewSessionTicket (the count is configurable).
  - The ticket is the resumption secret, suite, ALPN, SNI name, age_add and issue time, sealed with
    ChaCha20-Poly1305 under a ticket key. The server stores nothing, so any number of connections can resume.
  - Two keys are kept, the current and the previous, so `rotateTicketKeys()` does not cut tickets just issued.
  - Lifetime: 7 days at most (RFC 8446 §4.6.1), 1 day by default.
  - The only mode is `psk_dhe_ke` (always a fresh key exchange), so a stolen ticket key does not decrypt past
    traffic. `psk_ke` alone is refused.
  - The binder is checked in constant time. A ticket that fails to open, has expired, or names another suite or
    SNI name is ignored, and the handshake goes on in full.
- **No 0-RTT in stage 2** (§4 q1). Tickets carry no `early_data` extension, and a client's early data is refused
  as RFC 8446 §4.2.10 allows: skipped, up to `max_early_data_size`.
- **Limits:**
  - At most 64 KiB of handshake input (web_tls's cap).
  - At most 16 KiB for one handshake message.
  - Every allocation failure is `TlsError.OutOfMemory`, never a panic: the package sets no `out-of-memory = "panic"`.
- **Alerts:** each error maps to RFC 8446 §6's alert, which is sent before the connection is marked closed.
- **What is not in stage 2:** client certificates (stage 3, with chain checking), RSA, TLS 1.2, the client,
  0-RTT, `record_size_limit`, OCSP stapling, `certificate_authorities`, and post-handshake authentication.

### 2.3 Certificates and keys

- `ServerConfig.create(chainPem, keyPem)` and `addName(name, chainPem, keyPem)` take PEM bytes, as web_tls does.
- The key may be PKCS#8 (`PRIVATE KEY`) or SEC 1 (`EC PRIVATE KEY`) on P-256. Anything else is
  `TlsSetupError.UnsupportedKey`.
- The leaf's SubjectPublicKeyInfo must be the same P-256 point as the key's public key, or the result is
  `BadCertificate`. A server never sends a chain its key cannot sign for.
- The PEM and DER reading is taken from cee-proxy's `cp_tls` (with credit in the file), with one change: a block
  whose base64 is bad fails the whole load. `cp_tls` skips such a block, which for a certificate chain would
  quietly send a shorter one.
- **The signer is behind an interface:** `trait CertificateKey { fn sign(borrow this, scheme, message) -> … }`. The
  in-memory P-256 key is one implementation. The same seam serves two other ends: RFC 8448's traces, through a
  replaying signer (§3.1), and keys in hardware later.
- **Randomness is behind an interface too.** The server's `random`, ephemeral keys and ticket fields come from an
  `Entropy` that is `Random.fill` in production and a recorded stream in the trace tests, so the traces can be
  replayed.

### 2.4 `ceetls_web`

- `CeeTlsConfig` has the server side of web_tls's `TlsConfig`, with the same names and meanings:
  - `server(chainPem, keyPem)`, `setAlpn(Slice<Alpn>)`, `addName`, `removeName`, `reload`;
  - `rotateTicketKeys()`, and `setCipherSuites13(StringView)` with OpenSSL's names.
- Errors are web_core's: `NetError.Tls(TlsReason)`.
- `CeeTlsAcceptor` implements `Acceptor`. `accept(stream, deadline)` runs the handshake over a `PlainStream` under
  the deadline and returns a `Transport`:
  - `read` and `write` move bytes between the stream and the core;
  - `writeVectored` gathers into records;
  - `sendFile` reads the file through a buffer, since a TLS record cannot be sent by `sendfile(2)`;
  - `shutdownWrite` sends close_notify;
  - `alpn()` maps the protocol to web_core's `Alpn`.
- **Where it differs from web_tls,** stage 2 lacks client certificates and the client side, so
  `requireClientCertificates`, `connect` and `trustPem` do not exist yet. Stage 3's ADR decides how web_tls
  chooses its provider (ADR 0001 §2.1).

## 3. Testing

ADR 0001 §3 applies to all of it: compiled and interpreted, with the allocation sweep. The new tests:

### 3.1 RFC 8448's traces

- **§3 (1-RTT), §5 (HelloRetryRequest) and §7 (compatibility mode).** The trace's client flights go in, and every
  byte the server sends must equal the trace's: ServerHello, EncryptedExtensions, Certificate, Finished, the
  application data records, and the alert.
  - The recorded randomness is given through `Entropy`.
  - The trace's RSA certificate is sent as opaque DER.
  - Its CertificateVerify comes from a replaying signer (§2.3), since RSA-PSS's salt is not in the RFC.
  - The NewSessionTicket's ticket comes from a replaying ticket sealer, for the same reason.
  - Every key the trace prints (the handshake and traffic secrets, the keys and IVs) is checked as it is derived.
- **§4 (0-RTT).** The server must refuse the early data and then complete the trace's PSK handshake. The bytes
  match up to the point where the trace's server accepts early data. The secrets of the PSK key schedule (the
  binder key, the early secret) are checked against the trace in full.
- **§6 (client authentication)** waits for stage 3. Its ECDSA server side is checked now, up to the
  CertificateRequest the server would send.

### 3.2 Against real clients

- In CI (Linux), a test program serves the real core over TCP to:
  - `openssl s_client` with each suite and each group (`-ciphersuites`, `-groups`);
  - `openssl s_client -sess_out` and then `-sess_in` (resumption);
  - `-alpn h2,http/1.1`, and `-servername` for each SNI case;
  - curl over HTTP/1.1 and HTTP/2 to httpserver through `ceetls_web`;
  - h2load against httpserver: 10 000 requests, 100 streams.

  Every case must connect, exchange data and close cleanly.
- **Chrome and Firefox** by hand, against httpserver's hello example on HTTPS, with the result recorded in §6.
  Their own test suites are out of reach.
- **The differential test grows:** OpenSSL's server and ceetls's server answer the same ClientHello (a fixed
  random, through `Entropy`). Both must choose the same suite, group and ALPN, and alert on the same malformed
  inputs.

### 3.3 Fuzzing

- A fuzz target feeds arbitrary bytes to `ServerConnection.feed`: whole records, ClientHellos with mutated
  extensions, and later flights.
- Its corpus seeds are the trace flights and every `openssl s_client` ClientHello from §3.2.
- The invariants:
  - no panic, no allocation failure turned into a panic, and no loop;
  - every input ends in progress, an alert, or a wait for more bytes;
  - never more than 64 KiB of handshake input is held.
- It runs through whatever fuzzing `ceesafec` offers (to be checked when the work starts). If there is none, a
  seeded generator in a `@test` runs a million inputs.
- tlsfuzzer's TLS 1.3 server scripts are run once by hand against the test program, and the results are recorded.

### 3.4 Constant time

- The scan and the timing test cover the new secret-dependent code:
  - the record AEAD's open (a failure must not time differently by where the tag differs);
  - the Finished and binder comparisons;
  - ticket opening.
- Padding removal (finding the last non-zero byte of a record's plaintext) reads the whole plaintext, so its time
  depends on the record's length only, the leak RFC 8446 §5.4 discusses.

## 4. Questions for the owner

1. **0-RTT.** Early data can be replayed (RFC 8446 §8). Accepting it safely needs an anti-replay store, and the
   application has to know which requests are idempotent. *Recommended: none in stage 2. The server refuses early
   data and resumes with a full key exchange. Revisit with QUIC in stage 4, where HTTP/3 clients use it.*
2. **Where `ceetls_web` lives.** It could be a second package in this repository (`web/`), or a third provider
   package inside CeeSafe.Web next to web_tls. *Recommended: this repository until stage 3's ADR settles how
   web_tls chooses its provider, so ceetls can change without a CeeSafe.Web release.*
3. **What "byte for byte" means for RFC 8448.** ADR 0001's done criterion cannot be met as written. The traces'
   server signs with RSA-PSS, which is randomised, and its ticket is private, so no server reproduces them alone.
   *Recommended: as §3.1 says. Every server byte is reproduced, with the signature and the ticket replayed through
   the signer and ticket interfaces. §4 is reproduced up to the early data, and §6 waits for stage 3.*
4. **The default suite order.** *Recommended: AES-128-GCM first (the CPU's instructions where there are any; RFC
   8446's mandatory suite), then ChaCha20-Poly1305, then AES-256-GCM. A server without AES instructions should
   put ChaCha20-Poly1305 first, and `setCipherSuites13` lets it.*
5. **CeeSafe ADR 0324 (the value barrier).** *Recommended: stage 2 does not wait for it. Its record and handshake
   code uses `ConstantTime.equal`, which ADR 0324 would move onto the barrier with no change to ceetls, and the
   CI scan covers the new functions. ceetls takes up the barrier when it ships.*

## 5. Estimate

2 to 3 weeks, as ADR 0001 says:

| Part | Time |
|---|---|
| Record layer and key schedule | 3 days |
| Handshake, HelloRetryRequest and compatibility mode, against RFC 8448 §3, §5 and §7 | 5 days |
| Tickets and PSK | 2 days |
| Certificates and PEM | 1 day |
| `ceetls_web` and httpserver | 2 days |
| Interop, fuzzing, timing | 3 days |

The risk is in interop: what real clients send that the RFC allows and the traces do not show.

## 6. Progress

- 2026-12-06: the key schedule and record layer (`src/tls/keyschedule.cee`, `record.cee`). The three suites and
  their hashes; the transcript hash; RFC 8446 §7.1's schedule (early, handshake and master secrets,
  Derive-Secret, traffic keys and IVs, Finished, KeyUpdate's next secret, the ticket's PSK); record protection
  for each suite's AEAD, with the per-record nonce, inner content type and padding. Padding is removed by
  reading the whole plaintext with masks, so its time depends on the record's length only.
  `tools/rfc8448_to_cee.py` makes `tests/rfc8448_vectors.cee` from the RFC's text (vendored in
  `tests/vectors/rfc/`): 528 values across the five traces, each length-checked against the octet count the
  RFC prints. Against §3: every secret, key, IV and Finished value the trace prints is reproduced, and every
  protected record of both sides (the server's handshake flight, its NewSessionTicket, its data and alert; the
  client's Finished, data and alert) seals or opens byte for byte. Refusals: a changed ciphertext or header, a
  record out of order, and a record of padding only. AES-256-GCM-SHA384 and ChaCha20-Poly1305 round-trip.
  143 tests pass, and the allocation sweep is clean (8 800 runs). Next: the handshake.
- 2026-12-06: the ClientHello, parsed strictly (`src/tls/clienthello.cee`, with `wire.cee`'s cursor and writer
  and the alerts). Every length is checked, nothing may follow the extensions, no extension may come twice,
  pre_shared_key must come last, and a TLS 1.3 client's legacy_version and compression are fixed. RFC 6066's
  one name of a type, RFC 8446 §4.2.8's one share per group and RFC 8449's limit of at least 64 are enforced.
  Extensions the server does not read are skipped. All six ClientHellos of RFC 8448 parse: §4's PSK and binder
  (its binders begin exactly where the trace's "ClientHello prefix" ends), §5's two around the
  HelloRetryRequest, and §7's 32-byte legacy session id. Malformed ones are refused with their alerts: a
  trailing byte, a duplicate extension, pre_shared_key not last, a compression method, a small
  record_size_limit, no supported_versions (protocol_version), a wrong message type. Every truncation of §3's
  ClientHello is refused without a panic. The trace generator now keeps values printed as "(empty)". Departure
  from §2.2: `record_size_limit` (RFC 8449) is in stage 2 after all. Firefox sends it, §3's server acknowledges
  it, and it is a few lines.
- 2026-12-06: the server's handshake (`src/tls/server.cee`, `config.cee`). The sans-I/O `ServerConnection` covers
  feed, takeOutput, next, read, write and close. It does the full handshake with x25519 or secp256r1, sends a
  HelloRetryRequest when no share it takes is offered, and supports compatibility mode, ALPN, SNI,
  record_size_limit and KeyUpdate both ways. A close_notify is a half-close. The randomness, the signature, the
  HelloRetryRequest cookie and the ticket can be replayed through the configuration (§2.3). With them, the server
  reproduces RFC 8448 byte for byte:
  - §3: every record it sends, the ticket included once its early_data extension is removed;
  - §5: the HelloRetryRequest with its cookie, then the handshake on secp256r1;
  - §7: the echoed session id and the ChangeCipherSpec.
  The same flight comes out when the ClientHello is fed one byte at a time. Refusals send their alerts, in the
  clear or sealed as the keys require: an early ChangeCipherSpec, an overlong record, a changed Finished
  (bad_record_mac), early application data, no common suite. 153 tests pass; the allocation sweep is clean
  (10 053 runs). Next: signing with a P-256 certificate, tested against a client, then resumption.
- 2026-12-07: the server signs with a real P-256 key. A small TLS 1.3 client in the tests
  (`tests/tls_server_client_tests.cee`), written from RFC 8446, drives it with AES-128-GCM, AES-256-GCM and
  ChaCha20-Poly1305 on x25519 or secp256r1. For each, it checks:
  - the CertificateVerify, against the key's public half;
  - both Finished messages;
  - ALPN's choice (the server's preference among the client's offers), and the SNI and record_size_limit
    acknowledgements;
  - that a 257-byte limit keeps every record at 256 bytes of plaintext or fewer;
  - data both ways.
  157 tests pass; the allocation sweep is clean (10 501 runs). Next: resumption (stateless tickets, psk_dhe_ke,
  RFC 8448 §4 up to early data).
- 2026-12-07: resumption (`src/tls/ticket.cee`). After a full handshake the server sends `ticketCount` tickets
  (one by default; none after a resumption), each with its own nonce, age_add and PSK. A ticket is the state of
  §2.2 sealed with ChaCha20-Poly1305 under the current ticket key. `rotateTicketKeys()` keeps the previous key, and
  the keys are wiped with the configuration.
  - The server tries up to four offered identities, with psk_dhe_ke only. A ticket must open, match the suite and
    SNI name, and not have expired; its binder is compared in constant time, after the HelloRetryRequest's
    message_hash when there was one. Any failure falls back to a full handshake.
  - Early data is turned down as §4.2.10 allows: records that do not open under the handshake keys are skipped,
    up to 64 KiB.
  - The test client takes a ticket from a full handshake and resumes with it, over every suite and group: no
    Certificate, no new ticket, data both ways. A changed ticket, a wrong binder, psk_ke alone, another suite, two
    key rotations and an expired ticket each give a full handshake, and one rotation still resumes.
  - RFC 8448 §4: offered §3's ticket (whose state is replayed, since §3's server sealed it), the server checks the
    trace's binder, skips the early data record, and sends the trace's ServerHello byte for byte. Its
    EncryptedExtensions are the trace's without early_data, and its Finished is right under the trace's handshake
    secret.
  - `setAlpn` now reports running out of memory.
  159 tests pass; the allocation sweep is clean (11 063 runs). Next: the SNI table and the remaining
  configuration (PEM loading), then `ceetls_web`.
- 2026-12-07: certificates from PEM, and the SNI table (`src/tls/pem.cee`, `config.cee`).
  - `ServerConfig.create(chainPem, keyPem)`, `reload`, `addName` and `removeName` work as §2.3 and web_tls do.
    They fail with `TlsSetupError`.
  - The key is P-256 in PKCS#8 or SEC 1, exactly one, with the named curve. Explicit parameters, P-384 and RSA
    are `UnsupportedKey`.
  - The leaf's SubjectPublicKeyInfo must hold the key's public point, or the result is `BadCertificate`.
  - A block whose base64 is bad, or that does not end, fails the load (`BadPem`).
  - The base64 is decoded without branches or tables on its characters, since it carries the key. The decoded
    key's DER is wiped.
  - The DER reader is `cp_tls`'s, credited in the file.
  - The table matches an exact name first, in any case, then `*.` one label up, then the default.
  - The test client checks that the leaf it receives is the one the configuration serves for its name, and
    verifies the signature with that leaf's key. A configuration from PEM with an entry for the client's name
    handshakes and resumes.
  - The fixtures are OpenSSL-made test keys and certificates (`tests/vectors/pem`).
  163 tests pass; the allocation sweep is clean (11 593 runs). Next: `ceetls_web`, the web_transport
  `Acceptor` over the sans-I/O connection.
- 2026-12-07: `ceetls_web` (`web/`), and the first interop run.
  - `CeeTlsConfig` has web_tls's server-side names: `server`, `setAlpn(Slice<Alpn>)`, `addName`, `removeName`,
    `reload`, `rotateTicketKeys` and `setCipherSuites13`, with OpenSSL's names.
  - `CeeTlsAcceptor` implements `Acceptor` and is `Send + Share`, as httpserver's `App.run` needs. It keeps the
    configuration as `AsyncMutex<Arc<ServerConfig>>`, so it may change while serving. Each change is made on a
    copy (`ServerConfig.copy`), which replaces the whole, and a connection keeps the one it started with.
  - `CeeTlsTransport` moves bytes between a `PlainStream` and the `ServerConnection`:
    - reads and writes go through `PlainStream` directly, as web_tls's do, and the handshake runs under the
      deadline;
    - a failure's alert is sent before the failure is reported;
    - `sendFile` copies through `Transports.copyFile`;
    - `shutdownWrite` sends close_notify, then FIN.
  - `web/examples/https` is httpserver on HTTPS with ceetls.
  - `tools/interop.sh`, run on macOS with OpenSSL 3.6.4, curl 8.19.0 and h2load (nghttp2 1.71.0), passes:
    - curl over HTTP/2 and HTTP/1.1, with a 5 MB body intact;
    - s_client on every suite with X25519 and P-256, a HelloRetryRequest (a share for X448 only), and resumption
      with a ticket (`Reused`);
    - a truncated ClientHello gets decode_error, and the server goes on serving;
    - h2load: 10 000 requests on 100 streams, and 2 000 64 KiB bodies on 20 connections, all succeeded.
  - CI runs the same script on Ubuntu in a new `interop` job (OpenSSL 3.0, curl and nghttp2 from apt). Chrome and
    Firefox by hand, the fuzzing and the timing additions of §3 remain.
- 2026-12-07: fuzzing (§3.3).
  - `ceesafec` has no fuzzer, so `tests/tls_fuzz_tests.cee` is the seeded generator, with xorshift64* for
    its choices.
  - Its seeds are RFC 8448's four client flights, each fed to a server replaying its trace, so a mutation reaches
    every state. Seven `openssl s_client` ClientHellos are seeds too (`tools/capture_clienthellos.py`,
    `tests/fuzz_seeds.cee`).
  - The mutations change bytes, cut, insert, duplicate, drop, swap and splice records, and may fix the lengths.
    Each input is fed whole or in random pieces.
  - The invariants are §3.3's, checked after every piece. A failure prints the seed, the input's number and
    its bytes.
  - A test run takes 40 inputs, which the allocation sweep can afford. CI's `fuzz` job takes a million, from
    the run number as seed. Two runs of a million each, seeds 20261207 and 20261208, found nothing.
  - tlsfuzzer's 57 TLS 1.3 scripts, run by hand, found 14 faults; the results are in `docs/tlsfuzzer.md`.
    All 14 are fixed, and tested in `serverRefusesWhatTlsfuzzerSends`. Among them:
    - a peer's fatal alert is now an error of `feed`: before, ceetls_web never closed such a connection;
    - a ClientHello may now be up to 64 KiB;
    - a second ClientHello must repeat the first (§4.1.2);
    - a resumption now brings one ticket.
  - 20 scripts pass in full. The rest fail on what stage 2 leaves out (TLS 1.2, FFDHE, CCM, RSA, client
    certificates, external PSKs) or need a particular server.
  - 165 tests pass, the allocation sweep is clean (12 037 runs), and `tools/interop.sh` passes. Next: the timing
    additions of §3.4.
- 2026-12-07: the timing additions (§3.4).
  - The TLS code to time is package-private, so `tools/timing_tls.cee` is built with the package's sources as
    one package. It has five targets:
    - `record-open-tag`: a record under AES-128-GCM with a wrong tag;
    - `record-padding`: records of one length, the content and padding split anywhere;
    - `finished`: the verify_data, then the comparison;
    - `binder`: `binderMatches`;
    - `ticket-open`: `openTicket` with a wrong tag.
  - For the comparisons, class 0 is the right value with its last byte changed and class 1 a random one.
  - `tools/timing.py` runs them beside the crypto targets, and CI's timing job builds them.
  - On macOS (arm64, 200 000 samples each), every |t| is below 1.8, and the control's is 360.
  - The assembly scan now lists `RecordProtection.open`. Its padding search is a select (`csel`); its branches
    are on the length, the counter, the bounds and the tag's result, which is public once the record is
    refused.
  - The Finished and binder comparisons are `ConstantTime.equal`, and ticket opening is the AEAD's open: both
    were scanned already.
  - Left of stage 2: Chrome and Firefox by hand.
- 2026-12-07: Chrome and Firefox by hand, on macOS, against `web/examples/https`. A temporary build, never
  committed, logged each handshake and the ticket the client offered.
  - Chrome loaded the page over HTTP/2. A 16 MiB body and 50 bodies in parallel arrived intact, checked byte for
    byte.
  - Chrome resumed with a ticket once it trusted the key (`--ignore-certificate-errors-spki-list`, in a separate
    profile). After a certificate warning is bypassed, Chrome offers no ticket.
  - Firefox loaded the page, and a 16 MiB download arrived intact. It resumed with a ticket once it trusted a
    throwaway authority for the certificate.
  - Firefox keeps an HTTP/2 connection open with PINGs, so the resumption was tested over HTTP/1.1, which the
    server closes when idle. Going offline empties Firefox's session cache.
  - Stage 2 is complete.

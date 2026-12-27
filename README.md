# ceetls

TLS written in CeeSafe, with no C library: the protocol, the certificates and the cryptography that CeeSafe's standard
library does not already have. It is meant to stand beside OpenSSL, which CeeSafe.Web's `web_tls`, `web_quic` and
CeeSafeLibs' `tls` and `dtls` use today, and possibly to replace it.

**Status: the four stages of ADR 0001 are done; it has had no outside review.**

- Stage 1, the cryptography: SHA-384, HMAC, HKDF, ChaCha20-Poly1305, X25519, P-256 ECDH and ECDSA, checked against
  OpenSSL and for timing and branches.
- Stage 2, a TLS 1.3 server: it reproduces RFC 8448's traces byte for byte. It supports HelloRetryRequest,
  resumption with stateless tickets, SNI, ALPN and certificates from PEM. Through `ceetls_web` (in `web/`) it serves
  HTTPS for httpserver, and curl, OpenSSL's s_client and h2load talk to it.
- Stage 3, parity with `web_tls`: SHA-512, P-384, RSA verification and signing, an X.509 reader with path building
  (checked against x509-limbo), a TLS 1.3 client, TLS 1.2 on both sides, client certificates on both sides, and the
  system's roots with Mozilla's list built in. `ceetls_web` has `web_tls`'s API (`TlsConfig`, `TlsAcceptor`,
  `TlsConnector`, `TlsTransport`, `TlsSplit`, `TlsSession`), and `web_tls`'s 21 tests pass on it.
- Stage 4, QUIC and DTLS:
  - DTLS 1.2 for WebRTC, through `ceetls_dtls` (in `dtls/`, `dtls`'s API). `dtls`'s tests and `webrtc`'s pass on
    it. It talks to OpenSSL with lost datagrams, and calls with Chrome and Firefox carried audio both ways.
  - QUIC's TLS (RFC 9001, with 0-RTT), through `ceetls_quic` (in `quic/`): `web_quic` over ngtcp2, with ceetls as
    ngtcp2's crypto backend in place of OpenSSL. `web_quic`'s tests pass on it.
  - Interop: ngtcp2's own client and server, curl's HTTP/3, public servers, and the quic-interop-runner against
    five clients ([docs/quic-interop-runner.md](docs/quic-interop-runner.md)).
  - HTTP/3 through `ceetls_http3` (in `http3/`): `web_http3` on `ceetls_quic`, its sources unchanged but for the
    import, and its tests passing ([ADR 0004 §7](docs/decisions/0004-stage-4-quic-and-dtls.md)).
- P-521 signatures, verified only ([ADR 0013](docs/decisions/0013-p521-verification.md)): certificates with P-521
  keys, and a TLS 1.3 client's CertificateVerify under P-521, as Terraform's plugin client sends.

The plans are in [docs/decisions](docs/decisions): [0001](docs/decisions/0001-plan-and-stage-1.md) (the plan and
stage 1), [0002](docs/decisions/0002-stage-2-tls13-server.md), [0003](docs/decisions/0003-stage-3-parity-with-web-tls.md)
and [0004](docs/decisions/0004-stage-4-quic-and-dtls.md), each with its progress. Until it has had outside review, do
not use it to protect anything.

How fast it is against OpenSSL, BoringSSL, rustls, GnuTLS and Go's crypto/tls, and where the time goes:
[docs/benchmark.md](docs/benchmark.md).

## Why

- **No C dependency:** no OpenSSL to build for each phone and each target, and TLS in the interpreter and in
  freestanding builds.
- **The checker and the sweeps reach inside TLS:** ownership and bounds checks hold in the parser and the state
  machine, and the allocation and cancellation sweeps cover the handshake. With OpenSSL they stop at the C boundary,
  and OpenSSL's own failure paths are where the sweeps found leaks (CeeSafe.Web's Web ADR 0002, amendments 5 and 7).

## Building

```sh
ceesafec check
ceesafec test              # compiled
python3 -I tools/interp_shards.py run 1   # interpreted, one of 9 shards: some 40 hours of one core in all
ceesafec test --sweep alloc
```

Against OpenSSL (ADR 0001 §3; only this test links it, through Python's `cryptography`):

```
python3 -m venv venv && venv/bin/pip install cryptography
(cd tools/differential && ceesafec build)
venv/bin/python -I tools/differential.py --cases 1000
```

The timing test (dudect's fixed-against-random t-test, with a positive control that must be caught):

```
(cd tools/timing && ceesafec build)
python3 -I tools/timing.py
```

HTTPS with httpserver, without OpenSSL (`web/examples/https`; ADR 0002 §2.4):

```
(cd web/examples/https && ceesafec build)
web/examples/https/out/https cert.pem key.pem 8443     # a P-256 or P-384 key (PKCS#8 or SEC 1), or RSA
```

`ceetls_web` has `web_tls`'s API, so an application that uses `web_tls` switches by depending on `ceetls_web`
instead and importing it in place of `web_tls`. `quicContext` and `opensslVersion`, OpenSSL's own, are left out
(ADR 0003 §2.1). In a server of your own, pass `TlsAcceptor.create(TlsConfig.server(chainPem, keyPem)?)` to
`app.run` in place of `PlainAcceptor {}`. The interop run of ADR 0002 §3 is `tools/interop.sh` (OpenSSL 3, curl and h2load).

When switching from `web_tls`, two things can stop a build that worked before:

- **`trustSystem()` in async code fails with N0295.** `web_tls` read the system's root bundle in OpenSSL's C, where
  the checker could not see the blocking file read. `ceetls_web` reads it in CeeSafe, so the checker refuses the call
  inside an `async fn`, as it refuses any call that blocks there. Use one of these:
  - `trustMozilla()`: Mozilla's list, built in, which reads no file and so may be called from async code. It does not
    trust CAs that only the system's bundle has, such as ones a company or device management installs.
  - Build the `TlsConfig` once, outside async code or in `Async.blocking`, and reuse it. This also saves reading the
    bundle on every request.
- **N0326, two revisions of `web_core` or `web_transport`.** `ceetls_web` depends on CeeSafe.Web at the revision that
  `httpserver` uses, so the two share those packages (`web/ceesafe.toml`). A package that also depends on CeeSafe.Web
  must pin that same revision, or a later one that `ceetls_web` moves to.

`ceesafec` 0.95.77 or later, for its carrying add, value barrier and whole product (CeeSafe ADRs 0332, 0324 and
0336), and lib/std's ChaCha20-Poly1305 (CeeSafe ADR 0339) and Montgomery multiplication (CeeSafe ADR 0340), which
ceetls uses in place of its own. `ceetls_dtls`, `ceetls_quic` and `ceetls_http3` are checked and tested in their own directories, as `ceetls_web` is.

## Licence

ceetls is licensed under either of the Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE)) or the MIT
licence ([LICENSE-MIT](LICENSE-MIT)), at your option. Unless you state otherwise, a contribution you submit for
inclusion is licensed as above, without any additional terms. ADR 0003 §4 records the decision.

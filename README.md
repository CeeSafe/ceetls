# ceetls

TLS written in CeeSafe, with no C library: the protocol, the certificates and the cryptography that CeeSafe's standard
library does not already have. It is meant to stand beside OpenSSL, which CeeSafe.Web's `web_tls`, `web_quic` and
CeeSafeLibs' `tls` and `dtls` use today, and possibly to replace it.

**Status: stage 3 (parity with `web_tls`) under way.**

- Stage 1, the cryptography: SHA-384, HMAC, HKDF, ChaCha20-Poly1305, X25519, P-256 ECDH and ECDSA, checked against
  OpenSSL and for timing and branches.
- Stage 2, a TLS 1.3 server: it reproduces RFC 8448's traces byte for byte. It supports HelloRetryRequest,
  resumption with stateless tickets, SNI, ALPN and certificates from PEM. Through `ceetls_web` (in `web/`) it serves
  HTTPS for httpserver, and curl, OpenSSL's s_client and h2load talk to it.
- Stage 3 so far: SHA-512, P-384, RSA verification, an X.509 reader with path building (checked against
  x509-limbo), a TLS 1.3 client, which talks to OpenSSL's s_server, client certificates on both sides, and the
  system's roots with Mozilla's list built in. `ceetls_web` has `web_tls`'s API (`TlsConfig`, `TlsAcceptor`,
  `TlsConnector`, `TlsTransport`, `TlsSplit`, `TlsSession`), and `web_tls`'s 21 tests pass on it.

The plans are in [docs/decisions/0001-plan-and-stage-1.md](docs/decisions/0001-plan-and-stage-1.md),
[docs/decisions/0002-stage-2-tls13-server.md](docs/decisions/0002-stage-2-tls13-server.md) and
[docs/decisions/0003-stage-3-parity-with-web-tls.md](docs/decisions/0003-stage-3-parity-with-web-tls.md). Until it
has had outside review, do not use it to protect anything.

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
ceesafec test --interp --timeout 900   # interpreted: X25519's tests are slow there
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
web/examples/https/out/https cert.pem key.pem 8443     # a P-256 key, PKCS#8 or SEC 1
```

`ceetls_web` has `web_tls`'s API, so an application that uses `web_tls` switches by depending on `ceetls_web`
instead and importing it in place of `web_tls`. `quicContext` and `opensslVersion`, OpenSSL's own, are left out
(ADR 0003 §2.1). In a server of your own, pass `TlsAcceptor.create(TlsConfig.server(chainPem, keyPem)?)` to
`app.run` in place of `PlainAcceptor {}`. The interop run of ADR 0002 §3 is `tools/interop.sh` (OpenSSL 3, curl and h2load).

`ceesafec` 0.95.59 or later.

## Licence

ceetls is licensed under either of the Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE)) or the MIT
licence ([LICENSE-MIT](LICENSE-MIT)), at your option. Unless you state otherwise, a contribution you submit for
inclusion is licensed as above, without any additional terms. ADR 0003 §4 records the decision.

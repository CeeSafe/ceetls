# ceetls

TLS written in CeeSafe, with no C library: the protocol, the certificates and the cryptography that CeeSafe's standard
library does not already have. It is meant to stand beside OpenSSL, which CeeSafe.Web's `web_tls`, `web_quic` and
CeeSafeLibs' `tls` and `dtls` use today, and possibly to replace it.

**Status: stage 1 (the cryptography) under way.** Done: SHA-384, HMAC-SHA-384, HKDF (SHA-256 and SHA-384), TLS 1.3's
HKDF-Expand-Label, ChaCha20, Poly1305, ChaCha20-Poly1305, X25519, and P-256 ECDH and ECDSA: every primitive of
stage 1. They agree with OpenSSL on random inputs. The timing test finds no dependence on secrets, and the assembly scan finds no branch on one with GCC or clang.
Next: stage 2, a TLS 1.3 server, proposed in
[docs/decisions/0002-stage-2-tls13-server.md](docs/decisions/0002-stage-2-tls13-server.md). The plan, accepted 2026-12-06, is in
[docs/decisions/0001-plan-and-stage-1.md](docs/decisions/0001-plan-and-stage-1.md). Until it has had outside review,
do not use it to protect anything.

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

`ceesafec` 0.95.59 or later.

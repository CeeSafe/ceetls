# ADR 0001 — TLS in CeeSafe: the plan, and stage 1's cryptography

**Status:** accepted 2026-12-06 (the owner: "I accept the ADR."): §5's five answers as recommended. Proposed the
same day. Raised by the owner's question of what a pure CeeSafe OpenSSL would take (the estimate
of the same day: a TLS 1.3 server in 4 to 6 weeks, a replacement for every use of OpenSSL in about 3 months, outside
review not counted). **Scope:** this repository. One CeeSafe ADR may follow from §4 (constant time).

## 1. Context

### 1.1 What uses OpenSSL today

| User | What it asks of OpenSSL |
|---|---|
| CeeSafe.Web `web_tls` (2 461 lines, a C shim and its CeeSafe API, 67 shim functions) | TLS 1.2 and 1.3 server and client; certificates by name (SNI), ALPN, session tickets with rotating keys, client certificates, reloading certificates, the system's root certificates |
| CeeSafe.Web `web_quic` | The TLS 1.3 handshake for QUIC, through ngtcp2's OpenSSL glue |
| CeeSafeLibs `tls`, `dtls`, `pkey` | TLS over memory BIOs; DTLS 1.2 for WebRTC (ECDHE-ECDSA, AES-128-GCM, DTLS-SRTP keys); signature checks for DKIM |
| CeeUI apps (Marivil) | `web_tls`, and a static OpenSSL for Android and iOS that `ceeui-pack` finds |

### 1.2 What CeeSafe already has

| Need | Where |
|---|---|
| SHA-256, HMAC-SHA-256 | lib/std `Sha256`, `HmacSha256` |
| SHA-512, HMAC-SHA-512 | CeeSafeLibs `sha512`, without allocation |
| AES-128-GCM, AES-256-GCM | lib/std `Aes128Gcm`, `Aes256Gcm` (CeeSafe ADRs 0135 and 0305): the CPU's AES and carry-less multiply instructions, and a constant-time CeeSafe fallback; the key is wiped on drop |
| Comparing tags | lib/std `ConstantTime.equal` |
| Randomness | lib/std `Random.fill`, the system's source |
| A 64 × 64 → 128-bit product | `x.mulHigh(y)` and `x.wrappingMul(y)` (CeeSafe ADR 0092): one multiply instruction on GCC and clang |
| Wrapping arithmetic and rotations | `wrappingAdd`, `wrappingSub`, `rotateLeft` and the rest, on every unsigned type |
| Reading PEM, writing X.509 in DER | cee-proxy's `cp_tls` (`pem.cee`, `x509.cee`, `issue.cee`) |

### 1.3 What is missing

X25519; ChaCha20 and Poly1305; HKDF (RFC 5869) on HMAC-SHA-256 and HMAC-SHA-384; SHA-384; P-256 field and group
arithmetic, ECDSA signing (deterministic nonces, RFC 6979) and verifying; constant-time big-number arithmetic for
RSA; RSA-PSS and PKCS #1 v1.5 verifying, and RSA-PSS signing; an X.509 reader and chain checker; the TLS 1.3 and 1.2
state machines and record layers.

## 2. Decision

### 2.1 The shape

- **Without I/O.** The protocol is a state machine: bytes come in (`feed`), bytes go out (`take`), and the caller
  moves them, as CeeSafeLibs' `dtls` does. The same core then serves a TCP stream (an adapter on
  `AsyncTcpStream`), QUIC, which wants handshake messages and secrets rather than records (RFC 9001), and tests that
  replay recorded handshakes byte by byte.
- **The cryptography is a module of its own** (`ceetls.crypto`), usable without the protocol: X25519 and ECDSA have
  users outside TLS.
- **The API follows `web_tls`'s,** so that `web_tls` can later choose its provider behind an unchanged API: either a
  build option, or a second package with the same surface. That choice is for the ADR of stage 3.
- **No allocation in the cryptography.** Keys and intermediate values live on the stack or in the caller's
  buffers, as in `sha256`. The protocol allocates for messages and certificate chains, and every allocation failure
  is an error, never a panic.

### 2.2 The stages

| Stage | Contents | Estimate | Done when |
|---|---|---|---|
| 1 | The cryptography of §2.3 | 2 to 3 weeks | Every primitive passes its RFC's vectors and Wycheproof's, compiled and interpreted, with the sweeps clean |
| 2 | A TLS 1.3 server: record layer, handshake, SNI, ALPN, tickets (RFC 8446) | 2 to 3 weeks | RFC 8448's traces reproduced byte for byte; curl, Chrome, Firefox, h2load and `openssl s_client` connect; fuzzed; httpserver serves HTTPS with it |
| 3 | Parity with `web_tls`: the client and chain checking against the system's roots, RSA, TLS 1.2, client certificates, P-384 | 4 to 6 weeks | `web_tls`'s 21 tests pass on ceetls |
| 4 | QUIC's TLS interface for `web_quic`, and DTLS 1.2 for `webrtc` | 3 to 4 weeks | `web_quic`'s and `webrtc`'s tests pass on ceetls |

Each stage after this one gets an ADR of its own before its code.

### 2.3 Stage 1

| Primitive | Standard | Tests |
|---|---|---|
| SHA-384, HMAC-SHA-384 | FIPS 180-4, RFC 2104 | NIST's vectors, RFC 4231 |
| HKDF-Extract, HKDF-Expand, TLS 1.3's HKDF-Expand-Label | RFC 5869, RFC 8446 §7.1 | RFC 5869's vectors; RFC 8448's key schedule |
| ChaCha20, Poly1305, ChaCha20-Poly1305 | RFC 8439 | RFC 8439's vectors; Wycheproof |
| X25519 | RFC 7748 | RFC 7748's vectors and its 1 000-iteration test; Wycheproof |
| P-256 ECDH and ECDSA (signing per RFC 6979, verifying) | SEC 1, FIPS 186-5 | RFC 6979's vectors; Wycheproof's ECDH and ECDSA sets |

X25519's field uses five 51-bit limbs and `mulHigh`; P-256's uses Montgomery arithmetic on four 64-bit limbs. Both
use fixed windows and masked selects in place of branches, and never index a table by a secret.

## 3. Testing

- **Vectors:** each RFC's, and Project Wycheproof's JSON sets, checked into `tests/vectors/` with their sources named.
- **Both executions:** every test runs compiled and in the interpreter (`ceesafec test` and `--interp`).
- **Sweeps:** the allocation and cancellation sweeps, though stage 1 allocates nothing.
- **Against OpenSSL:** a differential test that compares signatures, shared secrets and ciphertexts with OpenSSL's
  on random inputs. Only the test links OpenSSL; the package does not.
- **Timing:** a dudect-style test (Reparaz, Balasch and Verbauwhede, 2017) on each secret-dependent function, and a
  scan of the generated assembly for branches and loads indexed by secrets (§4).

## 4. Constant time

CeeSafe compiles to C, and a C compiler may turn branch-free mask arithmetic back into branches, or a masked select
into a conditional jump. Measures:
1. Write the mask arithmetic so that it is not obviously a select. Check the generated assembly of each
   secret-dependent function, on GCC and clang, at the optimisation level `ceesafec build` uses.
2. If (1) finds the compiler undoing the masks, propose a CeeSafe ADR for an optimisation barrier: `ConstantTime.select`
   and a value barrier in lib/std, which the C back end would emit as an empty `asm volatile` that the compiler
   cannot see through, as BoringSSL's `value_barrier_w` does.
3. Measure with the timing test, whatever (1) and (2) conclude.

## 5. Questions for the owner

1. **The name `ceetls`.** It avoids OpenSSL's name and says what the package is. *Recommended: keep it.*
2. **The licence.** httpserver is GPL v2 with an OpenSSL exception; ceetls links no OpenSSL. GPL v2 would bind every
   program that uses ceetls; a permissive licence (MIT or Apache 2.0, as rustls and BoringSSL's newer code) would
   not. *Recommended: decide before stage 2, when other packages start depending on it. Until then COPYING holds
   GPL v2, as httpserver's does.*
3. **Where it lives.** A GitHub repository under the CeeSafe organisation, private until stage 2. *Recommended: create
   it when stage 1's first primitive lands.*
4. **The order in stage 1.** *Recommended: SHA-384 and HKDF first (needed by everything, and quick), then
   ChaCha20-Poly1305, X25519, and P-256 last (the largest).*
5. **RSA.** Stage 2's server uses ECDSA P-256 certificates only; Let's Encrypt and every current browser accept them.
   RSA comes in stage 3, with the client. *Recommended as written.*

## 6. Progress

- 2026-12-06: accepted. Stage 1 starts with SHA-384 and HKDF (§5 question 4), in `src/crypto/`, with their vectors
  under `tests/vectors/`.

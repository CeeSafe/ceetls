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
- 2026-12-06: SHA-384, HMAC-SHA-384, HKDF on HMAC-SHA-256 and HMAC-SHA-384, and HKDF-Expand-Label, in
  `src/crypto/sha384.cee`, `hmac.cee` and `hkdf.cee`. Their API is lib/std's `Sha256` and `HmacSha256`'s (`create`,
  `update`, `finish`, `of`; an HMAC is wiped on drop and copied by `clone`); HKDF writes into the caller's buffer
  and refuses, with `HkdfError`, an output longer than 255 blocks or a label or context longer than RFC 8446 allows.
  Nothing allocates. Tests: FIPS 180-4's examples and the padding's edges, RFC 4231, RFC 5869 A.1–A.3, RFC 8448 §3's
  key schedule and `info` bytes, and Wycheproof's `hkdf_sha256`, `hkdf_sha384` and `hmac_sha384` sets (343 cases,
  generated into `.cee` by `tools/wycheproof_to_cee.py`). 27 tests pass compiled and interpreted; the allocation
  sweep is clean (1 334 runs, every fault in the tests' own helpers); a mutated HKDF counter and HMAC pad are
  caught. Two notes on §2.1: a CeeSafe package is one scope, so "`ceetls.crypto`" is the directory `src/crypto/` and
  the names are `ceetls.Sha384` and so on; and SHA-512's compression is written here rather than taken from
  CeeSafeLibs' `sha512`, so that ceetls has no dependency. These primitives branch and index on lengths and
  counters only, never on secret bytes, so §4's assembly scan starts with ChaCha20-Poly1305. Next:
  ChaCha20-Poly1305.
- 2026-12-06: ChaCha20, Poly1305 and ChaCha20-Poly1305 (RFC 8439), in `src/crypto/chacha20.cee`, `poly1305.cee`
  and `aead.cee`. `ChaCha20Poly1305` has lib/std's `Aes256Gcm` API (`create`, `seal` in place returning the tag,
  `open` in place or refuse with the buffer zeroed); `ChaCha20` (the bare stream, for QUIC's header protection) and
  `Poly1305` are public too. Every key holder wipes on drop. Poly1305 is OpenSSL's base-2^64 arithmetic on
  `wrappingMul` and `mulHigh`, with carries from the full adder's bit formula rather than comparisons, and the final
  reduction chosen by a mask. Tests: RFC 8439 §2.5.2, §2.8.2 and all of Appendix A (Poly1305's edge cases #5–#11
  among them), each AEAD case also refused with a changed tag, ciphertext and associated data; and Wycheproof's
  `chacha20_poly1305` set: its 316 cases with a 12-byte nonce. Its 9 other cases (`InvalidNonceSize`) do not
  type-check against the `[u8; 12]` nonce, so the type refuses them. 42 tests pass compiled and interpreted, the
  allocation sweep is clean (2 797 runs), and four mutations (the final reduction's mask, two carries, a rotation)
  are each caught.
  **§4, first scan** (`tools/asm_scan.py`; clang 21, arm64, `-O2`): `polyBlock` and `carryOut`, the arithmetic on
  the key and the message, compile with no branch and no select; `Poly1305.finish`'s mask stays `and`/`bic`/`orr`.
  Every other branch compares a length, a counter or an index bound, or is the public accepted-or-refused result
  of `open`; lib/std's `ConstantTime.equal` branches on the lengths only. No GCC is on this machine: the same scan
  with GCC is still to do, on Linux. No optimisation barrier is needed so far (§4 item 2).
  **Speed** (Apple silicon, one core, 16 KiB records): ChaCha20 435 MB/s, Poly1305 1.1 GB/s, ChaCha20-Poly1305
  330 MB/s. The double round is written out on sixteen local words and compiles to 98 instructions, the scalar
  minimum; more needs SIMD, which is not stage 1's.
  Still to do for this primitive, as for the others: §3's differential test against OpenSSL and the timing test.
  Next: X25519.
- 2026-12-06: X25519 (RFC 7748), in `src/crypto/x25519.cee`: `X25519.scalarMult`, the function itself, and
  `X25519PrivateKey` (`generate`, `fromBytes`, `publicKey`, `sharedSecret`; wiped on drop), whose `sharedSecret`
  refuses the all-zero result of a peer's point of small order, as RFC 8446 §7.4.2 requires of TLS 1.3. As §2.3
  says: five 51-bit limbs, `mulHigh`, a ladder of 255 steps for every scalar, swaps by a mask, no index by a secret.
  `feMul` splits each of its 25 products at bit 51 as it is made, so that every sum fits in 64 bits and no 128-bit
  carry chain is needed; its comment gives the bounds. Tests: RFC 7748 §5.2 (and the iterated test to 1 000) and
  §6.1, the API's refusals, generated keys agreeing, and all 518 of Wycheproof's `x25519` cases. 74 tests pass
  compiled and interpreted; the allocation sweep is clean (4 887 runs); four mutations (the swap's mask, a carry,
  the canonical reduction, a24) are each caught.
  **§4: the scan found branches on secrets, now gone.** The first version wrote limb arithmetic with `+` and `*`,
  which CeeSafe checks for overflow: each check is a conditional branch on secret limbs (never taken while the
  bounds hold, but a branch on the secret all the same), and the scan listed dozens in `feMul`, `feToBytes` and the
  ladder. The arithmetic is now `wrappingAdd`, `wrappingSub` and `wrappingMul`, as Poly1305's was from the start;
  the bounds rest on the comments' argument and on the edge-case vectors, which the mutations show are sharp. After
  it, `feMul`, `feSub` and `feSwap` have no branch and no select, and the ladder's branches are its inputs' lengths,
  its bit counter and the squarings' counters. **The rule for this package: arithmetic on secrets is written with the
  wrapping operations, never `+`, `-` or `*`.** A search of `src/` finds the checked operators only on lengths,
  indexes and counters. P-256 follows the rule from the start.
  **Speed:** about 165 µs per X25519 on Apple silicon, against OpenSSL's 50 µs on the same machine; a dedicated
  squaring (15 products instead of 25) is the next step, and stage 2's handshake needs only two per connection.
  These timings, and ChaCha20-Poly1305's above, were taken on a machine shared with other heavy jobs (a load
  average of 76 was seen): they are to be measured again on an idle one before they are quoted.
  The interpreter is slow at X25519 (the 1 000-iteration test alone takes minutes there): `ceesafec test --interp`
  wants `--timeout 900`. Next: P-256.
- 2026-12-06: P-256 ECDH and ECDSA, in `src/crypto/p256.cee` and `ecdsa.cee`: **every primitive of §2.3 is in.**
  `P256PrivateKey` (`generate`, `fromBytes` for 1 ≤ d < n, `publicKey`, `sharedSecret`, `signSha256`,
  `signSha384`; wiped on drop), `P256PublicKey` (`fromBytes` of an uncompressed point, checked to be on the curve
  with coordinates below p; `toBytes`; `verify` for r ‖ s, `verifyDer` for DER), and `P256.signatureToDer` and
  `signatureFromDer`, which takes exactly DER and nothing of BER. Compressed points are refused: TLS 1.3 sends
  uncompressed ones only, and Wycheproof's ECDH set has no valid compressed case. As §2.3 says: Montgomery
  arithmetic on four 64-bit limbs (CIOS, one implementation for p and for n), carries and borrows by the full
  adder's bit formulas, the wrapping operations throughout. Points use the complete projective formulas of Renes,
  Costello and Batina (2016, algorithms 4 and 6 for a = -3), so the point at infinity and P + P need no branch;
  they were first checked in a Python model against affine arithmetic, exceptional cases included. A scalar
  multiplication is 64 windows of 4 bits with a 16-entry table read whole and kept by a mask. Inverses are by
  Fermat, over the public exponents p - 2 and n - 2. Nonces are RFC 6979's (HMAC_DRBG with HMAC-SHA-256 or
  HMAC-SHA-384).
  Tests: RFC 6979 A.2.5 (the key pair; the SHA-256 and SHA-384 signatures over "sample" and "test", byte for
  byte, each also verified raw and as DER and refused when changed), the keys' and DER's refusals, ECDH between
  generated keys, and Wycheproof's `ecdh_secp256r1_ecpoint` (355), `ecdsa_secp256r1_sha256` (484, DER) and
  `ecdsa_secp256r1_sha256_p1363` (262) sets. The package has 138 tests; they pass compiled and interpreted (the
  interpreter takes 27 minutes on 8 jobs, mostly P-256's 1 101 Wycheproof cases), and the allocation sweep is
  clean (8 189 runs). Six mutations (the reduction's select, a step of the addition formula, the
  table lookup's mask, DER's minimal-integer rule, the range check of s, RFC 6979's initial V) are each caught;
  DER's needless-zero rule only by this package's own test, not by Wycheproof's set.
  **§4:** `mac`, `adc`, `sbb`, `reduceOnce`, `modSub` have no branch and no select. Clang turns the mask in
  `modAdd`'s reduction back into `cmp`/`csel`: a select, not a branch, and constant-time on arm64 (Arm lists CSEL
  among its data-independent-timing instructions) and on x86-64 (CMOV). The table lookup becomes NEON `bit`. The
  remaining branches are loop counters, the bits of the public exponents, the lengths, and in `ecdsaSign` the
  rejection of a nonce candidate out of range (RFC 6979 §3.2 h.3) and the r = 0 and s = 0 checks on the
  signature's own values. `tools/asm_scan.py` now lists conditional branches and selects apart, and scans every
  primitive by default. So far no optimisation barrier is needed (§4 item 2): clang has not turned a mask into a
  branch anywhere. GCC's scan is still to do.
  **Stage 1 is not done yet:** §3's differential test against OpenSSL and the dudect-style timing test, GCC's
  scan, and speed measured on an idle machine remain. Next: those.
- 2026-12-06: §3's differential test against OpenSSL. `tools/differential` is a small CeeSafe program that reads
  operations on standard input and answers in hex; `tools/differential.py` makes random inputs, asks OpenSSL for
  the same operations through Python's `cryptography` (51.0.1, OpenSSL 4.1.1), and compares. Each round covers
  SHA-384, HMAC-SHA-384, HKDF-SHA-256 and -SHA-384 (lengths up to 255 blocks), ChaCha20-Poly1305 sealing, opening
  OpenSSL's ciphertext and refusing it with one bit changed, X25519 on random u (the all-zero result refused by
  both), P-256 public keys, ECDH with OpenSSL's keys, ECDSA signing with SHA-256 and SHA-384 digests (RFC 6979
  nonces on both sides, so the DER signatures must be the same bytes), and verifying OpenSSL's random-nonce
  signatures, and refusing them over another digest; then the edges: P-256's keys 1, 2, n - 2 and n - 1 and the
  refused 0 and n. 1 000 rounds: 14 007 cases, none different. Only the test links OpenSSL; the package does not.
  Next: the timing test, GCC's scan, and speed on an idle machine.
- 2026-12-06: §3's timing test. `tools/timing` (CeeSafe) times each target with `Clock.monotonicNanos`, on a
  fixed secret (all zero but a last byte of 1: for P-256 the key d = 1, whose windows are all zero but one) and on
  random ones, the classes in random order; `tools/timing.py` computes Welch's t on all the times and under each
  of dudect's 100 percentile crops, and takes the largest. Targets: X25519 and P-256 ECDH (the private key),
  P-256's public key and ECDSA signing, ChaCha20-Poly1305 sealing (the key) and opening against a wrong tag that
  differs in its last byte only or everywhere, Poly1305, HMAC-SHA-384, SHA-384 (the message's content), HKDF.
  On this machine (Apple silicon, load average 4): every |t| below 2.7, with 200 000 samples of each fast target,
  50 000 of X25519 and 20 000 of each P-256 one; the threshold is 4.5. Two lessons, kept in the tools: the first
  run gave Poly1305 |t| = 25, from the harness, which drew class 1's random secret just before measuring it
  (every input is now made before any measuring, as dudect does); and a test that finds nothing must show it can
  find something, so a positive control leaks on purpose (64 dependent multiplications, some 80 ns, when a
  secret bit is set, against Poly1305's 900 ns) and must be caught: it is, at |t| = 262. A first control of 16
  linear steps was not caught: clang folded them into one. The timer ticks every 42 ns here; the test sees a
  leak of a few tens of nanoseconds, not of a few cycles. X25519 takes 68 µs and a P-256 scalar multiplication
  320 µs on this less loaded machine (§6's earlier figures were taken at load 76).
  Next: GCC's assembly scan, then stage 1's review.
- 2026-12-06: §4's scan with GCC: GCC 16.2 (Homebrew, arm64), `python3 tools/asm_scan.py --cc gcc-16 --cc clang`.
  The scanner had found each function's end by clang's `.cfi_endproc`, which GCC does not write on Mach-O; it now
  stops at GCC's `LFE` label too, or at the next function's symbol. **No conditional branch on a secret on GCC:**
  its branches are the lengths (`Poly1305.update` and `finish`, `chachaXor`, `ConstantTime.equal`), the loop of
  `scalarMul`, and in `ecdsaSign` the r = 0 and s = 0 checks and the nonce candidate's rejection, all as on clang.
  But **GCC sees through the masks more than clang does:** it turns `feSwap`'s masked swap, inlined into the
  ladder, and `scalarMul`'s masked table read into `csel` (8 and 12 of them), where clang keeps the masks (`bic`,
  `orr`, NEON `bit`). `csel` does not branch and is among Arm's data-independent-timing instructions, so this is
  constant time on arm64; the timing test agrees on the clang build. A clang build for x86-64
  (`-target x86_64-apple-macos13`) has no jump on a secret either: the ladder's 13 and `scalarMul`'s 3 are
  lengths, index bounds, loop counters and the stack guard; `modAdd`'s mask became 4 `cmov`. GCC for x86-64,
  which can make a jump of a select it judges predictable, is not checked: it needs Linux, and is left to CI.
  On §4 item 2: no compiler has yet turned a mask into a branch, so the rule does not call for the barrier. GCC
  rebuilding selects from the masks shows how little stands between the code and a branch, though: one heuristic
  in a later compiler. *Recommended: propose the CeeSafe ADR for `ConstantTime.select` and a value barrier anyway,
  before stage 2, rather than wait for a compiler to do it.*
- 2026-12-06: CI (`.github/workflows/ci.yml`), in the private repository `CeeSafe/ceetls`: the tests compiled on
  Linux x86-64 and macOS arm64, interpreted, and under the allocation sweep; the differential test (1 000
  rounds); the timing test, reported but not failing the run (a shared runner is noisy); and §4's scan on x86-64
  with GCC 13, GCC 14 and clang. `asm_scan.py --branch-free` fails the run if a function of its `BRANCH_FREE`
  list (the field and limb arithmetic, whose only inputs are secrets and constants) has a conditional branch on
  any compiler given; checked by a mutant `feSwap` that returns early when its bit is 0, which it catches on
  clang and GCC. The functions with lengths and loops are still read by a person.
  **CI's first x86-64 scans:** GCC 13 and 14 for x86-64 put conditional branches in three of those functions,
  none on a secret. `modAdd`'s and `feToBytes`'s were the stack protector's canary check, which Ubuntu's GCC
  enables by default; the scan now recognises it (`%fs:40`, `stack_chk_guard`) and keeps it apart. The others
  were loop counters: GCC for x86-64 does not unroll `feSwap`'s loop of 5 or `feToBytes`'s loop of 2 where GCC for
  arm64 and clang do. Both loops are now written out, so the functions are straight-line on every compiler, and
  the scan prints the instructions before every branch so that a reader sees what it tests. GCC for x86-64 made
  no branch on a secret anywhere. The timing job on a shared x86-64 runner gave `aead-open-tag` |t| = 5.06 at one
  of its 101 crops (1.78 here). `ConstantTime.equal`'s x86-64 code has no early exit (a length check, the loop's
  counter, then `sete` on the OR of the differences), and the control's 11 ns gave |t| = 447 there, so this
  reads as the runner's noise against a maximum taken over 101 tests; the job reports and does not fail the run.

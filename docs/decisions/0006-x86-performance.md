# ADR 0006 — Performance on x86-64: what the second benchmark found

**Status:** accepted 2026-12-09 (the owner: "I accept the ADR as written"): §4's four answers as recommended.
Proposed the same day. **Builds on:**
- ADR 0005, the first performance stage (Apple M1), and its rule for variable-time code (§2.1);
- CeeSafe ADRs 0324, 0332 and 0333 (value barrier, `carryingAdd`, `U32x4`), released in ceesafec 0.95.71;
- CeeSafe ADR 0058 (withdrawn): the generated C stays at `-O2`.

**Scope:** ceetls's cryptography and record layer, plus proposals to CeeSafe for what only the compiler, lib/core,
lib/std or the runtime can do. Nothing changes in ceetls's public API.

## 1. Context

### 1.1 The x86-64 run

`tools/bench.py run` on hanan: AMD Ryzen 5 PRO 3600 (Zen 2), one core pinned. The CPU has AES-NI, PCLMULQDQ,
AVX2, BMI2, ADX and SHA-NI, but no AVX-512 and no VAES. Each figure is the median of five 2-second rounds. Rounds 2–5
agree within 2%. Handshakes are per second, bulk figures are MB/s, and each cell is client / server.

| Scenario | ceetls | OpenSSL 3.6.4 | OpenSSL's lead | The fastest | Its lead |
|---|---|---|---|---|---|
| P-256 handshakes | 1,076 / 3,360 | 2,973 / 5,195 | 2.8× / 1.5× | 6,592 / 14,900 (rustls, aws-lc-rs) | 6.1× / 4.4× |
| RSA-2048 handshakes | 2,575 / 347 | 3,959 / 1,467 | 1.5× / **4.2×** | 11,173 / 1,803 (rustls, aws-lc-rs) | 4.3× / 5.2× |
| Resumed | 5,643 / 5,572 | 6,435 / 6,123 | 1.14× / 1.10× | 19,606 / 18,629 (rustls, aws-lc-rs) | 3.5× / 3.3× |
| AES-128-GCM | 1,372 / 956 | 3,399 / 3,487 | **2.5× / 3.6×** | 4,532 (GnuTLS) / 4,338 (Go) | 3.3× / 4.5× |
| AES-256-GCM | 1,314 / 949 | 3,172 / 3,268 | 2.4× / 3.4× | 3,982 / 3,501 | 3.0× / 3.7× |
| ChaCha20-Poly1305 | 335 / 305 | 1,826 / 1,856 | **5.4× / 6.1×** | 2,462 / 2,432 (rustls, ring) | 7.3× / 8.0× |

ceetls is last in every row; GnuTLS 3.7.9 beats it in all of them. Compared with the M1 run (ADR 0005 §6), x86-64
loses most on AES-GCM (1.6× / 2.2× behind OpenSSL on M1) and on ChaCha20 (3.3×). The handshake rows match the A/B
figures in ADR 0005's log.

### 1.2 Where the time goes

`perf record` of each scenario on `tools/bench/ceetls`'s harness:

| Scenario | Profile (share of samples) |
|---|---|
| P-256 | `montMul` 47%, `feMul` + `feSquare` 16%, `reduceOnce` 6%, `pointDouble` 5%, SHA-256 5%, `fpAdd`/`fpSub` 6% |
| RSA-2048 | `CtModulus.square` 52%, `CtModulus.mul` 16%, `RsaPublicKey.montMul` 8%, `power` 6%, `ctReduceOnce` 5% |
| Resumed | `feMul` 33%, `feSquare` 21%, SHA-256's `compress` 18%, `x25519Ladder` 15% |
| AES-128-GCM | `cee_aesgcm_ctr` 55%, `cee_gh_update` 21%, `RecordProtection.open` 9%, `ByteOrder.readU64LE` 8% |
| ChaCha20-Poly1305 | `quarterRound4` 42%, `chachaXor` 21%, `polyBlock` 16%, `ByteOrder.readU64LE` 9% |

What the disassembly and the generated C show:

1. **AES-GCM's counter blocks stall the store-to-load forwarding.** The runtime's `cee_aesgcm_ctr` (the
   `rt_io.c` that ships with ceesafec) writes each counter block one byte at a time, then reads it back as one
   16-byte load. That load cannot be forwarded from the byte stores and waits for them to reach the cache: 65% of
   the CTR function's samples are on that one instruction. The CTR pass and the GHASH pass are also separate, and
   GHASH combines four blocks per reduction.
2. **Every multiply-accumulate does two multiplications.** `mac` and `productParts` use `wrappingMul` and
   `mulHigh` of the same operands. The C does `a * b` and `(u128)a * b >> 64` separately, and gcc emits an `imul`
   and a `mul` (`feMul`: 25 `imul` + 15 `mul` for 25 products).
3. **The hot loops are not unrolled or inlined at `-O2`.** P-256's `montMul` is the generic 4-limb loop, shared by
   p and n, with its loops intact. `quarterRound4` is a call with its 16-word state in memory, 80 calls per four
   blocks. `ByteOrder.readU64LE` (lib/core) is an out-of-line call with two range checks per 8 bytes.
4. **RSA moves 1–2 KiB per operation for 16-limb numbers.** `CtModulus.mul` and `square` work on `[u64; 128]`
   (1 KiB) and `[u64; 256]` (2 KiB) arrays whatever the size. Each zeroes them, wipes them and returns a copy
   (`rep stos`/`rep movs`, about 15% of `square`). In `square`'s inner loop the carry is kept on the stack: a
   store and a reload on each iteration take 37% of its samples.
5. **The padding scan is a third of receiving.** `lastNonZero`, which finds the content type in constant time
   (RFC 8446 §5.4), reads every 8 bytes through the out-of-line `readU64LE`. After experiment A below, it is 28% of
   the receive side.
6. **SHA-256 has no hardware path.** lib/std's `Sha256.compress` is portable code; the CPU's SHA-NI is unused.

### 1.3 Three experiments on the generated C

Each experiment edits the C that `ceesafec build --emit c` writes for the harness, built with gcc 12 on hanan and
measured A/B in the same session:

| Experiment | What changed | Result |
|---|---|---|
| A. The AES counter in a register | the nonce block loaded once; each counter put in with `_mm_insert_epi32` | AES-128-GCM ×2.00 / ×1.58 (1,376 → 2,752 / 956 → 1,509 MB/s); AES-256 ×1.91 / ×1.55 |
| B. One widening multiply | `mac` and `productParts` as one `unsigned __int128` product | RSA ×1.26 / ×1.29 (2,579 → 3,242 / 347 → 448); P-256 ×1.06 / ×1.04; resumption ×1.01 |
| C. B, at `-O3 -funroll-loops` | the compiler's flags only | over B: P-256 ×1.33 / ×1.16 (to 1,517 / 4,031); RSA ×1.10 / ×1.11; ChaCha20-Poly1305 ×1.73 / ×1.78 (to 581 / 543); resumption ×1.05 |

C is not a plan: CeeSafe keeps `-O2` (its ADR 0058). It measures what straight-line code gains, which this ADR's
steps write by hand in ceetls.

## 2. Decision

### 2.1 The rule this stage keeps

ADR 0001 §4's constant-time rule and ADR 0005 §2.1's `…Public` rule are unchanged. Every new secret function joins
`tools/asm_scan.py`'s BRANCH_FREE list on both x86-64 compilers (gcc 12 and clang 14) and on arm64. No assembly in
ceetls (ADR 0005 §2.3): what the compiler cannot do goes to CeeSafe.

### 2.2 The steps in ceetls

| Step | What | Where | Expected (x86-64) |
|---|---|---|---|
| 1 | **ChaCha20 written out.** The four-block state as 16 local `U32x4` values. The quarter rounds written out by hand, as `chachaBlock`'s scalar rounds already are, with no call or array per round. XOR the key stream 8 bytes at a time with no `readLE` call (see C4). | `src/crypto/chacha20.cee` | ChaCha20-Poly1305 ×1.6–1.7 (about 550 MB/s), as C measured |
| 2 | **P-256's field multiplication, straight-line.** `fpMul` and `fpSquare` with their 16 products written out, and p's words used as constants: p's limbs are 2^64 - 1, 2^32 - 1, 0 and 2^64 - 2^32 + 1, so m0 = 1 and q is t0. The generic loop stays for n. | `src/crypto/p256.cee` (P-384 the same way after) | P-256 ×1.3 / ×1.15 at once (as C), more with the constants |
| 3 | **RSA's working arrays sized for the operands.** `mul` and `square` write into a caller's buffer instead of returning a copy. Zero only the limbs in use; wipe the scratch once per exponentiation, not on every operation. Carry in a local that stays in a register (a straight inner loop of four limbs at a time). | `src/crypto/rsa_sign.cee`, `rsa.cee` | RSA server ×1.2–1.4 on top of C1 |
| 4 | **The padding scan in vectors.** `lastNonZero` keeps its constant time: every byte read, the last nonzero chosen by masks. It reads 16 or 32 bytes per step through `U64x2`, or four `u64`s ORed, with no call per word. | `src/tls/record.cee` | AES-GCM receiving ×1.25–1.35 on top of A |

### 2.3 What ceetls asks of CeeSafe

Each item is a CeeSafe ADR of its own, numbered with the other sessions (ADR 0005 §4, question 6). They are listed
by measured gain:

| Ask | What | Measured or expected |
|---|---|---|
| C1 | **AES-GCM's counter in a register** in the runtime: the nonce block loaded once, each counter inserted (SSE4.1) or added to a byte-swapped block (SSSE3), on x86-64 and arm64 alike. Then **one pass**: CTR and GHASH interleaved, 8 blocks per reduction with H to H^8. | A: ×2.0 sending, ×1.58 receiving; one pass another ×1.2–1.4 (OpenSSL's method) |
| C2 | **A widening multiply:** `u64.wideningMul(b) -> (u64, u64)` (or the emitter fusing `wrappingMul` and `mulHigh` of the same operands into one product). | B: RSA ×1.26–1.29, P-256 ×1.04–1.06 |
| C3 | **SHA-256 on the CPU's instructions:** SHA-NI on x86-64, the SHA2 extension on arm64, chosen when the hash is made as AES-GCM is. | SHA-256 is 18% of resumption and 5% of P-256: about ×1.15 on resumption |
| C4 | **`ByteOrder.read…`/`write…` inline:** one unaligned load or store and one range check, as the runtime's helpers in `rt.h` are inlined. | 8–12% of both bulk profiles; every parser gains |
| C5 | **256-bit lanes and lane shuffles** (`U32x8`; ADR 0333 §4, "later"), so that ChaCha20 does eight blocks on AVX2 and transposes its output in vectors. | ChaCha20 from about 550 to about 900–1,100 MB/s (others run 8 or 16 blocks) |

C1 does not wait for this ADR to be accepted: it is a defect in shipped code, with a one-line fix measured here.

### 2.4 Order

1. C1's first half (the counter) and step 4: they close the AES rows and need no new language feature.
2. Steps 1 and 2: the largest gains in ceetls's own code.
3. C2 with step 3: RSA, the worst handshake row.
4. C3, C4, and C1's second half (one pass).
5. C5, then ChaCha20 on eight lanes.

### 2.5 Done when

Every row is **within 2× of OpenSSL 3.6.4 on both machines** (hanan and the M1), and no row on the M1 is slower
than in ADR 0005's last run. Expected, on x86-64:

| Row | Today | Target (OpenSSL ÷ 2) | Expected |
|---|---|---|---|
| P-256 client | 1,076 | 1,487 | about 1,700–1,900 (steps 2 and C2) |
| RSA-2048 server | 347 | 734 | about 550–650 (C2 and step 3): **may miss** |
| Resumed | 5,643 / 5,572 | met | about 6,500 (C3) |
| AES-128-GCM | 1,372 / 956 | 1,700 / 1,744 | about 3,000 / 2,200 (C1 and step 4) |
| ChaCha20-Poly1305 | 335 / 305 | 913 / 928 | about 550 (step 1); about 900–1,100 with C5 |

The rows at risk are RSA signing and ChaCha20. If RSA stays short after step 3, the next lever is MULX and ADX
(two independent carry chains), which C cannot express portably: a CeeSafe proposal like C2. If ChaCha20 stays
short, it waits on C5.

## 3. Testing

- **Unchanged and passing:** every existing test (compiled, interpreted, under the allocation sweep), RFC 8448's
  traces, Wycheproof's vectors, x509-limbo, and `tools/differential.py` against OpenSSL.
- **New tests:**
  - step 1: the written-out four-block ChaCha20 against `chachaBlock`, as `chachaFourBlocksMatchOneAtATime` does;
  - step 2: `fpMul` and `fpSquare` against the generic `montMul`, with 10,000 random elements and the edge values
    (0, 1, p - 1, the limbs at 2^64 - 1);
  - step 3: `mul` and `square` against today's versions for every size, 2048 to 8192 bits;
  - step 4: `lastNonZero` against a byte-at-a-time reference, for every length from 0 to 300 and the padding at
    every position.
- **Constant time:** the scan's BRANCH_FREE list on gcc 12 and clang 14 (x86-64), and on Apple clang and gcc-16
  (arm64). The timing test (100,000 samples): aead-seal, aead-open-tag, p256-sign, rsa-sign and x25519, before and
  after.
- **The benchmark:** A/B on hanan for each step, as in ADR 0005's log. A full `tools/bench.py run` on both
  machines at the end, recorded in `docs/benchmark.md`.

## 4. Questions for the owner

1. **The step order.** ***Recommended as §2.4.*** AES-GCM first: the largest gain for the smallest change.
2. **C1 as a fix rather than an ADR.** The counter stall is a defect in shipped runtime code, with no API or
   language change. ***Recommended: a fix with a test, released in the next ceesafec (0.95.73).*** The one-pass
   GHASH gets its own ADR.
3. **C2's form.** A `wideningMul` method is explicit and also helps the interpreter. Fusing in the emitter needs no
   change in ceetls but is a pattern match that a reordering can defeat. ***Recommended: the method.***
4. **The benchmark's build flags.** OpenSSL and BoringSSL build their C at `-O3`, and rustls's release profile is
   `opt-level=3`. ceetls's harness builds at CeeSafe's `-O2`. ***Recommended: keep `-O2`, and record it in
   `docs/benchmark.md`.*** That is what users get; the steps write the code so that `-O2` is enough.

## 5. Estimate

| Work | Time |
|---|---|
| Step 1, ChaCha20 written out, tests | 1 day |
| Step 2, P-256 field (then P-384), tests | 3 days |
| Step 3, RSA buffers and inner loop, tests | 2 days |
| Step 4, the padding scan, tests | ½ day |
| C1 (counter fix, then the one-pass ADR) in CeeSafe | ½ day, then 3 days |
| C2, C3, C4 in CeeSafe, each an ADR and a release | 1–2 days each |
| C5 in CeeSafe | 1 week |
| Benchmarks on both machines, `docs/benchmark.md` | 1 day |

About 3 weeks, half of it in CeeSafe.

## 6. Progress

- 2026-12-09: proposed. The x86-64 run's raw results are kept on hanan (`/root/ceetls-ci/bench/run-x86.json`);
  the profiles and the three experiments' builds are in `/root/prof`.
- 2026-12-09: the owner accepts the ADR as written ("I accept the ADR as written"). Work starts by §2.4: C1's
  counter fix in CeeSafe, and step 4.
- 2026-12-09: C1's first half, the AES-GCM counter (CeeSafe branch `fix/aesgcm-counter`, d37c176b, not yet
  released):
  - **The change.** The runtime loads the nonce block once per call and puts each counter into its last four bytes
    in a register: `movd`, `pslldq` and `por` on x86-64 (SSE2), `vsetq_lane_u32` on little-endian AArch64.
  - **Measured on hanan** (the harness's C from the fixed compiler, gcc 12 `-O2`, three runs of each, A/B):
    AES-128-GCM ×2.00 sending and ×1.60 receiving (1,376 to 2,746, 958 to 1,530 MB/s); AES-256-GCM ×1.92 and ×1.54.
    Resumption unchanged. On the M1, ×1.4–1.6, from noisy runs.
  - **Tests.** CeeSafe's AES corpus and `tools/aes_gcm_check.py` (608 model cases; parity with lib/std's own code
    natively and on x86-64); ceetls's 824 compiled tests built with the fixed compiler.
- 2026-12-09: step 4, the padding scan (§2.2):
  - **The change.** `lastNonZero` takes 32 bytes at a time and keeps the last group that is not zero, then finds
    the last word in that group. The four words are read in the loop itself. A first version called a helper,
    which gcc did not inline either (×1.05). The group's index goes through wrapping arithmetic, so that no
    overflow check branches on it.
  - **Measured on hanan**, on top of C1: AES-128-GCM receiving ×1.51 (1,529 to 2,310 MB/s); sending unchanged.
  - **Tests.** `paddingSearchMatchesBytewise` covers every length up to 100 (three groups and every tail). It
    tests each last-byte position twice: with every byte before it non-zero, and with that byte alone. Its random
    records are unchanged. It passes compiled and interpreted (98 s; it was 114 s); 824 compiled; the allocation
    sweep.
  - **Constant time.** On clang (arm64) the branches are the loops' bounds over the length, the subslices' range
    checks, and the `8 * lastWord` overflow check that ADR 0005 reviewed. gcc-16 vectorizes the group loop; its
    branches are the length and the range checks.
  - **Where AES-GCM stands on hanan:** 2,746 / 2,310 MB/s, against OpenSSL 3.6.4's 3,399 / 3,487. Both are within
    2× (1.24× / 1.51×), so the AES rows meet §2.5 once C1 is released.
- 2026-12-09: step 1, ChaCha20 written out (§2.2):
  - **The change.**
    - `chachaBlocks4` keeps the state as sixteen local `U32x4` values, and its double round is written out. The
      four independent quarter rounds of each half are interleaved step by step. `quarterRound4` is gone.
    - The key stream is XORed in by `xorBytes`, one call per 256 bytes, whose byte loop the C compiler vectorizes.
      It was 64 calls of `readLE` and `writeLE`.
    - The sixteen values are not wiped one by one: that only forced them out to the stack. `x`, the final state,
      is wiped as before.
  - **Measured on hanan**, A/B against step 4's build: ChaCha20-Poly1305 ×1.58 / ×1.56 (330 to 522, 323 to 504
    MB/s). `chachaXor`, with the rounds inlined, is now 59% of the run, and `polyBlock` 24%. On the M1, no
    regression could be seen, but the machine was under load (load average 30). The runs are to be repeated.
  - **Tests.** 824 compiled; the ChaCha20 tests interpreted (3½ minutes, `chachaFourBlocksMatchOneAtATime`
    included) and under the allocation sweep.
  - **Constant time.** gcc-16 (arm64) leaves no branch in `chachaBlocks4` and one length check in `xorBytes`. On
    clang the branches are the key's and nonce's length checks, the loops' bounds, and the vectorizer's checks that
    `xorBytes`'s two slices do not overlap. `xorBytes` joins the scan's reviewed list, and `quarterRound4` leaves it.
- 2026-12-09: step 2, P-256's field multiplication written out (§2.2):
  - **The change.**
    - `fpMontMul` is `montMul` for p, with its sixteen products and four reductions written out.
    - p's words are constants: q is each row's low limb, the term for limb 0 is q·2^64 with no multiplication, and
      the term for the zero limb is only its carry.
    - `fpMul`, `fpSquare`, `fpToMont`, `fpFromMont` and `fpInvert` use it. The generic `montMul` stays for n.
  - **Measured on hanan**, A/B against step 1's build: P-256 handshakes ×1.30 / ×1.09 (1,080 to 1,405, 3,370 to
    3,677). `fpMontMul` is now 27% of the client's run; `feMul` and `feSquare` (X25519) 19%; `montMul` (n) 9%;
    `reduceOnce` 7%.
  - **Tests.** `p256FieldMultiplicationMatchesMontMul` checks every pair of eleven edge values (0, 1, 2, p - 1, p -
    2, 2^255 - 1, R² and others), then 10,000 random pairs and squares below p. 825 compiled.
  - **Constant time.** `fpMontMul` joins BRANCH_FREE: no conditional branch on Apple clang, gcc-16, gcc 12 and
    clang 14.
  - **Still to do.** The P-256 client is at 1,405 against the target of 1,487; C2 (one multiplication per product)
    is expected to close it. P-384 gets the same treatment after C2 (done before it: see below).
- 2026-12-09: step 3, RSA's working arrays (§2.2):
  - **The change.**
    - `mulInto` and `squareInto` write into the caller's buffer, with the caller's working space, and zero only the
      limbs in use. `mul` and `square` stay as wrappers for the paths that are not hot.
    - `power` alternates five squarings between two buffers. It reuses its window's choice, and wipes its working
      space once, at the end.
    - `ctReduceOnce` makes two passes, the first for the final borrow only, instead of keeping the difference in
      1 KiB.
  - **Measured on hanan**, A/B against step 2's build: the RSA server ×1.25 (346 to 433); the client unchanged.
    `squareInto` is 55% of the server's run.
  - **What is left: the carry on the stack.** The `carryingAdd` in `mac` is emitted as a call that writes the
    carry through a pointer into a stack tuple. In a loop that also stores to `t` through a pointer, gcc cannot
    keep it in a register: each carry is stored and loaded again, on the critical path, and that one load is 27% of
    `squareInto`'s samples. P-256's straight-line `fpMontMul` does not have this problem. C2 (one widening
    product) removes it; experiment B was ×1.29. C2's proposal also asks for `carryingAdd` to be emitted without the
    pointer.
  - **Tests.** 825 compiled; eight signing tests interpreted (the blinding pair, the 2049-bit key, five of
    Wycheproof's signing cases, a TLS server with a PKCS #1 key); the allocation sweep on the signing tests.
  - **Constant time.** `mulInto` and `squareInto` join the scan's reviewed list beside `mul` and `square`. Their
    branches (clang, arm64) are the loops over the limb count, the range checks, and the vectorizer's checks that
    buffers do not overlap.
- 2026-12-09: C2, CeeSafe ADR 0336 (`wideningMul`, `carryingMulAdd`, and carries emitted through a scalar of the
  call's own), accepted ("I accept ADR 0336 as written") and implemented on CeeSafe branch `adr/0336-widening-mul`;
  not yet released.
  - **Measured on hanan**, A/B with that compiler, `mac` as `carryingMulAdd` and RSA's squaring diagonal as one
    `wideningMul`: RSA handshakes ×1.25 / ×1.82 (server 343 to 623), P-256 ×1.08 / ×1.05 (client 1,400 to 1,510:
    past its target of 1,487), resumption and ChaCha20-Poly1305 unchanged.
  - **Not in X25519 or Poly1305.** There, every product is independent, and `wideningMul` was ×0.95 on resumption
    and ×0.97 on ChaCha20-Poly1305. They keep `wrappingMul` and `mulHigh`.
  - ceetls adopts it once a ceesafec with it is released, and CI moves to that version.
- 2026-12-09: step 2's second half, P-384's field multiplication written out (§2.2), done before C2: the products
  go through `mac`, so C2's adoption changes `mac` alone and reaches both curves.
  - **The change.** `p384FpMontMul` is `montMul6` for P-384's p, its 36 products and six reductions written out with
    p's words as constants. -p^-1 mod 2^64 is 2^32 + 1, so each row's q is t0 + (t0 << 32): a shift and a wrapping
    add in place of a multiplication. `p384FpMul`, `p384FpSquare`, `p384FpToMont`, `p384FpFromMont` and
    `p384FpInvert` use it. The generic `montMul6` stays for n.
  - **Measured on hanan**, A/B against step 3's build (a P-384 micro-benchmark, five alternating runs of 2 s):
    ECDH ×1.30 (780 to 1,015 a second), signing ×1.19 (2,125 to 2,520), verification ×1.26 (757 to 958).
  - **Tests.** `p384FieldMultiplicationMatchesMontMul` checks every pair of twelve edge values (0, 1, 2, p - 1,
    p - 2, 2^383 - 1, R² and others), then 10,000 random pairs and squares below p: 40 s interpreted. 826 compiled.
  - **Constant time.** `p384FpMontMul` joins BRANCH_FREE: no conditional branch on Apple clang, gcc-16, gcc 12 and
    clang 14.
- 2026-12-09: C1's first half and C2 released in ceesafec 0.95.74 (CeeSafe 9d0b913e, tag v0.95.74), on 0.95.73;
  ceetls adopts them.
  - **The change.** `mac` is one `carryingMulAdd`, and RSA's squaring diagonal one `wideningMul`. X25519 and
    Poly1305 keep `wrappingMul` and `mulHigh`, as measured above. CI, the README and every package's `ceesafec`
    line move to 0.95.74. The AES-GCM counter fix is in the runtime, so it needs no change here.
  - **Measured on hanan**, P-384 micro-benchmark A/B against the written-out field on 0.95.72: ECDH ×1.20 (1,018 to
    1,221 a second), signing ×1.19 (2,523 to 3,012), verification ×1.20 (962 to 1,152). RSA and P-256 as in C2's
    entry above.
  - **Tests.** 826 compiled; web 23, dtls 2, quic 31; every package CI checks passes `ceesafec check`.
  - **Constant time.** BRANCH_FREE's 19 functions have no conditional branch on Apple clang and gcc-16.
- 2026-12-10: the full run (§3), on ceetls main c43bb4d with ceesafec 0.95.74, on both machines; recorded in
  `docs/benchmark.md`, "The full run after ADR 0006's first steps". hanan's raw results are in `/root/ceetls-ci/bench/run-x86-074.json`.
  - **Against §2.5's targets (OpenSSL 3.6.4 ÷ 2), on x86-64:**

    | Row | Before | Target | Now | Met |
    |---|---|---|---|---|
    | P-256 client | 1,076 | 1,476 | 1,501 | yes, just (1.97×) |
    | RSA-2048 server | 347 | 728 | 617 | **no** (2.36×) |
    | Resumed | 5,643 / 5,572 | met | 5,618 / 5,536 | yes (1.14× / 1.09×) |
    | AES-128-GCM | 1,372 / 956 | 1,686 / 1,732 | 2,723 / 2,329 | yes (1.24× / 1.49×) |
    | ChaCha20-Poly1305 | 335 / 305 | 905 / 917 | 521 / 504 | **no** (3.47× / 3.64×) |

  - **On the M1**, every row is within 2× except the RSA-2048 server (2.11×) and ChaCha20-Poly1305 (2.59× /
    2.70×). Against ADR 0005's last run (§6 there; 1-second rounds), every row is faster except resumption:
    6,507 / 6,463 against 6,617 / 6,560, 1.7% / 1.5% lower. That is inside the M1's run-to-run spread (under 10%
    in most rows of the first run), and that run used 1-second rounds against 2-second rounds here. It is not
    shown to be a loss, nor shown not to be; an A/B of the two builds would settle it.
  - **So §2.5's "done when" is not met:** the two rows at risk in §2.5 are the two that miss. As §2.5 says, RSA's
    next lever is MULX and ADX (two carry chains), and ChaCha20's is C5 (eight lanes). Both are CeeSafe proposals.
- 2026-12-10: C3 and C1's second half released in ceesafec 0.95.75 (CeeSafe 6b10fb6c, tag v0.95.75), on 0.95.74;
  ceetls's CI moves to it. Neither needs a change here: both are in the runtime.
  - **C3, CeeSafe ADR 0337.** `Sha256` compresses on the SHA extensions (x86-64) and SHA2 (AArch64) where the CPU
    has them. Measured with this harness, A/B against 0.95.74: resumption ×1.29 / ×1.29 on the M1 and ×1.17 /
    ×1.17 on hanan; P-256 handshakes ×1.10 / ×1.24 and ×1.04 / ×1.12; RSA ×1.17 / ×1.03 and ×1.10 / ×1.02.
  - **C1's second half, CeeSafe ADR 0338.** GHASH folds eight blocks per reduction, with three carry-less
    multiplications each (Karatsuba). On AArch64 seal and open run CTR and GHASH in one pass. On x86-64 one pass
    was no faster in C, so they keep two. On Zen 2 GHASH had been 45% of the AES-GCM run, the CTR pass 34%.
    Measured with this harness, A/B against 0.95.74: AES-128-GCM ×1.63 / ×1.53 on the M1 (5,899 / 4,803 MB/s) and
    ×1.12 / ×1.10 on hanan (3,028 / 2,556 MB/s); AES-256-GCM ×1.56 / ×1.48 and ×1.10 / ×1.09.
  - **C4 dropped.** Inlining every `ByteOrder` call in the harness's C (54 calls) gave ×1.04 on ChaCha20-Poly1305
    and nothing on AES-GCM or resumption on hanan: steps 1 and 4 had already taken `readLE` out of the hot loops.
  - **What is left on x86-64 AES-GCM.** The padding scan, which reads the whole record in constant time, is 9% of
    the receive run. Scanning from the end would leak the padding's length by timing; that is the owner's call,
    and it is unchanged.
- 2026-12-10: C5 released in ceesafec 0.95.76 (CeeSafe ADR 0339, tag v0.95.76), on 0.95.75; ceetls requires it.
  - **C5, CeeSafe ADR 0339.** lib/std has `ChaCha20Poly1305`, with ceetls's API and ceetls's code as its fallback; the
    runtime runs ChaCha20 eight blocks at a time, in AVX2 on x86-64 CPUs that have it and in pairs of NEON registers
    on AArch64. ceetls's own `src/crypto/aead.cee` goes; `ChaCha20` and `Poly1305` stay (QUIC's header protection,
    the timing tool). Measured with this harness, ceetls's own type against lib/std's on the same compiler:
    ChaCha20-Poly1305 ×2.28 / ×2.16 on hanan (1,223 / 1,121 MB/s, against OpenSSL's 1,810 / 1,834) and ×1.77 /
    ×1.75 on the M1 (1,005 / 969 MB/s). That row is now within 2× of OpenSSL on both machines.
  - **`copyWithin`, in the same release.** lib/core's `copyWithin` is one `memmove` after its range checks; it had
    been a byte loop. ceevpn's profile on a Xeon found it a fifth of each tunnel daemon's time (ceetls's
    `removePrefix`). This harness hardly moves (×1.00 AES-GCM, ×1.04 ChaCha20 on hanan); ceevpn's tunnel, with
    ceetls PR #19's buffer changes, goes from 1,101 / 1,193 / 1,261 to 1,525 / 2,103 / 2,162 Mbit/s (1 stream, 4,
    4 reverse), against OpenSSL 3.0's 1,375 / 1,440 / 1,876, at 10.5 CPU s/GB against 13.7.
  - **Left of §2.5:** RSA-2048's server row (MULX and ADX, a CeeSafe proposal).
- 2026-12-10: RSA's Montgomery arithmetic from lib/std (CeeSafe ADR 0340, released in ceesafec 0.95.77); ceetls
  requires it. Every row of §2.5 is now within 2× of OpenSSL on both machines.
  - **CeeSafe ADR 0340.** lib/std's `Montgomery.multiply` and `square` on limb slices; the runtime runs rows of MULX
    products on two carry chains (ADCX, ADOX) on x86-64 CPUs with BMI2 and ADX, unrolled for 16, 24, 32, 48 and 64
    limbs, and a column of products at a time on AArch64; lib/std's own CIOS code elsewhere and in the interpreter.
  - **In ceetls.** `CtModulus.mulInto` and `squareInto`, and `RsaPublicKey.montMul`, call it; their loops, and the
    working space `power` threaded through them, go. `tools/asm_scan.py` lists lib/std's own Montgomery code (its
    branches are its loops' counters and the checks of lengths and m0); the runtime's kernels are covered by
    CeeSafe's `montgomery_check.py` against Python's integers and by ADR 0340.
  - **Measured** with this harness, before and after on the same compiler, RSA-2048 server handshakes a second:
    hanan 577 → 967 (×1.68), the M1 685 → 946 (×1.38), against OpenSSL 3.6.4's 1,455 and 1,416: 1.50× behind on
    both. Client handshakes ×1.27 on hanan (3,517 → 4,473) and ×1.21 on the M1 (4,081 → 4,948).
- 2026-12-10: the latest run, ceetls and OpenSSL only, on ceetls main d829cce with ceesafec 0.95.77, on both
  machines. It is recorded in `docs/benchmark.md` as "The latest run". hanan's raw results are in
  `/root/ceetls-ci/bench/run2-x86-077.json`.
  - **Against §2.5's targets (OpenSSL 3.6.4 ÷ 2), on x86-64:**

    | Row | Full run | Target | Now | Met |
    |---|---|---|---|---|
    | P-256 client | 1,501 | 1,462 | 1,560 | yes (1.87×) |
    | RSA-2048 server | 617 | 726 | 966 | yes (1.50×) |
    | Resumed | 5,618 / 5,536 | met | 6,544 / 6,451 | yes (0.97× / 0.94×) |
    | AES-128-GCM | 2,723 / 2,329 | 1,682 / 1,730 | 3,029 / 2,551 | yes (1.11× / 1.36×) |
    | ChaCha20-Poly1305 | 521 / 504 | 902 / 915 | 1,230 / 1,135 | yes (1.47× / 1.61×) |

  - **On the M1**, every row is within 1.6×. The RSA-2048 server is at 1.50× (967 against 1,452) and
    ChaCha20-Poly1305 at 1.58× / 1.57×.
  - **So §2.5's "done when" is met** on both machines.

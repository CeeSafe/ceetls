# ADR 0005 — Performance: closing the gap that the benchmark found

**Status:** accepted 2026-12-08 (the owner: "I accept the ADR as written with your recommendations"): §4's six
answers as recommended. Proposed the same day. **Builds on:**
- ADR 0001, the plan, and its constant-time rule (§4);
- ADRs 0002 to 0004, which built what is measured here;
- docs/benchmark.md, the measurements (PR #12).

**Scope:** this repository only. Nothing changes in ceetls's public API, in CeeSafe.Web or in CeeSafeLibs. Anything
that needs the compiler or lib/std goes to a CeeSafe ADR of its own (§4 question 6).

## 1. Context

### 1.1 What the benchmark found

`tools/bench.py` compares ceetls with seven other implementations: OpenSSL 3.6 and 4.1, BoringSSL, rustls (with
aws-lc-rs and with ring), GnuTLS and Go. It measures TLS 1.3 on one core of an Apple M1. ceetls is the slowest in
every scenario, by 2 to 10 times against the fastest:

| One core | ceetls | OpenSSL 3.6.4 | The fastest |
|---|---|---|---|
| Full handshakes/s, P-256 (client / server) | 685 / 1,868 | 3,817 / 6,814 | 7,057 / 14,374 |
| Full handshakes/s, RSA-2048, server | 200 | 1,408 | 1,756 |
| Resumed handshakes/s (client / server) | 5,494 / 5,393 | 7,986 / 7,689 | 20,275 / 18,819 |
| AES-128-GCM MB/s (send / receive) | 2,947 / 1,375 | 4,797 / 5,107 | 5,909 / 5,432 |
| ChaCha20-Poly1305 MB/s (send / receive) | 362 / 317 | 1,492 / 1,515 | 1,492 / 1,515 |

The primitives on their own, against `openssl speed` on the same machine:

| Operation | ceetls (ops/s) | OpenSSL 3.6.4 (ops/s) | Factor |
|---|---|---|---|
| X25519 | 15,411 | 32,553 | 2.1× |
| P-256 ECDSA sign | 2,882 | 55,093 | 19× |
| P-256 ECDSA verify | 1,497 | 18,172 | 12× |
| RSA-2048 sign | 207 | 1,787 | 8.6× |
| RSA-2048 verify | 14,769 | 68,767 | 4.7× |

The handshakes are almost entirely these primitives:
- A P-256 client spends 1.34 ms of its 1.46 ms on two signature checks.
- A P-256 server spends 412 µs of its 535 µs on one signature and one X25519.
- An RSA server spends 4.8 ms on its signature.

The protocol code shows in only two places:
- **Receiving:** it runs at half of ceetls's own sending speed.
- **A resumption:** it costs 120 µs per side beyond its X25519, against rustls's 50 µs for everything.

### 1.2 Why ceetls is slow: what the code does today

1. **ECDSA verification uses the constant-time scalar multiplication twice.**
   - `ecdsaVerify` (`src/crypto/ecdsa.cee`) computes u1·G + u2·Q as two calls of `scalarMul` and then a point
     addition.
   - Each call builds a table of 16 multiples of its point (15 additions), doubles 256 times, adds 64 times, and
     reads all 16 entries for each of its 64 windows.
   - Every input to a verification is public: the key, the signature and the digest. The constant-time code there
     buys nothing, and ADR 0003 §2.4 already lets RSA verification branch for the same reason.
2. **ECDSA signing builds a table of G's multiples on every signature.** k·G goes through the same generic
   `scalarMul`. Its 256 doublings are spent on a point that is the same every time.
3. **One generic Montgomery routine (`montMul`, CIOS) serves both of P-256's moduli.** p = 2^256 − 2^224 + 2^192 +
   2^96 − 1 allows a reduction by additions and subtractions of shifted words. Squaring has no routine of its own.
   P-384 is built the same way, on six limbs.
4. **RSA signing pays for a second exponentiation to unblind.** `src/crypto/rsa_sign.cee`:
   - blinds the base with r^e for a fresh random r;
   - unblinds modulo each prime with r^(p − 2) (Fermat, chosen so that no inverse needs a gcd that branches).
   That is a full 1024-bit exponentiation per prime on top of the signature's own, which roughly doubles the cost.
   The window is 4 bits, and squaring has no routine of its own.
5. **The receive path copies each record about five times** (`src/tls/server.cee`, `client.cee`):
   1. `feed` appends the bytes to `input`;
   2. `processRecords` copies each record into a new `record` vector, allocating it;
   3. `removePrefix` (`src/tls/wire.cee`) moves the rest of `input` down;
   4. the opened text is appended to `plaintext`;
   5. `read` copies it out.

   The send path copies less, but `takeOutput` also moves its buffer down.
6. **ChaCha20 makes one 64-byte block at a time**, as sixteen scalar words. The others run four or more blocks at
   once in NEON or SSE registers. Session tickets are sealed with ChaCha20-Poly1305 too, so a resumption pays for it.
7. **X25519** uses five 51-bit limbs, the usual 64-bit design, and is 2.1× slower than OpenSSL. The cause has not
   been looked at; it may be the C that `ceesafec` writes for its 128-bit products.

## 2. Decision

This is a stage of its own, stage 5, in seven steps. They are ordered by the gap each one closes for its cost. Each
step is one commit or more, and each records its benchmark rows in §6, re-measured with `tools/bench.py`.

### 2.1 The rule this stage keeps

ADR 0001 §4 still holds: arithmetic on a secret uses masks and the wrapping operations, never a branch or an index.
`tools/asm_scan.py --branch-free` checks the generated assembly of the functions in its list, and the timing test
measures. Every new function that touches a secret is added to both before its step is done.

The one change to the rule is question 1. A function whose every input is public may be variable-time. That covers
signature verification. Such a function's name ends in `Public`, and it never takes a secret.

### 2.2 The steps

| Step | What | Where | Expected |
|---|---|---|---|
| 1 | **The receive path without copies.** Open each record in place in `input`. Read through an offset rather than moving the buffer down on each record, and compact only when the offset passes half the buffer. `read` copies out of the opened record directly, and `takeOutput` gets the same offset. No allocation per record. | `src/tls/server.cee`, `client.cee`, `record.cee`, `wire.cee`; the TLS 1.2 and DTLS paths share the helpers | AES-GCM receiving close to sending (about 2× for the receiver); some of the resumption's 120 µs |
| 2 | **RSA blinding without a second exponentiation.** Keep a blinding pair (r^e, r⁻¹) with the key. Square both for each signature (Kocher's update), and make a fresh pair, as today, every 32 signatures or when the pair is in use (question 3). Add a 5-bit window and a Montgomery squaring. | `src/crypto/rsa_sign.cee` | RSA-2048 signing about 2.5–3×: from 207/s to 550–650/s |
| 3 | **Variable-time verification.** `ecdsaVerifyPublic` computes u1·G + u2·Q in one pass (Shamir's trick): width-5 NAF digits for both scalars, the doublings shared. G's odd multiples come from the table of step 4. | `src/crypto/ecdsa.cee`, `p256.cee`, `p384.cee` | P-256 verification 3–5×; the P-256 client about 3× |
| 4 | **A precomputed table for G.** k·G by a fixed comb over a table of G's multiples in affine form. The table is constant data, written by a tool (question 2), as the Mozilla roots are. Signing still reads every entry of a window's row and keeps one by a mask. Mixed addition (affine + projective) saves a third of an addition's multiplications. | `src/crypto/p256.cee`, `p384.cee`, a new `tools/p256_table.py` | P-256 signing 3–4×; ECDH key generation the same |
| 5 | **P-256's and P-384's own field arithmetic.** A reduction modulo p by words (Solinas), for both curves. A squaring routine for each. The generic Montgomery routine stays for the group order n. | `src/crypto/p256.cee`, `p384.cee` | 1.3–1.5× on every P-256 and P-384 operation, on top of steps 3 and 4 |
| 6 | **The resumption, profiled.** Profile it first. Then reduce what the profile shows. Suspects: the key schedule's HMAC calls (each hashes its key's pads afresh), the ticket's ChaCha20, and the vectors made per connection. | `src/tls/keyschedule.cee`, `ticket.cee`, `server.cee`, `client.cee` | 120 µs to 50–60 µs beyond X25519: about 1.5–2× on resumption |
| 7 | **ChaCha20 four blocks at a time**, in four parallel word arrays written so that the C compiler can vectorize them (question 5). Then look at X25519's generated C. | `src/crypto/chacha20.cee`, `x25519.cee` | ChaCha20-Poly1305 2–3× (about 800–1,000 MB/s); X25519 up to 1.5× |

### 2.3 What is not in this stage

- **Assembly**, in ceetls or in the C it is compiled to. ceetls stays CeeSafe end to end; whatever the compiler
  cannot be made to do goes to a CeeSafe ADR.
- **AES-GCM's own speed.** The cipher is lib/std's (`Aes128Gcm`, `Aes256Gcm`); sending is within 2× of the
  fastest, and only the copies around it are this stage's.
- **Multi-core behaviour, and the network.** The benchmark measures one core in memory, and so does this stage.
- **P-384's and RSA's other sizes** get the same code, not their own tuning.

### 2.4 Done when

Every row of the benchmark's two handshake tables and its bulk table is **within 2× of OpenSSL 3.6.4** on the same
machine. Each step is also checked against the gain expected for it in §2.2. With the expected gains, the rows end
near:

| Row | Today | Target (OpenSSL 3.6.4 ÷ 2) | Expected after stage 5 |
|---|---|---|---|
| P-256 client | 685 | 1,909 | about 2,500 |
| P-256 server | 1,868 | 3,407 | about 5,000 |
| RSA-2048 server | 200 | 704 | about 600–700 (question 3 decides) |
| Resumption, each side | about 5,400 | about 3,900 | about 8,000 |
| AES-128-GCM receive | 1,375 MB/s | 2,554 MB/s | about 2,800 MB/s |
| ChaCha20-Poly1305 send | 362 MB/s | 746 MB/s | about 800–1,000 MB/s |

RSA is the tightest row. If step 2 lands below 704/s, the CRT exponentiations' own speed (Montgomery squaring, a
wider window) are the next to look at, within this stage.

## 3. Testing

- **Unchanged and passing:** every existing test, compiled, interpreted and under the allocation sweep. That
  includes RFC 8448's byte-for-byte traces, Wycheproof's ECDSA, ECDH, RSA and AEAD vectors, x509-limbo and the
  fuzzers. The traces are the check that steps 1 and 6 change no byte on the wire.
- **Old against new:** each rewritten primitive keeps its old version in the tests and is compared with it on random
  inputs (10,000 cases a run). The comparisons:
  - `ecdsaVerifyPublic` against the constant-time verification, both on valid signatures and on corrupted ones;
  - the comb against `scalarMul` for k·G;
  - the Solinas reduction against `montMul`;
  - the four-block ChaCha20 against the one-block version.
- **The differential test against OpenSSL** (`tools/differential.py`) covers ECDSA, ECDH, RSA and ChaCha20, as now.
- **Constant time:**
  - `tools/asm_scan.py`'s BRANCH_FREE list gains the new secret functions: the comb's lookup, the Solinas reductions,
    the squarings, the blinding update, and the four-block ChaCha20.
  - The timing test's p256-sign, p384-sign, rsa-sign and aead targets run before and after.
  - `ecdsaVerifyPublic` goes in the scan's report as variable-time on purpose.
- **The receive path:** new tests feed records in every split: a byte at a time, several records in one `feed`, and
  a record across two. They read the records back in pieces of every size. The allocation sweep checks that a failed
  allocation leaves the connection consistent.
- **The benchmark:** `tools/bench.py run` after each step, its rows recorded in §6 against the same OpenSSL build.
  The interpreted CI shards (`tools/interp_shards.py`) are re-balanced if the cryptography's tests get much faster.

## 4. Questions for the owner

1. **Variable-time code for public inputs.**
   - The question is whether signature verification may branch and index on its inputs, which are all public.
   - Such functions would be named `…Public`, kept out of BRANCH_FREE, and never called with a secret.
   - ***Recommended: yes.*** ADR 0003 §2.4 already allows this for RSA verification. Every other implementation does
     it, and the P-256 client's gap is mostly this.
2. **G's table: precomputed constant data, or built at run time.**
   - A table generated into a `.cee` file is fixed data in the binary: some 25–35 KB for P-256 and 50–70 KB for
     P-384.
   - A table built at run time costs some milliseconds once per process, and needs a one-time initialisation, which
     CeeSafe has no simple form for: a static `Mutex` panics under the allocation sweep.
   - ***Recommended: generated constant data.*** `tools/p256_table.py` would write it from the curve's constants, and
     a test would check that it matches multiples computed at run time.
3. **Where RSA's blinding pair lives.**
   - A `ServerConfig` is shared between connections and threads, so a pair kept with the key is shared state.
   - Three ways:
     - **(a)** keep it in the key, behind a `Mutex`, taken with `tryLock`. A connection that finds it in use makes a
       fresh pair as today, so the lock never waits.
     - **(b)** compute r⁻¹ with a constant-time modular inverse (Bernstein–Yang), and keep no state. That is about
       a fifth of an exponentiation, and a larger piece of code to verify.
     - **(c)** one pair per connection, which helps only a connection that signs twice, and none do.
   - ***Recommended: (a).*** It is the smallest change, and a busy server falls back only to today's cost. **(b)**
     stays the way out if a lock in the signing path is not wanted.
4. **The step order.** ***Recommended as §2.2.*** Step 1 is protocol code with no constant-time question, and steps
   2 and 3 are small. That gives the largest measured gain first.
5. **ChaCha20's four blocks: portable code, or an ask for SIMD in CeeSafe.**
   - ***Recommended: portable code first.*** Write it so that clang and GCC vectorize it, and check with the assembly
     scan that they do.
   - If they do not, step 7 ends with a CeeSafe ADR proposing lib/std vector types, rather than with ceetls waiting
     on one.
6. **Compiler and lib/std work found on the way.**
   - Examples: 128-bit products that `ceesafec` compiles poorly, bounds checks the compiler cannot remove, or a
     faster lib/std SHA-256.
   - ***Recommended: write each down in §6 and propose it as a CeeSafe ADR.*** It does not block this stage; ceetls
     works around it where it can.

## 5. Estimate

| Step | Time |
|---|---|
| 1. The receive path without copies, its tests | 3 days |
| 2. RSA blinding, window and squaring | 2 days |
| 3. Variable-time verification (P-256 and P-384) | 3 days |
| 4. G's table and the comb (P-256 and P-384), `tools/p256_table.py` | 4 days |
| 5. Solinas reduction and squaring (P-256 and P-384) | 3 days |
| 6. The resumption: profiling and fixes | 3 days |
| 7. ChaCha20 four blocks; X25519's C | 3 days |
| Tests, assembly scan and timing test throughout; benchmark runs | 3 days |

About 4½ weeks in all. The risk is in step 5, where the reduction's carries must stay branch-free under both
compilers, and in step 7, if the C compiler does not vectorize.

## 6. Progress

- 2026-12-08: proposed, on branch adr-0005-performance (from bench-tls13, PR #12, which adds the benchmark it cites),
  and accepted with §4's recommendations. Step 1 begins.
- 2026-12-09: step 1, the receive path (§2.2):
  - **The copies.** `processRecords` reads the input from an offset and moves the input down once per `feed`, not
    once per record. A record that is all of the input is taken whole with `replace`, and is not copied. A copied
    record is now the only copy left.
  - **The plaintext.** Opened application data becomes `read`'s buffer when nothing is left unread
    (`takeApplicationData`). The copies made before `processPlaintext` are gone.
  - **The output.** `takeOutput` reads from an offset, and moves the output down only once half of it has been
    taken.
  - **What did most of it.** The copies were not the main cost. `open` found the content type with a constant-time
    search a byte at a time, about six operations per byte. That capped receiving near 800 MB/s.
    `lastNonZero` (`src/tls/record.cee`) does the same search a word at a time:
    - each 8-byte word is kept by a mask if it is not zero;
    - then that word's bytes, and the bytes after the last whole word, are searched one at a time.
    It still reads every byte, so the time depends only on the length (§5.4).
  - **Measured.** The machine was shared and loaded (a load average of 12 to 35 on 8 cores), so the numbers are A/B
    ratios: the harness built before the step and after it, alternated, 9 rounds each, medians.

    | Scenario | Sending | Receiving |
    |---|---|---|
    | AES-128-GCM | ×1.00 | ×1.73 |
    | AES-256-GCM | ×1.00 | ×1.69 |
    | ChaCha20-Poly1305 | ×1.05 | ×1.20 |

    Resumption is unchanged (×0.99). Receiving AES-GCM now comes within about 20% of sending. ChaCha20 is held back
    by its cipher (step 7).
  - **Tests.**
    - `recordsSplitEveryWay` feeds a connection's records a byte at a time, 7 bytes, 5,000 bytes, a record and a
      bit, and all at once. It reads them back 1, 13, 1,000, 4,096, 16,384 and 40,000 bytes at a time, while
      earlier data is still unread.
    - `outputTakenInPieces` takes the output 333 bytes at a time.
    - `paddingSearchMatchesBytewise` checks `lastNonZero` against the old byte-at-a-time search: every length up
      to 80 with every last position, and 2,000 random records of up to 16 KiB.
  - **The assembly scan.**
    - `nonZeroMask` joins BRANCH_FREE.
    - `lastNonZero` is in the reviewed list, beside `open`. Its 7 branches are its loops' bounds over the record's
      length and the cold bounds-check exits. The bytes are only ever selected (`csel`).

- 2026-12-09: step 2, first part, the blinding pair (§2.2):
  - **The pair.** The key keeps (r^e, r⁻¹) behind a `Mutex`, taken with `tryLock`. Each signature uses the pair,
    then squares both modulo n for the next one (three multiplications). A fresh r is drawn every 32 signatures,
    and whenever another thread holds the pair. Before, every signature paid for two exponentiations modulo the
    primes (Fermat inverses), as long as the signature itself. Now one signature in 32 does.
  - **The rest.** The CRT recombination is now `combine` (Garner), which a fresh pair's r⁻¹ shares. The pair is
    boxed, so that a key stays small on the stack.
  - **Measured.** A/B against the step's start: RSA-2048 signing ×1.95 (about 205 to 400 a second), RSA handshakes
    on the server ×1.85.
  - **Tests.** `rsaBlindingPairsSquareAndRefresh` signs 67 times, through two refreshes, plus a copy of the key with
    its own pair. PKCS#1 v1.5 does not depend on the blinding, so every signature must equal OpenSSL's.
  - **A finding for later: the carries.** `carryOut` and `borrowOut` compute a carry with a bit formula, about ten
    instructions per multiply-accumulate where the hardware needs four.
    - Writing the carry as a comparison, `(sum < a) as u64`, made RSA signing ×1.7, RSA verification ×1.8 and P-256
      ×1.85 faster on arm64. The scan's branch-free list stayed clean on clang, gcc-16 and x86-64 gcc 12.
    - But x86-64 clang 14 then branched (`jae`) on the final borrow of P-384's `modSub6`, a secret.
    - So the change waits for a way to stop the compiler from reasoning about the value: CeeSafe ADR 0324's value
      barrier (accepted, not implemented), or a carrying add built in (ADR 0092 lists `carryingAdd` and
      `borrowingSub` as future work). Either would be the largest single gain left for RSA and P-256.
- 2026-12-09: step 2, second part, the squaring and the window (§2.2):
  - **The changes.** `CtModulus.square` computes each cross product once and doubles it, then reduces (separated
    operand scanning). `power` now uses a 5-bit window, so a 2048-bit key's half exponent takes 205 multiplications
    instead of 256, and its 32-entry table is built with squarings.
  - **Measured.** Signing is ×1.08 over the first part (about 410 to 445 a second). A square counts about three
    quarters of a multiplication's multiply-accumulates, but it measures 0.91 of one. Each multiply-accumulate's
    time is mostly its two bit-formula carries, and squaring does not reduce those. The rest of RSA's gap is
    therefore behind the carry finding above. OpenSSL signs about 1,750 a second here.
  - **Tests.** Both against the routines they replace, as §3 asks:
    - `montgomerySquareMatchesMultiply`: `square(a)` equals `mul(a, a)` on 10,000 random values below random odd
      moduli of 1 to 16 limbs, then 100 each below moduli of 32 and 64 limbs, plus 0, 1 and m - 1 for each
      modulus. Longer moduli throughout took the interpreter over ten minutes; this takes about three.
    - `windowedPowerMatchesSquareAndMultiply`: the windowed `power` equals plain square-and-multiply for random
      exponents of 1 to 32 limbs.
  - **The assembly scan.** `square` joins the reviewed list. On clang and gcc-16 its branches and `power`'s test
    loop bounds, index checks, the window's bit positions against the exponent's length, and the table index's
    parity; never a bit of the exponent or a limb.
- 2026-12-09: step 3, variable-time verification (§2.2):
  - **The change.** `ecdsaVerifyPublic` (P-256) and `p384EcdsaVerifyPublic` replace the constant-time
    verifications:
    - both scalars are in width-5 NAF (`wnaf5Public`, shared by the two curves);
    - one pass shares the doublings (Shamir's trick) and adds G's and Q's odd multiples, negated for negative
      digits;
    - x(R) is compared in projective form, X = r·Z or (r + n)·Z when that is below p, which saves the field
      inversion.
    G's odd multiples are computed for each verification until step 4's table exists. The complete addition
    formulas handle infinity and equal points, so the pass has no special cases.
  - **Measured.** A/B against step 2:
    - P-256 verification ×1.85 (about 1,620 to 2,980 a second);
    - P-256 handshakes on the client ×1.67, on the server unchanged.
    That is short of the 3–5× expected, which counted on step 4's table and cheaper field multiplications. The
    point operations are about half what they were. Each one still costs field multiplications whose time is
    mostly the bit-formula carries (step 2's finding). The benchmark has no P-384 rows.
  - **Tests.**
    - `ecdsaVerifyPublicMatchesConstantTime` and `p384EcdsaVerifyPublicMatchesConstantTime` compare each new
      verification with the old one, kept in the tests as it was. They cover:
      - valid signatures under random keys;
      - one changed bit of the signature;
      - a changed digest;
      - another key;
      - and, on P-256, r and s swapped.
    - The counts are 6 cases on P-256 and 2 on P-384, not §3's 10,000. Interpreted, a case takes about 50 and 130
      seconds; 100 and 40 cases timed out at 3,000 seconds, and CI's shards are within 20 minutes of their limit.
      These take 5 and 4 minutes.
    - `wnaf5DigitsRebuildTheScalar` takes §3's 10,000 on the new logic that the comparisons reach least, the NAF:
      - random scalars of 1 to 6 limbs, plus 0, 1 and all ones;
      - every digit is 0 or odd from -15 to 15;
      - any five digits in a row have at most one that is not 0;
      - the digits rebuild the scalar.
    - Wycheproof's ECDSA sets, which include the x(R) ≥ n cases, now run through the new verifications.
  - **The assembly scan.** The two verifications and `wnaf5Public` are in its report, marked variable-time on
    purpose.
- 2026-12-09: step 4, the G table, P-256 (§2.2):
  - **The table.** `tools/p256_table.py` writes `src/crypto/p256_table.cee`: (j + 1)·16^i·G for 64 windows and
    j from 0 to 14, affine, in Montgomery form. That is 960 points, 60 KB of constant data, in two flat tables
    (x and y), because a constant array holds integers and not arrays. CI checks that the file is what the tool
    writes (`--check`).
  - **The comb.** `baseMul` computes k·G as 64 mixed additions and no doubling. Each window's row is read whole
    and the digit's entry kept by a mask. A digit of 0 keeps the sum by a mask. `pointAddAffine` is Renes,
    Costello and Batina's algorithm 5.
  - **Where it is used.** k·G in ECDSA signing and in P-256 key generation. Verification also takes G's odd
    multiples from the table's first row.
  - **Measured.** A/B against step 3:
    - P-256 signing ×3.2 (about 2,960 to 9,400 a second), within the expected 3–4×;
    - P-256 handshakes on the server ×1.84.
  - **Tests.**
    - `p256CombTableIsGsMultiples` checks all 960 entries against ceetls's own point arithmetic.
    - `p256MixedAdditionMatchesProjective` compares 3,000 mixed additions with the projective one, including
      P = Q, P = -Q and the point at infinity, each with a random Z.
    - `p256CombMatchesScalarMul` compares the comb with `scalarMul` on 58 random scalars and 6 edge scalars: 0, 1,
      n - 1, all ones, only the top digit, and alternating digits. Interpreted, that takes 3.5 minutes; §3's
      10,000 would take some ten hours.
  - **Constant time.**
    - The assembly scan reviews `baseMul` and `pointAddAffine`. `pointAddAffine` has no branch on clang or gcc-16.
      `baseMul`'s two branches on clang are its loop counters, and gcc's version has none.
    - The timing test passes on the new build: p256-sign (now 109 µs), p256-public, p256-ecdh and rsa-sign all
      have |t| at most 2.7, and the control's leak is found.
  - **A fix.** Step 2 made `RsaPrivateKey` a type that is not copied, which broke `tools/timing`. The gates had
    not built `tools/`. Fixed in its own commit; the gates now also check every package that CI checks.
- 2026-12-09: step 4, the G table, P-384 (§2.2):
  - **The table.** The same tool, now for both curves, writes `src/crypto/p384_table.cee`: 96 windows, 1,440
    points, 135 KB.
  - **The code.** `p384BaseMul` and `p384AddAffine` mirror P-256's. P-384 signing and key generation use the comb,
    and its verification takes G's odd multiples from the table.
  - **Measured.** The benchmark has no P-384 row. By the timing test's medians, before and after on the same
    machine, P-384 signing is ×3.0 faster (1,001 to 329 µs).
  - **Tests.** In `tests/comb_tests.cee`, as for P-256:
    - every entry against ceetls's own point arithmetic;
    - 2,000 mixed additions against `p384Add`;
    - the comb against `p384ScalarMul` on 24 random and 6 edge scalars.
  - **Statics, not constants.** The tables are now `static`, for P-256 too.
    - CeeSafe folds a `const` into every use, so each entry read built the whole table as a C temporary. clang
      optimized that away, and P-256's speed is the same either way. gcc and the interpreter might not, and the
      P-384 test's frame went over the 256 KiB limit.
    - A static is one object with an address, which is a table's job (CeeSafe ADR 0180).
  - **Constant time.**
    - The assembly scan now finds a stack protector's guard up to eight lines before its branch, not four: arm64
      clang reloads the frame in between. `pointAddAffine` and `p384AddAffine` then show no conditional branch on
      clang or gcc-16. `p384BaseMul`'s branches are its loop counters.
    - The timing test passes: p384-sign, p384-ecdh and p256-sign all have |t| at most 3.3, and the control's leak
      is found.

- 2026-12-09: step 5, measured first and deferred (§2.2):
  - **The experiment.** A dedicated Montgomery squaring for P-256's field (`montSquare`: cross products once and
    doubled, then reduction) made no measurable difference: P-256 signing and verification were within noise of
    the comb's build. With four limbs a square saves 6 of 32 multiply-accumulates, and the separate reduction adds
    loads and stores.
  - **Why the step waits.** Each multiply-accumulate's time is mostly its two bit-formula carries (step 2's
    finding). A Solinas reduction would replace the multiplications by p with shifts and additions, but keep as
    many carries, and it would change the field's representation everywhere: every constant, both generated
    tables, and the point formulas.
  - **What it waits on.** The owner's decision on the carries: CeeSafe's value barrier (its ADR 0324) or a
    carrying add built in. With either, the field multiplication itself gets about 1.85× faster before any of
    this step. The experiment was reverted. Steps 6 and 7 do not depend on it and go first.
- 2026-12-09: step 6, resumption profiled; step 7, X25519's part (§2.2):
  - **The profile.** In the resumption run, X25519's field multiplication takes 70% of the samples and SHA-256's
    compression 25%; the TLS code itself does not show. So resumption's fix is X25519 (step 7). SHA-256 is lib/std's,
    whose hardware instructions are CeeSafe's to add. The key schedule's HMACs could keep each secret's inner and
    outer states between expansions, but that is at most a few percent of a handshake.
  - **The change.** `feSquare` is a squaring with 15 products instead of 25. The doubling and the 19 are folded
    into one factor, under the same bounds argument as `feMul`, written beside it. `feMulA24` multiplies by 121665
    with five products, where the ladder did a full multiplication by `[121665, 0, 0, 0, 0]`. Both end in
    `feCarry`, the same carry as the end of `feMul`.
  - **Measured.** A/B against step 5's commit:
    - X25519 ×1.25 (about 15,900 to 19,900 a second);
    - resumption ×1.18 on each side;
    - P-256 handshakes on the server ×1.11.
  - **Tests.** `x25519SquareMatchesMultiply` compares `feSquare` with `feMul(a, a)`, and `feMulA24` with `feMul`
    by a24, through `feToBytes`. It uses 10,000 random elements with limbs below 2^51 to 2^54, and every limb at
    2^54 - 1. RFC 7748's and Wycheproof's vectors pass.
  - **Constant time.** `feSquare`, `feMulA24`, `feCarry` and `productParts` join BRANCH_FREE, with no branch on
    clang or gcc-16. The timing test's x25519 target passes (|t| at most 2.0), and the control's leak is found.
- 2026-12-09: step 7, ChaCha20's part (§2.2):
  - **The change.** `chachaBlocks4` computes four blocks at once. The state is sixteen words of four lanes, one
    lane a block, and `quarterRound4` works on all four. `chachaXor` takes 256 bytes at a time while it can, then
    single blocks.
  - **Measured.** A/B against the X25519 commit: ChaCha20-Poly1305 ×1.25 sending and receiving (about 340 to 420
    MB/s).
  - **What the compiler made of it.** clang (arm64) kept the lanes scalar; the gain is from interleaving four
    independent blocks. gcc-16 vectorizes part of it.
    - Rewriting the state as sixteen four-lane values did not change clang's choice.
    - Rotating by two shifts and an or, which vector instructions have, made it ×0.57: clang stayed scalar and lost
      its one-instruction rotate.
    - Vectors need either a compiler that chooses them or vector types in CeeSafe.
  - **What is left.** ChaCha20 is now 55% of the bulk run and Poly1305 35%. Poly1305 uses two 64-bit
    multiplications per 16 bytes with bit-formula carries (step 2's finding).
  - **Tests.**
    - `chachaFourBlocksMatchOneAtATime`: 10,000 runs against a block-at-a-time reference, with random keys,
      nonces and lengths up to 1,100 bytes, from counters 0 to 3 and from the highest counters that do not wrap.
      That takes 4 minutes interpreted.
    - RFC 8439's and Wycheproof's vectors pass.
  - **Constant time.** `chachaBlocks4` and `quarterRound4` are in the scan's reviewed list. Their branches on
    clang are the key's and nonce's length checks, the loop counters and the constant word indices; gcc-16's
    versions have none. The timing test's aead-seal and aead-open-tag targets pass (|t| at most 2.6).
- 2026-12-09: where the steps leave ceetls. A run of `tools/bench.py` (1 second, 3 rounds, medians) on the same
  machine as `docs/benchmark.md`, against OpenSSL 3.6.4 in the same run:

  | | ceetls | OpenSSL 3.6.4 | OpenSSL's lead | Before the steps (`docs/benchmark.md`) |
  |---|---|---|---|---|
  | P-256 handshakes, client / server | 1,175 / 3,686 | 3,835 / 6,748 | 3.3× / 1.8× | 685 / 1,868 |
  | RSA-2048 handshakes, client / server | 2,775 / 417 | 5,317 / 1,438 | 1.9× / 3.4× | — / 200 |
  | Resumed, client / server | 6,617 / 6,560 | 8,205 / 7,854 | 1.2× / 1.2× | 5,494 / 5,393 |
  | AES-128-GCM MB/s, sending / receiving | 3,041 / 2,367 | 4,913 / 5,232 | 1.6× / 2.2× | 2,947 / 1,375 |
  | AES-256-GCM MB/s | 2,733 / 2,172 | 4,278 / 4,571 | 1.6× / 2.1× | |
  | ChaCha20-Poly1305 MB/s | 462 / 444 | 1,522 / 1,544 | 3.3× / 3.5× | 362 / 317 |

  - **Within 2×:**
    - resumption, both sides (ahead of Go's client);
    - the P-256 server;
    - the RSA client;
    - AES-GCM sending.
  - **Not yet within 2×:**
    - the P-256 client (verification and the chain);
    - the RSA server (signing);
    - AES-GCM receiving (2.1–2.2×);
    - ChaCha20-Poly1305.
  - **What stands in the way.** The first two wait on the carries (steps 2 and 5's finding). ChaCha20 waits on
    vector instructions, Poly1305 on the carries too. ADR 0005's "done when" is not met: the rest needs the owner's
    decision on the carries, and a way to vectorize ChaCha20.
- 2026-12-09: the rsa-sign timing target, after CI flagged it:
  - **What CI saw.** The timing job on f7fcf33 gave rsa-sign |t| = 10.86, over the 4.5 threshold. Since c0ac722 the
    target signed with key A for class 0 and key B for class 1, each where it lies.
  - **Measured on an x86-64 Linux machine**, 30,000 samples a run, the three builds alternating:

    | Build | Four runs, max \|t\| |
    |---|---|
    | f7fcf33, keys A and B | 3.86, 15.06, 11.59, 4.58 |
    | f7fcf33, key A in both objects | 9.13, 3.24, 10.49, 7.02 |
    | 18115be (step 2b) with the same target, keys A and B | 1.68, 2.55, 2.01, 2.86 |
    | f7fcf33, a copy of the class's key in one place | 1.83, 1.58, 2.54, 2.52 |

  - **What it means.** The key's value is not what the test saw: with the same key in both objects, nothing secret
    differs between the classes, and |t| was as large. It measured the two objects' places in memory, which the
    later steps' code and tables moved (18115be, with the same target, is clean). The signing code is unchanged.
  - **The fix.** The target signs with a copy of the class's key, made in the same place for every sample, as
    before c0ac722. The copy's first signature, unmeasured, makes its blinding pair; the second, measured, takes it
    from the key, as a server's signatures do.
- 2026-12-09: the owner accepts the ADR as written, with the log above ("I accept ADR 005 as written"). So, by §4's
  answers to questions 5 and 6:
  - the carries go to a CeeSafe ADR proposal (question 6), and
  - ChaCha20's vectors go to a CeeSafe ADR proposing vector types in lib/std (question 5): clang and gcc did not
    vectorize the portable code.
  Steps 5 and the rest of 2 and 7 wait on those ADRs; this stage's other steps are done.
- 2026-12-09: the two CeeSafe ADRs, proposed (numbers agreed with the other sessions):
  - **CeeSafe ADR 0332, `carryingAdd` and `borrowingSub`** (branch `adr/0332-carrying-add`). A 2048-bit Montgomery
    multiplication in C, with the carries as ceesafec emits them today and with native carries: ×2.04 on x86-64
    gcc 12, ×2.26 on clang 14, ×1.4–2.0 on arm64. `_addcarry_u64` (x86-64) and `__builtin_addcll` (arm64) compile a
    four-limb addition to one `add` and three `adc`. It asks for ADR 0324's value barrier in the same release.
  - **CeeSafe ADR 0333, `U32x4` and `U64x2`** (branch `adr/0333-vector-types`). ChaCha20's four blocks in C with
    `vector_size(16)` lanes: ×2.07 on x86-64 gcc 12, ×1.66 on arm64 Apple clang.
  - Both wait for the owner. When they land, steps 2 and 5 (the carries) and 7 (ChaCha20) resume here.
- 2026-12-09: the owner accepts CeeSafe ADRs 0332 and 0333 ("I accept ADRs 0332 and 0333 as written"); they are
  implemented with ADR 0324, and released in ceesafec 0.95.71 ("Go ahead and release"). Steps 2 and 5's carries
  (§2.2):
  - **The change.** `adc` and `sbb` are now one `carryingAdd` and one `borrowingSub` each. `mac` takes its two
    carries from `carryingAdd`, and Poly1305's block and final reduction do the same. `carryOut` and `borrowOut`,
    the bit formulas, are gone.
  - **The masks.** The compiler now knows a carry is 0 or 1, so every mask made from one goes through
    `Secret.barrier`, in a new `bitMask`:
    - P-256's `reduceOnce`, `modSub` and `lessMask`;
    - P-384's three;
    - RSA's `ctReduceOnce` and `combine`;
    - Poly1305's final choice;
    - X25519's `feSwap`.
    `zeroMask` is `ConstantTime.isZero`'s.
  - **Constant time.** `tools/asm_scan.py --branch-free` passes on arm64 (Apple clang, gcc-16) and on x86-64
    (clang 14, gcc 12). Its list gains `bitMask` and `zeroMask`, and loses `carryOut`.
    - On x86-64 clang 14, P-384's `modSub6`, which branched on its final borrow when the carry was a comparison
      (step 2's finding), now has no branch. So do `reduceOnce6`, `modAdd6` and `lessMask6`.
    - gcc 12 keeps their six-limb loops: each of its branches compares a counter or a pointer with the loop's end, as
      before the change. They stay in the scan's reviewed list, not the branch-free one.
    - The `cset`s and `setc`s the scan lists as selects copy the carry flag into a register; they choose nothing.
  - **Measured on x86-64** (hanan, one core pinned, `tools/bench`'s scenarios, five rounds of 2 seconds, old and new
    interleaved, both built with 0.95.71):

    | | Client | Server |
    |---|---|---|
    | P-256 handshakes | ×1.61 (661 → 1,067) | ×1.25 (2,655 → 3,331) |
    | RSA-2048 handshakes | ×1.19 | ×1.18 (290 → 342) |
    | Resumption, AES-GCM, ChaCha20-Poly1305 | ×0.99–1.05 | ×0.96–1.04 |

  - **Tests.** 824 compiled; the allocation sweep (46,968 runs, 0 failures); web, dtls and quic; the core crypto
    files' 40 tests interpreted.
  - **Requires** ceesafec 0.95.71, in every package's manifest and in CI. Step 7's ChaCha20 on `U32x4` comes next.
- 2026-12-09: step 7, ChaCha20 on `U32x4` (§2.2; CeeSafe ADR 0333, in ceesafec 0.95.71):
  - **The change.** `chachaBlocks4` keeps its state as 16 `U32x4`s, word k of block l in lane l. `quarterRound4`
    is the eight vector operations of a quarter round, with no loop over the lanes.
  - **The code.** On x86-64, gcc 12 and clang 14 compile the rounds to `paddd`, `pxor`, `pslld`, `psrld` and `por`
    (SSE2). Their branches are as before: `quarterRound4`'s bounds checks on its constant word indices, and
    `chachaBlocks4`'s loop counters and output length. The branch-free list still passes.
  - **Measured on x86-64** (hanan, the same A/B as the carries, against the carries' build): ChaCha20-Poly1305 ×1.55
    on the client and ×1.51 on the server (214 to 332 MB/s, 201 to 302 MB/s). Every other row is within 1%.
  - **Tests.** 824 compiled; the ChaCha20 tests swept and interpreted; web, dtls and quic.
  - **The timing test** at CI's 100,000 samples, on x86-64 with the carries and this step: every target ok.
    - The largest |t| is 3.04 (hkdf384).
    - aead-seal 1.25, aead-open-tag 1.56, poly1305 1.72.
    - rsa-sign 1.98, p256-sign 1.32, p384-sign 1.51, x25519 1.87.
    - The control finds its leak (|t| 520).

# TLS 1.3 benchmark: ceetls against the best-known implementations

`tools/bench.py` runs the same six scenarios on eight TLS 1.3 implementations:

- ceetls;
- OpenSSL 3.6 and 4.1;
- BoringSSL;
- rustls, with each of its two crypto providers (aws-lc-rs and ring);
- GnuTLS;
- Go's crypto/tls.

Three runs are recorded, all on an Apple M1 and the last two also on an x86-64 machine:

- [The first run](#the-first-run-2026-12-08), on 2026-12-08, found the gaps that ADRs 0005 and 0006 set out to
  close.
- [The full run after ADR 0006's first steps](#the-full-run-after-adr-0006s-first-steps-2026-12-10), on
  2026-12-10, measured all eight implementations. Two rows were still more than 2× behind OpenSSL 3.6.4: the
  RSA-2048 server and ChaCha20-Poly1305.
- [The latest run](#the-latest-run-2026-12-10-after-ceesafe-adr-0340), later on 2026-12-10, measured only ceetls
  and OpenSSL. It ran after ceetls took ChaCha20-Poly1305 (CeeSafe ADR 0339) and RSA's Montgomery arithmetic
  (CeeSafe ADR 0340) from lib/std.

**In short, the latest run:** ceetls is within 2× of OpenSSL 3.6.4 in every row on both machines, which is ADR
0006's target:

- **RSA-2048 server** (signing): 1.50× on both machines, down from 2.11× on the M1 and 2.36× on x86-64.
- **ChaCha20-Poly1305:** 1.6× on the M1 and 1.5–1.6× on x86-64, down from 2.6–2.7× and 3.5–3.6×.
- **The P-256 client on x86-64** is now the furthest behind, at 1.87×.
- **Resumption** is as fast as OpenSSL on both machines. So is **AES-GCM sending on the M1**.

The fastest implementations (rustls, BoringSSL, Go) were not rerun. In the full run they were 1.6 to 4.8 times
ahead of ceetls.

## Method

The run uses no sockets and no threads. Each harness runs a client and a server in one thread and passes their
records in memory. It times each side's calls separately, so every result has a client rate and a server rate.
Each implementation runs the same scenarios:

| Scenario | What one operation is |
|---|---|
| full, P-256 | A new connection's handshake, ending when the client has read the server's ticket. The server has a P-256 leaf, and the client checks the chain against the leaf's CA and the name `localhost`. |
| full, RSA-2048 | The same, with an RSA-2048 leaf and CA. |
| resumed | A handshake that resumes the previous connection's session with its ticket (psk_dhe_ke, so X25519 is still done). Its new ticket is used by the next one. |
| bulk | One 16 KiB write by the client, encrypted, passed over, decrypted and read by the server. The suite is TLS 1.3's AES-128-GCM, AES-256-GCM or ChaCha20-Poly1305. |

These settings are common to every implementation:

- **Handshakes:** X25519 is the only group, and the client offers only TLS_AES_128_GCM_SHA256.
- **Tickets:** the server sends one stateless ticket per connection.
- **Connection end:** no close_notify is sent.
- **Certificates:** all implementations load the same files from `tools/bench/certs` (`make_certs.sh`).
- **Rounds:** every (implementation, scenario) runs for 2 seconds, 5 times. The implementations take turns within each round, and the tables give the median.
- **Noise:** across the 5 rounds, the spread from fastest to slowest was at most 20% of the median, and mostly under 10%.

| Implementation | Version | Harness |
|---|---|---|
| ceetls | main at 323aa5b, ceesafec 0.95.69 | `tools/bench/ceetls` |
| OpenSSL | 3.6.4 and 4.1.0 (Homebrew) | `tools/bench/c/openssl.c`, memory BIOs |
| BoringSSL | 8db510a (2026-12-08), CMake Release | the same file |
| rustls | 0.23.48, with aws-lc-rs 1.19.0 or ring 0.17.14, LTO | `tools/bench/rustls` |
| GnuTLS | 3.8.13 (Homebrew, Nettle) | `tools/bench/c/gnutls.c`, in-memory transport callbacks |
| Go | 1.27.3 crypto/tls | `tools/bench/go` |

The machine is an Apple M1 (8 cores; the run used one at a time) with 16 GB, running macOS 27.0.1. The C harnesses
are built with Apple clang 21 at -O2.

The full run after ADR 0006's first steps uses the same versions, with ceetls at main c43bb4d and ceesafec 0.95.74. It also ran on an x86-64
machine: an AMD Ryzen 5 PRO 3600 (Zen 2; AES-NI, PCLMULQDQ, AVX2, BMI2, ADX and SHA-NI, no AVX-512) running
Debian 12, with the run pinned to one core (`taskset -c 2`). There the C harnesses are built with gcc 12.2 at -O2,
and GnuTLS is Debian's 3.7.9.

Some implementations needed exceptions to the settings above:

- **Go** runs a connection over a `net.Conn`, so each side runs in its own goroutine with `GOMAXPROCS=1`. A side's
  time runs from when its read returns with records to when its next read waits.
- **Go's resumption run:** to make the client read its ticket, the server sends one byte after the handshake, so
  Go's resumed handshakes also carry that byte.
- **Go's suites:** Go chooses TLS 1.3's suite itself (AES-128-GCM on this CPU), so its AES-256 and ChaCha20 runs
  are missing.
- **BoringSSL's ticket:** BoringSSL holds the server's ticket until the server's next write, so its harness writes
  nothing once to send it.
- **OpenSSL's sessions:** OpenSSL marks a connection's session unresumable if it is freed without a shutdown, so its
  harness marks each connection as shut down before freeing it.

## The latest run (2026-12-10, after CeeSafe ADR 0340)

ceetls is at main d829cce, built with ceesafec 0.95.77. The settings, OpenSSL builds and machines are those of the
full run, and so are the C compilers. Only ceetls and OpenSSL ran
(`tools/bench.py run --only ceetls openssl`). Each figure is the median of five 2-second rounds. On the M1 two
rounds were outliers: one AES-128-GCM send round (3,881 MB/s) and one AES-256-GCM send round (3,501 MB/s), against
medians of 6,182 and 5,262. The median leaves both out.

Since the full run, ceetls main moved from c43bb4d (ceesafec 0.95.74) to d829cce, so more than RSA changed:

- AES-GCM's eight-block GHASH (CeeSafe ADR 0338) and SHA-256 instructions (ADR 0337);
- ChaCha20-Poly1305 from lib/std, eight blocks at a time (ADR 0339), and `copyWithin` as one `memmove`;
- ceetls PR #19's buffer changes;
- RSA's Montgomery multiply and square from lib/std, with MULX/ADCX/ADOX rows on x86-64 and columns on AArch64
  (ADR 0340).

### Handshakes per second on one core (client / server)

| | full, P-256 | full, RSA-2048 | resumed |
|---|---|---|---|
| **ceetls, M1** | **3,009 / 6,219** | **5,039 / 967** | **8,533 / 8,346** |
| OpenSSL 3.6.4, M1 | 3,812 / 6,791 | 5,446 / 1,452 | 8,262 / 7,909 |
| OpenSSL 4.1.0, M1 | 3,923 / 7,078 | 5,574 / 1,452 | 8,586 / 8,465 |
| **ceetls, x86-64** | **1,560 / 4,236** | **4,467 / 966** | **6,544 / 6,451** |
| OpenSSL 3.6.4, x86-64 | 2,924 / 5,111 | 3,903 / 1,451 | 6,358 / 6,034 |
| OpenSSL 4.1.0, x86-64 | 2,962 / 5,124 | 3,927 / 1,448 | 6,395 / 6,220 |

### MB per second on one core, 16 KiB writes (sending / receiving)

| | AES-128-GCM | AES-256-GCM | ChaCha20-Poly1305 |
|---|---|---|---|
| **ceetls, M1** | **6,182 / 4,990** | **5,262 / 4,390** | **958 / 980** |
| OpenSSL 3.6.4, M1 | 4,822 / 5,170 | 4,323 / 4,614 | 1,518 / 1,543 |
| OpenSSL 4.1.0, M1 | 4,779 / 5,001 | 4,301 / 4,565 | 1,453 / 1,485 |
| **ceetls, x86-64** | **3,029 / 2,551** | **2,788 / 2,363** | **1,230 / 1,135** |
| OpenSSL 3.6.4, x86-64 | 3,364 / 3,459 | 3,136 / 3,225 | 1,804 / 1,829 |
| OpenSSL 4.1.0, x86-64 | 3,312 / 3,472 | 3,083 / 3,228 | 1,788 / 1,831 |

### ceetls against OpenSSL 3.6.4

How many times faster OpenSSL 3.6.4 is, in the same run. Below 1× means ceetls is faster. In brackets is the full
run's figure.

| | M1 | x86-64 |
|---|---|---|
| Full handshake, P-256 | 1.27× / 1.09× (1.39× / 1.36×) | 1.87× / 1.21× (1.97× / 1.36×) |
| Full handshake, RSA-2048 | 1.08× / 1.50× (1.50× / 2.11×) | 0.87× / 1.50× (1.23× / 2.36×) |
| Resumed handshake | 0.97× / 0.95× (1.25× / 1.20×) | 0.97× / 0.94× (1.14× / 1.09×) |
| AES-128-GCM | 0.78× / 1.04× (1.28× / 1.58×) | 1.11× / 1.36× (1.24× / 1.49×) |
| AES-256-GCM | 0.82× / 1.05× (1.24× / 1.51×) | 1.12× / 1.36× (1.24× / 1.49×) |
| ChaCha20-Poly1305 | 1.58× / 1.57× (2.59× / 2.70×) | 1.47× / 1.61× (3.47× / 3.64×) |

The primitives alone (`bench_ceetls tools/bench/certs primitives 5`), operations per second:

| | M1, full run | M1, latest | x86-64, full run | x86-64, latest |
|---|---|---|---|---|
| X25519 (one shared secret) | 19,839 | 19,962 | 15,594 | 15,469 |
| P-256 ECDSA sign | 21,233 | 24,576 | 11,432 | 11,994 |
| P-256 ECDSA verify | 9,801 | 9,797 | 4,106 | 4,147 |
| RSA-2048 sign (PSS) | 779 | 1,112 | 697 | 1,136 |
| RSA-2048 verify | 24,891 | 38,130 | 23,674 | 45,747 |

What is left, against OpenSSL:

- **The P-256 client on x86-64**, at 1.87×, is the row nearest 2×. It verifies two signatures, and P-256 verify
  runs at 4,147 a second.
- **RSA signing** is 1.50× behind on both machines.
- **ChaCha20-Poly1305** is 1.5–1.6× behind.

## The full run after ADR 0006's first steps (2026-12-10)

Each figure is the median of five 2-second rounds. Handshakes are per second and bulk figures MB/s; each cell is
client / server, or sending / receiving.

### Apple M1

| | full, P-256 | full, RSA-2048 | resumed |
|---|---|---|---|
| **ceetls** | **2,740 / 4,954** | **3,486 / 672** | **6,507 / 6,463** |
| rustls (aws-lc-rs) | 7,059 / 14,579 | 12,032 / 1,774 | 20,424 / 18,938 |
| rustls (ring) | 6,299 / 12,805 | 10,143 / 1,651 | 17,099 / 16,549 |
| BoringSSL | 6,023 / 12,968 | 9,511 / 1,688 | 17,411 / 16,869 |
| Go 1.27.3 crypto/tls | 4,494 / 7,881 | 5,961 / 937 | 6,210 / 9,864 |
| OpenSSL 4.1.0 | 3,907 / 7,056 | 5,552 / 1,453 | 8,399 / 8,293 |
| OpenSSL 3.6.4 | 3,808 / 6,760 | 5,218 / 1,416 | 8,123 / 7,768 |
| GnuTLS 3.8.13 | 1,849 / 6,236 | 3,821 / 842 | 9,079 / 8,662 |

| | AES-128-GCM | AES-256-GCM | ChaCha20-Poly1305 |
|---|---|---|---|
| **ceetls** | **3,706 / 3,209** | **3,415 / 3,016** | **569 / 556** |
| rustls (aws-lc-rs) | 5,892 / 4,541 | 5,198 / 4,113 | 1,428 / 1,309 |
| rustls (ring) | 5,071 / 3,852 | 4,435 / 3,625 | 1,418 / 1,298 |
| BoringSSL | 5,920 / 5,008 | 4,960 / 4,437 | 1,432 / 1,357 |
| Go 1.27.3 crypto/tls | 5,120 / 5,483 | — | — |
| OpenSSL 4.1.0 | 4,704 / 4,933 | 4,230 / 4,471 | 1,454 / 1,490 |
| OpenSSL 3.6.4 | 4,759 / 5,077 | 4,246 / 4,554 | 1,471 / 1,500 |
| GnuTLS 3.8.13 | 4,068 / 3,494 | 3,713 / 3,247 | 631 / 618 |

### x86-64 (AMD Zen 2)

| | full, P-256 | full, RSA-2048 | resumed |
|---|---|---|---|
| **ceetls** | **1,501 / 3,782** | **3,185 / 617** | **5,618 / 5,536** |
| rustls (aws-lc-rs) | 6,532 / 14,738 | 11,087 / 1,789 | 19,419 / 18,544 |
| rustls (ring) | 5,703 / 10,831 | 8,557 / 1,734 | 13,166 / 12,869 |
| BoringSSL | 4,849 / 9,631 | 7,176 / 1,696 | 12,246 / 11,811 |
| Go 1.27.3 crypto/tls | 3,838 / 6,272 | 5,313 / 872 | 7,734 / 7,766 |
| OpenSSL 4.1.0 | 2,978 / 5,142 | 3,950 / 1,451 | 6,392 / 6,244 |
| OpenSSL 3.6.4 | 2,951 / 5,161 | 3,919 / 1,455 | 6,388 / 6,056 |
| GnuTLS 3.7.9 | 1,806 / 5,874 | 3,122 / 628 | 8,617 / 8,305 |

| | AES-128-GCM | AES-256-GCM | ChaCha20-Poly1305 |
|---|---|---|---|
| **ceetls** | **2,723 / 2,329** | **2,523 / 2,167** | **521 / 504** |
| rustls (aws-lc-rs) | 3,946 / 3,708 | 3,620 / 3,465 | 2,415 / 2,421 |
| rustls (ring) | 3,950 / 3,717 | 3,641 / 3,466 | 2,454 / 2,413 |
| BoringSSL | 3,951 / 3,555 | 3,636 / 3,299 | 2,403 / 2,333 |
| Go 1.27.3 crypto/tls | 4,275 / 4,294 | — | — |
| OpenSSL 4.1.0 | 3,317 / 3,486 | 3,095 / 3,233 | 1,790 / 1,834 |
| OpenSSL 3.6.4 | 3,372 / 3,463 | 3,139 / 3,220 | 1,810 / 1,834 |
| GnuTLS 3.7.9 | 4,494 / 3,649 | 3,935 / 3,393 | 514 / 503 |

### ceetls against OpenSSL 3.6.4

How many times faster OpenSSL 3.6.4 is, in the same run. Bold rows are more than 2×.

| | M1 | x86-64 |
|---|---|---|
| Full handshake, P-256 | 1.39× / 1.36× | 1.97× / 1.36× |
| Full handshake, RSA-2048 | 1.50× / **2.11×** | 1.23× / **2.36×** |
| Resumed handshake | 1.25× / 1.20× | 1.14× / 1.09× |
| AES-128-GCM | 1.28× / 1.58× | 1.24× / 1.49× |
| AES-256-GCM | 1.24× / 1.51× | 1.24× / 1.49× |
| ChaCha20-Poly1305 | **2.59× / 2.70×** | **3.47× / 3.64×** |

The primitives alone (`bench_ceetls tools/bench/certs primitives 5`), operations per second:

| | M1, first run | M1, this run | x86-64, this run |
|---|---|---|---|
| X25519 (one shared secret) | 15,411 | 19,839 | 15,594 |
| P-256 ECDSA sign | 2,882 | 21,233 | 11,432 |
| P-256 ECDSA verify | 1,497 | 9,801 | 4,106 |
| RSA-2048 sign (PSS) | 207 | 779 | 697 |
| RSA-2048 verify | 14,769 | 24,891 | 23,674 |

What was left after this run (since closed by [the latest run](#the-latest-run-2026-12-10-after-ceesafe-adr-0340)):

- **RSA signing** is ceetls's bignum code in portable C. The others use assembly with two independent carry chains
  (MULX and ADX on x86-64). C cannot express that portably, so closing the gap needs a CeeSafe proposal.
- **ChaCha20** runs four blocks at a time on 128-bit vectors. The others use eight lanes (AVX2) or more on x86-64.
- **The P-256 client** verifies two signatures. On x86-64 it is just within 2×.

## The first run (2026-12-08)

### Handshakes per second on one core (client / server)

| | full, P-256 | full, RSA-2048 | resumed |
|---|---|---|---|
| **ceetls** | **685 / 1,868** | **2,471 / 200** | **5,494 / 5,393** |
| rustls (aws-lc-rs) | 7,057 / 14,374 | 11,771 / 1,756 | 20,275 / 18,819 |
| rustls (ring) | 6,453 / 13,140 | 10,125 / 1,652 | 17,006 / 16,455 |
| BoringSSL | 6,018 / 12,928 | 9,797 / 1,730 | 17,257 / 16,688 |
| Go 1.27.3 crypto/tls | 4,506 / 7,794 | 5,886 / 934 | 6,032 / 9,536 |
| OpenSSL 4.1.0 | 3,820 / 6,847 | 5,286 / 1,414 | 8,309 / 8,211 |
| OpenSSL 3.6.4 | 3,817 / 6,814 | 5,162 / 1,408 | 7,986 / 7,689 |
| GnuTLS 3.8.13 | 1,846 / 6,242 | 3,784 / 843 | 8,944 / 8,601 |

### MB per second on one core, 16 KiB writes (sending / receiving)

| | AES-128-GCM | AES-256-GCM | ChaCha20-Poly1305 |
|---|---|---|---|
| **ceetls** | **2,947 / 1,375** | **2,636 / 1,302** | **362 / 317** |
| rustls (aws-lc-rs) | 5,909 / 4,549 | 5,079 / 4,051 | 1,432 / 1,314 |
| rustls (ring) | 5,061 / 3,801 | 4,342 / 3,583 | 1,433 / 1,312 |
| BoringSSL | 5,757 / 4,937 | 4,923 / 4,381 | 1,408 / 1,335 |
| Go 1.27.3 crypto/tls | 5,118 / 5,432 | — | — |
| OpenSSL 4.1.0 | 4,679 / 4,930 | 4,134 / 4,381 | 1,484 / 1,508 |
| OpenSSL 3.6.4 | 4,797 / 5,107 | 4,213 / 4,503 | 1,492 / 1,515 |
| GnuTLS 3.8.13 | 4,050 / 3,486 | 3,697 / 3,241 | 634 / 619 |

### ceetls against the fastest

| | ceetls | The fastest | Factor |
|---|---|---|---|
| Full handshake, P-256, server | 1,868/s | 14,374/s (rustls, aws-lc-rs) | 7.7× |
| Full handshake, P-256, client | 685/s | 7,057/s (rustls, aws-lc-rs) | 10.3× |
| Full handshake, RSA-2048, server | 200/s | 1,756/s (rustls, aws-lc-rs) | 8.8× |
| Resumed handshake, server | 5,393/s | 18,819/s (rustls, aws-lc-rs) | 3.5× |
| AES-128-GCM, sending | 2,947 MB/s | 5,909 MB/s (rustls, aws-lc-rs) | 2.0× |
| AES-128-GCM, receiving | 1,375 MB/s | 5,432 MB/s (Go) | 4.0× |
| ChaCha20-Poly1305, sending | 362 MB/s | 1,492 MB/s (OpenSSL 3.6.4) | 4.1× |

### Where ceetls lost

The harness's `primitives` scenario times ceetls's primitives on their own (`bench_ceetls tools/bench/certs
primitives 5`). Against `openssl speed` on the same machine:

| Operation per second | ceetls | OpenSSL 3.6.4 | Factor |
|---|---|---|---|
| X25519 (one shared secret) | 15,411 | 32,553 | 2.1× |
| P-256 ECDSA sign | 2,882 | 55,093 | 19× |
| P-256 ECDSA verify | 1,497 | 18,172 | 12× |
| RSA-2048 sign (PSS) | 207 | 1,787 | 8.6× |
| RSA-2048 verify | 14,769 | 68,767 | 4.7× |

These explain the handshakes almost entirely:

- **The P-256 client** checks two ECDSA signatures (the CA's on the leaf, and the server's CertificateVerify). At
  668 µs each, that is 1.34 ms of its 1.46 ms per handshake. The faster libraries use precomputed tables and
  assembly field arithmetic; ceetls's P-256 is generic constant-time code in CeeSafe. Every implementation's client is
  about half as fast as its server for the same reason: verifying costs more than signing.
- **The P-256 server** signs once (347 µs) and does X25519 once (65 µs). That is 412 µs of its 535 µs.
- **The RSA server** spends 4.8 ms per signature, against OpenSSL's 0.56 ms. RSA is ceetls's own bignum code in
  CeeSafe, without the assembly multiply that the others use.
- **A resumption** costs 185 µs per side, against rustls's 50 µs. X25519 is 65 µs of that. The other 120 µs is the
  key schedule's SHA-256 and HMAC, the ticket's sealing and opening, and the records. This is the share of time
  where protocol code matters most, and it is worth profiling.
- **AES-GCM sending** runs at half the speed of the fastest. ceetls uses lib/std's `Aes128Gcm`/`Aes256Gcm`. Receiving
  runs at half of ceetls's own sending speed, which points at extra copies on the receive path (`feed`, then `read`)
  rather than at the cipher. This looks like ceetls's easiest gain.
- **ChaCha20-Poly1305** is plain scalar code. The others use NEON on this CPU.

So the gap is in the arithmetic, not in the protocol: the fixes are faster field and bignum arithmetic (precomputed
P-256 tables, wider limbs, Montgomery multiplication), and NEON for ChaCha20. That work has to keep ceetls's rule:
code on secrets uses masks, never branches (ADR 0001, CeeSafe ADR 0324). Every number above was measured under
that rule.

## Reproducing it

```sh
tools/bench/make_certs.sh            # only to replace the committed test certificates
git clone https://boringssl.googlesource.com/boringssl /tmp/boringssl
(cd /tmp/boringssl && cmake -GNinja -B build -DCMAKE_BUILD_TYPE=Release && ninja -C build ssl crypto)
python3 -I tools/bench.py build --openssl /opt/homebrew/opt/openssl@3 --openssl /opt/homebrew/opt/openssl@4 \
    --boringssl /tmp/boringssl --gnutls /opt/homebrew/opt/gnutls --rustls --go
python3 -I tools/bench.py run --seconds 2 --rounds 5 --json results.json
```

`build` writes the harnesses to `tools/bench/out`, which is not committed, and needs only the libraries that it is
given. `run` runs every harness it finds there. Each harness can also be run alone:
`tools/bench/out/bench_<name> tools/bench/certs <scenario> <seconds>` prints one JSON line.

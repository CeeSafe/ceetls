# tlsfuzzer against the stage 2 server

ADR 0002 §3.3 asks for tlsfuzzer's TLS 1.3 server scripts to be run once by hand, with the results recorded. This
is that record.

## The run

- **Date:** 2026-12-07, on macOS.
- **tlsfuzzer:** `master` at 51aad6e. It needs tlslite-ng from git (0.9.0b2): the 0.8.2 release lacks the ML-DSA
  names tlsfuzzer imports.
- **The server:** `web/examples/https`, httpserver over ceetls_web, serving `tests/vectors/pem/default.crt` with
  key `a.pkcs8.key`. The key is P-256, so the server signs with `ecdsa_secp256r1_sha256` only.
- **The command, for each of the 57 `scripts/test-tls13-*.py`:**
  ```
  PYTHONPATH=. python scripts/<script>.py -h localhost -p 4433
  ```
- **One change to the scripts:** most offer only RSA-PSS in `signature_algorithms`, which a P-256 server must
  refuse. So `ecdsa_secp256r1_sha256` was put first in every list that began with `rsa_pss_rsae_sha256`:
  ```
  perl -0pi -e 's/\[(\s*)SignatureScheme\.rsa_pss_rsae_sha256,/[$1SignatureScheme.ecdsa_secp256r1_sha256, SignatureScheme.rsa_pss_rsae_sha256,/g' tlsfuzzer/_apps/test_tls13_*.py
  ```
  This makes a few probes fail that would otherwise pass, because they count bytes:
  - `record-layer-limits`' "max size of ClientHello" pads to exactly 2^14 bytes, and the two added bytes take
    it over;
  - `signature-algorithms`' "fuzz length inside extension" changes the byte 5 from the end, which is now a
    scheme and not the list's length;
  - `serverhello-random` keeps an RSA-only list, which no line of the change matched.

## What it found, and what changed

The first run failed every script on the harness (tlslite-ng's version). The second passed 3 scripts, most
failing on RSA. With the ECDSA change, 13 passed, and the rest showed these faults of the server's own. Each is
now fixed and tested in `serverRefusesWhatTlsfuzzerSends`, and the final run passes 20:

| Script | What the server did | What it does now (RFC 8446) |
|---|---|---|
| unencrypted-alert | took the client's fatal alert, but `feed` returned `Ok`, so ceetls_web kept reading and never closed | `feed` returns `Err(PeerAlert(code))`; a plaintext alert during the handshake is the peer's too |
| large-number-of-extensions, unrecognised-groups | refused a ClientHello over 16 KiB with unexpected_message | takes a ClientHello up to the 64 KiB handshake limit; later messages are still held to 16 KiB |
| record-layer-limits | took a record whose content, type and padding came to over 2^14 + 1 bytes | record_overflow (§5.4) |
| zero-content-type | bad_record_mac for a record of padding only | unexpected_message (§5.4) |
| empty-alert | decode_error for an empty alert | unexpected_message (§5.1) |
| finished | decrypt_error for a Finished of the wrong length | decode_error |
| keyupdate | decode_error for a request_update other than 0 or 1 | illegal_parameter (§4.6.3) |
| multiple-ccs-messages | took any number of ChangeCipherSpecs | one, then unexpected_message |
| 0rtt-garbage | after a HelloRetryRequest, went on skipping records that did not open, past the second ClientHello | skips up to the second ClientHello only, and refuses early_data in it |
| shuffled-extentions | took a second ClientHello with its extensions reordered | illegal_parameter: the second must be the first with a new key share (§4.1.2) |
| obsolete-curves | took a key share for a group missing from supported_groups | illegal_parameter (§4.2.8) |
| crfg-curves | decode_error for an empty key share | illegal_parameter, from the group refusing the key |
| signature-algorithms | did not read signature_algorithms_cert | reads it, so a malformed one is decode_error |
| session-resumption | sent no ticket after a resumption, so a client that uses each ticket once (§C.4) could resume only once | one ticket after a resumption |

## The final run

20 scripts pass in full:

> ccs, connection-abort (150), conversation, empty-alert, finished (42), finished-plaintext, hrr,
> invalid-ciphers (52), keyshare-omitted, keyupdate (62), legacy-version, minerva, multiple-ccs-messages,
> nociphers, pkcs-signature, record-padding, shuffled-extentions (19), unencrypted-alert, zero-content-type,
> zero-length-data.

`obsolete-curves` passes 168 of 171 with `--relaxed -a handshake_failure`. Relaxed allows a client to list an
obsolete group beside a valid one, which RFC 8446 does not forbid. The 3 left are x448, secp384r1 and secp521r1.

Every other failure is something stage 2 does not do, or a script that needs a particular server:

| Not in stage 2 | Scripts |
|---|---|
| TLS 1.2 and below | non-support, version-negotiation, session-resumption (TLS 1.2 probes), 0rtt-garbage (1 probe) |
| FFDHE, brainpool, x448, secp384r1, secp521r1, ML-KEM | ffdhe-groups, ffdhe-sanity, ecdhe-brainpool-curves, ecdhe-curves, crfg-curves, mlkem, dhe-shared-secret-padding, unrecognised-groups (the FFDHE probes) |
| CCM suites | symetric-ciphers (the CCM probes) |
| Signing other than P-256 | rsa-signatures, rsapss-signatures, eddsa, ecdsa-support, and the probes of signature-algorithms that offer no P-256 |
| Client certificates, post-handshake auth | certificate-request, certificate-verify, *-in-certificate-verify, client-certificate-compression, post-handshake-auth |
| Certificate compression | certificate-compression |
| External PSKs and psk_ke | psk_dhe_ke (an external PSK), psk_ke, session-resumption's PSK_ONLY |

| Needs a particular server | Scripts |
|---|---|
| An echo server, of exact lengths | lengths |
| A server that sends KeyUpdate, or a fixed ticket count | keyupdate-from-server, count-tickets |
| The client's group first, not the server's: the server asks for X25519 in its HelloRetryRequest | no-unknown-groups (2 probes) |
| No supported_groups in EncryptedExtensions, which §4.2.7 allows | large-number-of-extensions (20 probes) |

To run it again, the server and tlsfuzzer as above, with the ECDSA change; the scripts' `-x`/`-X` options mark
the expected failures.

# tlsfuzzer against the stage 3b server, TLS 1.2

ADR 0003 §3 asks for tlsfuzzer's TLS 1.2 scripts to be run once by hand, as above. This is that record.

## The run

- **Date:** 2026-12-07, on macOS, with the same tlsfuzzer (51aad6e) and tlslite-ng (0.9.0b2).
- **The server:** `web/examples/https` serving `tests/vectors/pem/rsa.crt` with `rsa.key`, so ECDHE-RSA.
- **The scripts:** the 108 without `tls13`, `timing` or `bleichenbacher` in their names, each given `-d`
  (ECDHE), `-M` (extended master secret) and `-C TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` where it takes them:
  ```
  PYTHONPATH=. python scripts/<script>.py -h localhost -p 4433 [-d] [-M] [-C <suite>]
  ```
- **One change to the scripts:** with `-d`, most offer only CBC suites, which ceetls does not have. So the ECDHE
  CBC suites were made their GCM ones:
  ```
  perl -pi -e 's/TLS_ECDHE_(ECDSA|RSA)_WITH_AES_128_CBC_SHA\b/TLS_ECDHE_$1_WITH_AES_128_GCM_SHA256/g' tlsfuzzer/_apps/test_*.py
  ```

## What it found, and what changed

| Script | What the server did | What it does now |
|---|---|---|
| ecdhe-rsa-key-exchange-with-bad-messages, point-extension | sent no ec_point_formats in its ServerHello when the client sent one | sends its own, uncompressed only (RFC 8422 §5.2) |
| invalid-server-name-extension | took a server name with a NUL, a control byte, an escape or UTF-8 | illegal_parameter: a DNS name is ASCII letters, digits, hyphens, dots and underscores (RFC 6066 §3) |
| empty-extensions, ecdhe-rsa-key-exchange, openssl-3712 | decode_error for an empty extensions list, which TLS 1.3 forbids | takes it as a TLS 1.2 hello (RFC 5246 §7.4.1.2) |

Each is tested in `tls_clienthello_tests.cee` or `tls12_server_tests.cee`.

## The final run

23 scripts pass in full:

> ccs, connection-abort (150), conversation, cve-2004-0079, cve-2016-6309, early-application-data,
> ecdhe-rsa-key-exchange-with-bad-messages, fuzzed-ciphertext (338), hello-request-by-client,
> interleaved-CKE-with-CCS, invalid-client-hello-w-record-overflow (502), invalid-compression-methods,
> invalid-content-type, message-skipping, no-heartbeat, no-mlkem-in-old-tls, sslv2-connection and the four
> sslv2-force-cipher scripts (refused), version-numbers, zero-length-data.

invalid-server-name-extension passes 15 of 16, signature-algorithms 270 of 276, extensions 255 of 292,
truncating-of-client-hello 177 of 180. Every other failure is something ceetls does not do, by ADR 0003:

| Not in ceetls | What the server answers | Scripts |
|---|---|---|
| RSA key exchange, DHE, CBC, CCM, export and SSLv3 suites | handshake_failure | most probes of the scripts that offer no ECDHE-AEAD suite: aesccm, chacha20 and x25519 without `-d`, dhe-*, ffdhe-*, fuzzed-MAC/padding, atypical-padding, lucky13, cve-2016-2107, encrypt-then-mac, export-ciphers-rejected, invalid-rsa-key-exchange-messages, truncating-of-kRSA-client-key-exchange |
| A handshake without the extended master secret | handshake_failure | the scripts without `-M`, and EMS's own "no EMS" probes |
| TLS 1.0, 1.1, SSLv3 and SSLv2-format hellos | protocol_version | serverhello-random, downgrade-protection (3, 1) and (3, 2), version-negotiation, SSLv3-padding, sslv2hello-protocol, fallback-scsv's TLS 1.1 probes |
| Session-ID resumption (tickets only) | a full handshake | sessionID-resumption, alpn-negotiation's and EMS's resumption probes |
| Renegotiation | warning no_renegotiation, or handshake_failure for one without renegotiation_info | renegotiation-*, legacy-renegotiation, sig-algs-renegotiation-resumption, the renegotiation probes of alpn-negotiation, session-ticket-resumption and EMS |
| SHA-1 signatures, RSA-PSS keys | handshake_failure | signature-algorithms' SHA-1 probes, sig-algs' rsa_pss_pss probes |
| Heartbeat, OCSP stapling, record_size_limit in 1.2 | ignores the extension | heartbeat, ocsp-stapling, record-size-limit |
| ClientHellos over 64 KiB | unexpected_message | large-hello, large-number-of-extensions (16375), client-hello-max-size, truncating-of-client-hello's pads of 64 KiB and more, signature-algorithms' 32 740 schemes |
| An unrecognized_name alert for an unknown name: the one certificate is served for any name | its ServerHello | invalid-server-name-extension's "incorrect SNI" |

Some need a particular server or client: lengths (an echo server), certificate-* and *-in-certificate-verify
(a client key, `-k` and `-c`).

# ceetls_tls

CeeSafeLibs' `tls` API over ceetls: TLS 1.3 and 1.2 over an `AsyncTcpStream`, with no OpenSSL (ADR 0007). The types,
methods and enum cases are `tls`'s, with the same meanings. A package switches by changing its dependency and its
imports: `import tls.TlsStream;` becomes `import ceetls_tls.TlsStream;`.

- `TlsConfig` has these constructors and methods:
  - constructors: `client`, `clientWithoutRoots` and `server`;
  - methods: `clone`, `isServer`, `useCertificate`, `trustSystem`, `trustPem`, `verifyPeer`, `minVersion`, `alpn`
    and `addServerName`.
- `TlsStream` has these:
  - opening: `connect`, `accept`, `connectWithin` and `acceptWithin`;
  - data: `read`, `write` and `shutdown`;
  - details: `version`, `alpn`, `serverName`, `hasPeerCertificate` and `tcp`.
- `TlsError`, `TlsErrors.describe` and `TlsVersion`.
- `TlsEngine`, a client with no I/O of its own, for TDS (sqlclient): `client`, `handshake`, `feed`, `pendingOutput`,
  `takeOutput`, `takeAllOutput`, `read`, `write`, `shutdown`, `peerCertificate`, `version` and `alpn`; and
  `TlsCertificates.der`.
- DANE (RFC 7672): `Tlsa`, `TlsConfig.enableDane`, `TlsStream.connectDaneWithin` and `daneDepth`.
- `SharedTlsConfig`: `create`, `replace` and `current`, for certificate renewal.

`tests/tls_tests.cee` is `tls`'s own test file, whole, with its fixtures. `tools/tls_against_tls` runs this package
against `tls` itself, both ways:
- data and close_notify, by name and by IP address, and through `TlsEngine`;
- truncation;
- mTLS, with a client certificate and without one;
- an untrusted server, and `verifyPeer(false)`;
- DANE: the same TLSA records judged by this package's client and by `tls`'s, which agree.

## Where it differs from `tls`

- **Error payloads (ADR 0007 §2.2).**
  - `Handshake` and `Protocol` carry the TLS alert this side sent, or the peer's alert plus 256. `Handshake(0)` is a
    failure with no alert: a peer that does not speak TLS gets none, on either side, as from OpenSSL and Go.
  - `Verify` carries OpenSSL's X509_V_ERR number for ceetls's reason. Examples: 20 for an unknown issuer, 10 for
    an expired certificate, 62 for a name the certificate lacks, and 65 for no DANE match.
  - `describe` gives ceetls's words, with OpenSSL's wording for verification.
- **`clone`.** It shares the settings as they are at that moment. A later change to either copy is that copy's
  alone. In `tls`, both copies share one OpenSSL context, so a change to one changes the other.
- **`client()` and `trustSystem`.** `client()` trusts Mozilla's roots built into ceetls (curl's extract), from which
  the systems' bundles are made. It reads no file, so async code may call it, as it could call `tls`'s. A CA that
  only the system's bundle has (a company's own) needs `trustSystem` or `trustPem`. `trustSystem` reads the bundle
  in CeeSafe, so an `async fn` must call it inside `Async.blocking` (N0295); it adds Mozilla's roots as well.
  `trustMozilla` is new: it adds Mozilla's roots alone.
- **`trustPem`.** Certificates whose key ceetls cannot use are skipped. The call gives `TrustStore` if none is left.
- **`verifyPeer` on a server.** Turned on with no trusted root, it refuses every client: `accept` gives `Config`.
- **DANE.** Only DANE-TA(2) and DANE-EE(3) are used, as RFC 7672 asks for SMTP. A DANE-TA record that is a bare
  key anchors the certificate it signed. `enableDane` only marks the configuration; it never fails for a client.
- **`TlsEngine.feed`.** It processes the bytes at once, so a handshake failure is reported by `feed` as well as by
  the next `handshake`. In `tls`, only `handshake` reports it.
- **Keys.** Server keys are P-256, P-384 or RSA from 2048 to 8192 bits. Client keys are P-256.

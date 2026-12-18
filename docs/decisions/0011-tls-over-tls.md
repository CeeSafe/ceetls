# ADR 0011 — TLS over another TLS session

**Status:** proposed 2026-12-19, at nats-ceesafe's request. The owner approves the merge.

**Builds on:** ADR 0007: `ceetls_tls`'s `TlsStream` over ceetls's connections, which do no I/O.

**Scope:** `ceetls_tls` only, the client side. The core does not change.

## 1. Context

nats-server's leaf remotes can dial the hub through an HTTP CONNECT proxy. With an `https` proxy, the server does a TLS handshake with the proxy and sends CONNECT over that session. When the remote itself uses TLS, it then does a second handshake, with the hub, inside the first session (Go: `tls.Client(proxyTlsConn, cfg)`).

`TlsStream` ran over an `AsyncTcpStream` only, so nats-ceesafe has to refuse that combination at startup. A caller could drive `TlsEngine` over a `TlsStream` by hand, but would get another type than its other connections have, without the certificates of a refused server.

## 2. Decision

### 2.1 API

- **`TlsStream.connectThroughWithin(outer, config, serverName, timeoutMs)`** takes an established `TlsStream` and returns a `TlsStream` whose bytes go through it.
- **`TlsStream.connectThroughWithinReporting(…, presented)`** also keeps the certificates of a refused server, as `connectWithinReporting` does. They are the inner server's, not the proxy's.

The result is an ordinary `TlsStream`:
- `version`, `alpn`, `peerCertificate` and the rest describe the inner session. `tcp` gives the socket under both.
- `shutdown` ends the inner session, then the outer one, as Go's `Conn.Close` does. Reads still work until the peer's close_notify.
- A read cancelled or timed out while it waits leaves both sessions usable.
- A failure of the outer session is reported as that session reports it, such as `Protocol` with the proxy's alert. The inner handshake's failures are `Handshake` and `Verify`. The outer session's close_notify before the inner one's is `Truncated`.

### 2.2 How

A session and its buffers (`Session`) are separate from what carries its bytes (`Carrier`: the socket, or a session over the socket). `Session`'s functions are generic over the carrier, so the inner and the outer session run two instances of the same code.

The alternative was a `TlsStream` whose transport is a boxed `TlsStream`. Its `read` would await itself, and CeeSafe (its ADR 0056) takes the frames of such awaits from the task's frame stack, in chunks of 16 KiB. Every connection waiting in `read` would hold a chunk, those over plain TCP too.

### 2.3 Limits

- **One level.** An `outer` that itself goes through another session is refused with `Config`. Go allows any depth; nothing needs it yet.
- **No server side.** Nothing needs it yet.
- **No parameter for bytes already read.** Plaintext the outer session holds and has not given to `read` is the inner session's first input, so nothing is lost there. Bytes the caller has itself read past the proxy's answer cannot belong to the inner session, because a TLS server sends nothing before the ClientHello. The caller should fail on them.

## 3. Testing

- **`tls/tests/through_tests.cee`**: a proxy that takes the outer session, answers CONNECT and relays to a hub with its own.
  - 300 KiB arrive whole, the hub's certificate is the stream's, a read with a deadline times out without harm, and both sessions end with close_notify.
  - A hub the client does not trust is refused, and its certificate is reported.
  - A proxy that closes is `Truncated`; one that says nothing, `TimedOut`.
  - A third session is `Config`.
- **By hand, against Go's crypto/tls** as proxy and hub, 2026-12-19: 2 MB echoed with each pair of TLS 1.2 and 1.3 for the two sessions. Go saw a clean end of both. This is not in CI.

## 4. Progress

- 2026-12-19: implemented with its tests on `tls/over-tls`.

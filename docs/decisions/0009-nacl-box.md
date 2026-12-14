# ADR 0009 — NaCl's box, for nkeys' curve keys

**Status:** proposed 2026-12-14, at nats-ceesafe's request. The owner approves the merge.

**Builds on:**
- ADR 0007: `ceetls_pkey`, the keys package nats-ceesafe uses.
- The core's X25519 (ADR 0001's key exchange) and Poly1305 (ChaCha20-Poly1305's).

**Scope:**
- Core: `Salsa20` (Salsa20/20, HSalsa20, XSalsa20).
- `ceetls_pkey`: `CryptoBox` and `BoxError`.

## 1. Context

nats-server encrypts auth_callout requests and responses with nkeys' curve keys ("xkeys", `nkeys/xkeys.go`). A sealed message is the version string `xkv1`, then a 24-byte random nonce, then NaCl's `box.Seal` of the message: `crypto_box_curve25519xsalsa20poly1305`, through golang.org/x/crypto/nacl/box.

nats-ceesafe refuses an auth_callout `xkey` at startup until it has a box. It depends on `ceetls_tls` and `ceetls_pkey` only. The nkeys framing (`xkv1`, base32 `X` keys) stays in nats-ceesafe.

ceetls had X25519 and Poly1305, but not Salsa20.

## 2. Decision

### 2.1 Core: `Salsa20`

Bernstein's Salsa20/20, written like `chacha20.cee`: additions, XORs and rotations by constants only, with no branch or table on the key or the data, and no allocation.
- **`Salsa20.hsalsa20(key, nonce16)`** returns 32 bytes: words 0, 5, 10, 15, 6, 7, 8 and 9 after the 20 rounds, with no final addition.
- **`Salsa20.xor(key, nonce8, offset, data)`** XORs Salsa20's key stream from byte `offset`.
- **`Salsa20.xorExtended(key, nonce24, offset, data)`** does the same for XSalsa20: Salsa20 under `HSalsa20(key, nonce[..16])` with `nonce[16..]`.

### 2.2 `ceetls_pkey`: `CryptoBox`

The keys are raw 32-byte values.
- **`CryptoBox.generatePrivateKey()`** returns 32 random bytes.
- **`CryptoBox.publicKey(private)`** returns X25519(private, 9).
- **`CryptoBox.seal(message, nonce, peerPublic, ownPrivate, out)`** appends the 16-byte tag, then the ciphertext, as Go's `box.Seal` does. It works this way:
  1. The box key is `HSalsa20(X25519(own, peer), 16 zero bytes)`, NaCl's `crypto_box_beforenm`.
  2. The XSalsa20 stream under that key and the nonce gives the Poly1305 key in its first 32 bytes, and encrypts the message from byte 32 on.
  3. The tag is Poly1305 of the ciphertext.
- **`CryptoBox.open`** checks the tag first, comparing in constant time, and decrypts only if it holds. Otherwise it returns `Forged` and appends nothing.
- **`BoxError`**:
  - `BadKey`: a key that is not 32 bytes, or a small-order peer key;
  - `BadNonce`: a nonce that is not 24 bytes;
  - `Forged`: a tag that doesn't check, or input shorter than a tag;
  - `OutOfMemory`.

### 2.3 One difference from Go

A peer key whose X25519 result is all zero, a point of small order, is refused with `BadKey`, as RFC 7748 §6.1 lets a protocol do and as ceetls's `X25519PrivateKey.sharedSecret` already does. Go's box goes on with an all-zero secret. No honestly made key gives one, so interoperation is unchanged.

## 3. Testing

- **`pkey/tests/box_tests.cee`** checks against vectors that golang.org/x/crypto v0.59.0's `nacl/box` made (`tests/fixtures/nacl_box_vectors.txt`, from `nacl_box_vectors.go`). There are 12 messages, from 0 to 1000 bytes. Their lengths cross the 32-byte Poly1305 key and the 64-byte block boundaries.
  - Both public keys match.
  - `seal` gives Go's exact bytes.
  - The recipient's `open` gives the message back.
- Refusals:
  - a changed byte in the tag or the ciphertext;
  - another nonce, or another sender's key;
  - input shorter than a tag, a short nonce, short keys;
  - a small-order key, when sealing and when opening.

  Each one appends nothing.
- Generated keys make a round trip.

## 4. Progress

- 2026-12-14: implemented with its tests on `pkey/crypto-box`.

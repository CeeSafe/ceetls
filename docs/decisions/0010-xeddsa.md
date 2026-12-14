# ADR 0010 — XEdDSA, for Signal's and WhatsApp's signatures

**Status:** proposed 2026-12-14, at cee-whatsapp's request (its CEESAFE_FINDINGS.md F1). The owner approves the
merge.

**Builds on:**
- ADR 0007, G1: the core's Ed25519, whose field, Edwards points and scalars modulo L XEdDSA reuses.
- The core's X25519 (ADR 0001's key exchange): `X25519PrivateKey` is the signing key.

**Scope:** core only, `XEdDsa` in `src/crypto/xeddsa.cee`.

## 1. Context

Signal's protocol, and WhatsApp's after it, signs with X25519 keys through XEdDSA (Perrin, "The XEdDSA and VXEdDSA
Signature Schemes", 2016). It signs the signed prekey, the device identity, sender-key messages, and WhatsApp's Noise
server certificate chain. `Ed25519PrivateKey.fromSeed` hashes its seed, so it cannot sign with an X25519 scalar, and
the arithmetic XEdDSA needs was private to ceetls. cee-whatsapp therefore copied it into its own package to prove the
scheme (its spike S2). This ADR moves that work into ceetls, so that one copy of the curve code is kept.

## 2. Decision

`XEdDsa`, in the core, next to `Ed25519`:
- **`XEdDsa.sign(key, message) -> [u8; 64]?`** draws the 64 bytes of Z from the system's random source. It returns
  null where there is no random source.
- **`XEdDsa.signWith(key, message, random: borrow [u8; 64]) -> [u8; 64]`** takes Z from the caller, for test vectors.
  The same Z gives the same signature.
- **`XEdDsa.verify(publicKey, message, signature) -> bool`**: the public key is the 32-byte Montgomery u. Signal's
  33-byte form, prefixed by 5, is the caller's to strip.

Signing follows the specification's `calculate_key_pair` and `xeddsa_sign`, as whatsapp-rust's libsignal does:
1. Clamp k, take a = k mod L and A = [a]B, and negate a when A's sign bit is set.
2. The nonce is r = SHA-512(0xFE ‖ 0xFF×31 ‖ a ‖ M ‖ Z) mod L.
3. Then h = SHA-512(R ‖ A ‖ M) mod L and s = r + h·a.

The secret values a and r meet only the constant-time scalar multiplication and the Montgomery arithmetic.

Verification follows libsignal's Rust code rather than the older C:
- u must be below p, and u = -1 is refused.
- The Edwards y = (u - 1)/(u + 1) takes its sign bit from the signature's top bit. The old libsignal put the sign
  there, and XEdDSA leaves it 0, so signatures of both kinds verify.
- A point of small order is refused.
- s, with that top bit cleared, must be below 2^253. It is reduced modulo L once.
- [s]B - [h]A must encode to R exactly.

## 3. Testing

`tests/xeddsa_tests.cee`:
- **`xeddsaRustTranscript`** runs whatsapp-rust's `deterministic_curve_transcript` (f793a899, recorded against
  curve25519-dalek 5.0.0). For 256 keys it covers:
  - the public keys and X25519 agreements;
  - 1,792 signatures with a fixed Z;
  - their verification, and the refusal of a copy with one bit flipped.

  Everything goes under one SHA-512, whose digest must be Rust's `8acc8915…d0e811`. The test takes seconds natively
  but hours in the interpreter, so `tools/interp_shards.py` lists it as NATIVE_ONLY. The native test jobs run it.
- A fixed Z is deterministic. `sign`'s fresh Z gives another signature, which still verifies, with s's top bit clear.
- Refusals:
  - another message, another key;
  - a 63-byte signature, a 31-byte key, s ≥ 2^253;
  - u = p, the small-order u = 0 and u = 1, and u = -1.

## 4. Progress

- 2026-12-14: implemented with its tests on `crypto/xeddsa`, after cee-whatsapp's `pkgs/wa_crypto/src/xeddsa.cee`.

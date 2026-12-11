#!/usr/bin/env python3
"""The differential test against OpenSSL (ADR 0001 §3).

Makes random inputs for every primitive of stage 1, asks OpenSSL (through the `cryptography` package, which brings
its own) and ceetls (through tools/differential, a small CeeSafe program on standard input and output) for the same
operations, and compares. Only this test links OpenSSL; the package does not.

    python3 -m venv venv && venv/bin/pip install cryptography
    (cd tools/differential && ceesafec build)
    venv/bin/python -I tools/differential.py [--cases N] [--seed S]

Exit status 0 when every case agrees. Each disagreement prints the operation and its inputs.
"""

import argparse
import pathlib
import random
import subprocess
import sys

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.backends.openssl import backend
from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, utils, x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ROOT = pathlib.Path(__file__).resolve().parent
DRIVER = ROOT / "differential" / "out" / "differential"
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
UNCOMPRESSED = serialization.PublicFormat.UncompressedPoint
RAW = serialization.Encoding.X962


def p256_public(d):
    return ec.derive_private_key(d, ec.SECP256R1()).public_key().public_bytes(RAW, UNCOMPRESSED)


S = serialization
PKCS8 = (S.Encoding.PEM, S.PrivateFormat.PKCS8, S.NoEncryption())
TRADITIONAL = (S.Encoding.PEM, S.PrivateFormat.TraditionalOpenSSL, S.NoEncryption())


def pkey_cases(rng, kind):
    """ceetls_pkey's cases for one key made by OpenSSL."""
    out = []
    data = rng.randbytes(rng.randrange(0, 300))
    if kind == "rsa":
        key = rsa.generate_private_key(65537, rng.choice([2048, 3072]))
    elif kind == "ed25519":
        key = ed25519.Ed25519PrivateKey.generate()
    else:
        key = ec.generate_private_key(ec.SECP256R1() if kind == "p256" else ec.SECP384R1())
    der = key.private_bytes(S.Encoding.DER, S.PrivateFormat.PKCS8, S.NoEncryption())
    if kind == "ed25519":
        public = key.public_key().public_bytes(S.Encoding.Raw, S.PublicFormat.Raw)
    else:
        public = key.public_key().public_bytes(S.Encoding.DER, S.PublicFormat.SubjectPublicKeyInfo)
    forms = [PKCS8] + ([] if kind == "ed25519" else [TRADITIONAL])
    for form in forms:
        out.append(("pkeypem " + key.private_bytes(*form).hex(), der.hex() + "2f" + public.hex()))
    if kind == "rsa":
        sig = key.sign(data, padding.PKCS1v15(), hashes.SHA256())
        out.append(("pkeysign %s %s" % (der.hex(), data.hex()), sig.hex()))
        family = "rsa"
    elif kind == "ed25519":
        sig = key.sign(data)
        out.append(("pkeysign %s %s" % (der.hex(), data.hex()), sig.hex()))
        family = "ed"
    else:
        sig = key.sign(data, ec.ECDSA(hashes.SHA256() if kind == "p256" else hashes.SHA384()))
        family = "ec"
    out.append(("pkeyverify %s %s %s %s" % (family, public.hex(), data.hex(), sig.hex()), "1"))
    bad = bytearray(sig)
    bad[rng.randrange(len(bad))] ^= 1 << rng.randrange(8)
    out.append(("pkeyverify %s %s %s %s" % (family, public.hex(), data.hex(), bad.hex()), "0"))
    return out


def cases(rng, count):
    """(line for the driver, OpenSSL's expected answer) pairs."""
    b = rng.randbytes
    out = []
    for _ in range(count):
        m = b(rng.randrange(0, 400))
        h = hashes.Hash(hashes.SHA384())
        h.update(m)
        out.append(("sha384 " + m.hex(), h.finalize().hex()))

        k, m = b(rng.randrange(0, 300)), b(rng.randrange(0, 400))
        h = hmac.HMAC(k, hashes.SHA384())
        h.update(m)
        out.append(("hmac384 %s %s" % (k.hex(), m.hex()), h.finalize().hex()))

        for name, algorithm in (("hkdf256", hashes.SHA256()), ("hkdf384", hashes.SHA384())):
            salt, ikm, info = b(rng.randrange(0, 100)), b(rng.randrange(0, 100)), b(rng.randrange(0, 100))
            length = rng.randrange(1, 255 * algorithm.digest_size + 1)
            okm = HKDF(algorithm, length, salt, info).derive(ikm)
            out.append(("%s %s %s %s %04x" % (name, salt.hex(), ikm.hex(), info.hex(), length), okm.hex()))

        key, nonce, aad, pt = b(32), b(12), b(rng.randrange(0, 100)), b(rng.randrange(0, 600))
        sealed = ChaCha20Poly1305(key).encrypt(nonce, pt, aad)
        out.append(("seal %s %s %s %s" % (key.hex(), nonce.hex(), aad.hex(), pt.hex()), sealed.hex()))
        out.append(("open %s %s %s %s" % (key.hex(), nonce.hex(), aad.hex(), sealed.hex()), pt.hex()))
        bad = bytearray(sealed)
        bad[rng.randrange(len(bad))] ^= 1 << rng.randrange(8)
        out.append(("open %s %s %s %s" % (key.hex(), nonce.hex(), aad.hex(), bad.hex()), "refused"))

        scalar, u = b(32), b(32)
        try:
            shared = x25519.X25519PrivateKey.from_private_bytes(scalar).exchange(
                x25519.X25519PublicKey.from_public_bytes(u)).hex()
        except ValueError:
            shared = "refused"
        out.append(("x25519 %s %s" % (scalar.hex(), u.hex()), shared))

        # Ed25519: OpenSSL's public key and deterministic signature for a seed; OpenSSL's signature verified by
        # ceetls, and refused with one bit changed in the message or the signature.
        seed, m = b(32), b(rng.randrange(0, 400))
        signer = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
        public = signer.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        sig = signer.sign(m)
        out.append(("ed25519sign %s %s" % (seed.hex(), m.hex()), public.hex() + sig.hex()))
        out.append(("ed25519verify %s %s %s" % (public.hex(), m.hex(), sig.hex()), "1"))
        bad = bytearray(sig)
        bad[rng.randrange(64)] ^= 1 << rng.randrange(8)
        out.append(("ed25519verify %s %s %s" % (public.hex(), m.hex(), bad.hex()), "0"))
        if m:
            other = bytearray(m)
            other[rng.randrange(len(other))] ^= 1 << rng.randrange(8)
            out.append(("ed25519verify %s %s %s" % (public.hex(), other.hex(), sig.hex()), "0"))

        # ceetls_pkey (ADR 0007): OpenSSL's keys, as PEM in each form, give OpenSSL's PKCS #8 and public key; RSA
        # and Ed25519 signatures equal OpenSSL's; and every kind verifies OpenSSL's signatures and refuses one changed
        # bit. An RSA key only every tenth round: OpenSSL takes some 50 ms to make one.
        kinds = ["p256", "p384", "ed25519"] + (["rsa"] if rng.randrange(10) == 0 else [])
        for kind in kinds:
            out.extend(pkey_cases(rng, kind))

        d = rng.randrange(1, N)
        db = d.to_bytes(32, "big")
        out.append(("p256pub " + db.hex(), p256_public(d).hex()))

        peer = ec.generate_private_key(ec.SECP256R1())
        peer_bytes = peer.public_key().public_bytes(RAW, UNCOMPRESSED)
        shared = ec.derive_private_key(d, ec.SECP256R1()).exchange(ec.ECDH(), peer.public_key())
        out.append(("p256ecdh %s %s" % (db.hex(), peer_bytes.hex()), shared.hex()))

        private = ec.derive_private_key(d, ec.SECP256R1())
        for name, algorithm in (("p256sign256", hashes.SHA256()), ("p256sign384", hashes.SHA384())):
            digest = b(algorithm.digest_size)
            der = private.sign(digest, ec.ECDSA(utils.Prehashed(algorithm), deterministic_signing=True))
            out.append(("%s %s %s" % (name, db.hex(), digest.hex()), der.hex()))

        # OpenSSL's random-nonce signature, verified by ceetls; then the same over another digest.
        digest = b(32)
        der = peer.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        out.append(("p256verify %s %s %s" % (peer_bytes.hex(), digest.hex(), der.hex()), "1"))
        other = bytearray(digest)
        other[rng.randrange(32)] ^= 1 << rng.randrange(8)
        try:
            peer.public_key().verify(der, bytes(other), ec.ECDSA(utils.Prehashed(hashes.SHA256())))
            expected = "1"
        except InvalidSignature:
            expected = "0"
        out.append(("p256verify %s %s %s" % (peer_bytes.hex(), other.hex(), der.hex()), expected))

    # The edges: X25519's all-zero results (u of small order), and P-256's smallest and largest keys.
    out.append(("x25519 %s %s" % ((b"\x01" * 32).hex(), (b"\x00" * 32).hex()), "refused"))
    for d in (1, 2, N - 1, N - 2):
        out.append(("p256pub " + d.to_bytes(32, "big").hex(), p256_public(d).hex()))
    out.append(("p256pub " + N.to_bytes(32, "big").hex(), "refused"))
    out.append(("p256pub " + (0).to_bytes(32, "big").hex(), "refused"))
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cases", type=int, default=200, help="rounds of random cases (each covers every operation)")
    parser.add_argument("--seed", type=int, default=None, help="the random seed (default: a fresh one, printed)")
    args = parser.parse_args()
    seed = args.seed if args.seed is not None else random.SystemRandom().randrange(1 << 63)
    rng = random.Random(seed)
    work = cases(rng, args.cases)
    lines = "".join(line + "\n" for line, _ in work)
    run = subprocess.run([str(DRIVER)], input=lines, capture_output=True, text=True, check=True)
    answers = run.stdout.splitlines()
    if len(answers) != len(work):
        print("the driver answered %d lines for %d cases" % (len(answers), len(work)))
        return 1
    failed = 0
    counts = {}
    for (line, expected), answer in zip(work, answers):
        op = line.split(" ", 1)[0]
        counts[op] = counts.get(op, 0) + 1
        if answer != expected:
            failed += 1
            if failed <= 10:
                print("DIFFERENT %s\n  ceetls:  %s\n  OpenSSL: %s" % (line[:300], answer[:200], expected[:200]))
    print("%s, seed %d: %d cases (%s), %d different" % (
        backend.openssl_version_text(), seed, len(work),
        ", ".join("%s %d" % kv for kv in sorted(counts.items())), failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

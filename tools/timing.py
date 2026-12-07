#!/usr/bin/env python3
"""The timing test (ADR 0001 §3): dudect's fixed-against-random test (Reparaz, Balasch and Verbauwhede, 2017).

tools/timing (a CeeSafe program) times each target on a fixed secret and on random ones, the two classes in random
order; this computes Welch's t between the classes' times, on all of them and on the times below each of dudect's
percentile crops (which take away the long tail that interrupts leave). |t| above 4.5 is evidence, at that sample
size, that the time depends on the secret; dudect calls above 10 a definite leak.

    (cd tools/timing && ceesafec build)
    ceesafec build -o tools/timing/out/timing_tls src/lib.cee src/crypto/*.cee src/tls/*.cee tools/timing_tls.cee
    python3 -I tools/timing.py [--samples N] [target ...]

Exit status 0 when every target stays below 4.5 and the positive control, which leaks on purpose, does not.
"""

import argparse
import math
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent
PROGRAM = ROOT / "timing" / "out" / "timing"
# The TLS targets (ADR 0002 §3.4) are package-private: tools/timing_tls.cee, built with the package's sources.
TLS_PROGRAM = ROOT / "timing" / "out" / "timing_tls"
TLS_TARGETS = ["record-open-tag", "record-padding", "finished", "binder", "ticket-open"]
TARGETS = ["x25519", "p256-ecdh", "p256-sign", "p256-public", "p384-ecdh", "p384-sign", "rsa-sign",
           "rsa-sign-message", "aead-seal", "aead-open-tag",
           "poly1305", "hmac384", "sha384", "hkdf384"] + TLS_TARGETS + ["control"]
# The positive control leaks on purpose (some 80 ns on a secret bit); the test must find it, or it finds nothing.
LEAKY = {"control"}
# Fewer samples for the slow targets.
SLOW = {"x25519": 4, "p256-ecdh": 10, "p256-sign": 10, "p256-public": 10, "p384-ecdh": 20, "p384-sign": 20,
        "rsa-sign": 100, "rsa-sign-message": 100}
THRESHOLD = 4.5


def welch(a, b):
    if len(a) < 2 or len(b) < 2:
        return 0.0
    ma, mb = sum(a) / len(a), sum(b) / len(b)
    va = sum((x - ma) ** 2 for x in a) / (len(a) - 1)
    vb = sum((x - mb) ** 2 for x in b) / (len(b) - 1)
    d = math.sqrt(va / len(a) + vb / len(b))
    return (ma - mb) / d if d > 0 else 0.0


def analyse(samples):
    """The largest |t| over the uncropped test and dudect's crops, with the crop that gave it."""
    times = sorted(t for _, t in samples)
    crops = [None] + [times[int(len(times) * (1 - 0.5 ** (10 * (i + 1) / 100)))] for i in range(100)]
    worst, where = 0.0, "all"
    for crop in crops:
        a = [t for c, t in samples if c == 0 and (crop is None or t < crop)]
        b = [t for c, t in samples if c == 1 and (crop is None or t < crop)]
        t = welch(a, b)
        if abs(t) > abs(worst):
            worst, where = t, "all" if crop is None else "below %d ns" % crop
    return worst, where


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--samples", type=int, default=200000, help="samples of a fast target (slow ones take fewer)")
    parser.add_argument("targets", nargs="*", default=TARGETS)
    args = parser.parse_args()
    failed = 0
    for target in args.targets:
        n = args.samples // SLOW.get(target, 1)
        program = TLS_PROGRAM if target in TLS_TARGETS else PROGRAM
        run = subprocess.run([str(program), target, str(n)], capture_output=True, text=True, check=True)
        samples = [tuple(map(int, line.split())) for line in run.stdout.splitlines()]
        medians = []
        for c in (0, 1):
            times = sorted(t for k, t in samples if k == c)
            medians.append(times[len(times) // 2])
        t, where = analyse(samples)
        if target in LEAKY:
            verdict = "ok (leak found, as it must be)" if abs(t) >= THRESHOLD else "BLIND: the control's leak was not found"
        else:
            verdict = "ok" if abs(t) < THRESHOLD else "LEAK?"
        failed += not verdict.startswith("ok")
        print("%-14s %7d samples  median fixed %8d ns, random %8d ns  max |t| %6.2f (%s)  %s" % (
            target, len(samples), medians[0], medians[1], abs(t), where, verdict))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

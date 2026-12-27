#!/usr/bin/env python3
"""The interpreted tests in shards, for CI: one `ceesafec test --interp` would take some 40 hours of one core.

`ceesafec test --filter` takes one piece of a name, so a shard is a list of filters, run one after another, each with
--jobs. The slow families have shards of their own (SHARDS, balanced on the times of one interpreted run and of one CI
run); every other test is in the rest, whose filters are made from the names that `ceesafec
test --list` gives, so a new test is never left out, and dealt to the last two shards. A filter takes no test that
another filter takes: the shards run each test once.

    python3 -I tools/interp_shards.py count              the number of shards
    python3 -I tools/interp_shards.py show               each shard's filters
    python3 -I tools/interp_shards.py run K [--jobs N] [--timeout S]   shard K (1 to count)

Exit status 0 when every filter of the shard passes.
"""

import argparse
import re
import subprocess
import sys

# The slow families, with the minutes that CI's run of main at f86f388 (2026-12-11) gave each filter; a shard's
# total is some 37 to 46 minutes. A filter of the rest that takes minutes has a place here, for the rest is dealt by
# count, not by time.
SHARDS = [
    ["wycheproofRsaSignCases3"],                                   # 46 min: one test
    ["rsaBlinding", "wycheproofRsaSignCases2"],                    # 21 + 20
    ["input", "windowed", "dtls"],                                 # 19 + 18 + 2
    ["wycheproofP384Ecdh", "wycheproofRsaPkcs1Rsa8192Cases3", "wycheproofP384EcdsaP1363",  # 17 + 14 + 7
     "wycheproofP521EcdsaDer"],                                    # ~10, measured on a Mac, not yet in CI
    ["fuzzDtls", "fuzzQuic", "fuzzClient", "fuzzServer", "fuzzX509",  # 13
     "record", "wycheproofRsaPss", "wnaf5"],                       # 13 + 11 + 6
    ["wycheproofRsaPkcs1Rsa8192Cases1", "wycheproofRsaPkcs1Rsa8192Cases2",  # 10 + 10
     "wycheproofRsaPkcs1Rsa4096", "wycheproofP384EcdsaDer",        # 10 + 9
     "wycheproofP521EcdsaP1363"],                                  # ~6, measured on a Mac, not yet in CI
    ["wycheproofP256", "x25519", "wycheproofRsaSignCases1",        # 9 + 9 + 8
     "wycheproofRsaPkcs1Rsa3072", "wycheproofRsaPkcs1Rsa2048",    # 7 + 5
     "d25519", "rsaGenerat"],                                   # Ed25519 ~5, RSA key generation ~3.5 (ADR 0007)
    [],                                                            # half of the rest
    [],                                                            # the other half; the rest is some 64 min
]
REST_SHARDS = 2

# Tests run natively only (the native jobs run every test): each would take hours in the interpreter. A filter of the
# rest never takes them.
NATIVE_ONLY = [
    "xeddsaRustTranscript",  # whatsapp-rust's whole transcript: ~11,000 scalar multiplications, ~2 s each interpreted
]


def names():
    listed = subprocess.run(["ceesafec", "test", "--list"], check=True, capture_output=True, text=True).stdout
    return [line.strip() for line in listed.splitlines() if line.strip()]


def plan(all_names):
    """The shards' filters, the rest's dealt to the last REST_SHARDS; fails if two filters take one test."""
    taken = {n: "native only" for n in all_names if n in NATIVE_ONLY}
    for shard in SHARDS:
        for f in shard:
            for n in all_names:
                if f in n:
                    if n in taken:
                        sys.exit(f"{n} is taken by both {taken[n]!r} and {f!r}")
                    taken[n] = f
    rest = [n for n in all_names if n not in taken]
    rest_set = set(rest)
    rest_filters, done = [], set()
    for n in rest:
        if n in done:
            continue
        # The shortest leading piece of the name, at a word's boundary, that takes only tests of the rest that no
        # other filter of the rest has taken.
        words = re.findall(r"[a-z0-9]+|[A-Z][a-z0-9]*|[^a-zA-Z0-9]+", n)
        for i in range(1, len(words) + 1):
            f = "".join(words[:i])
            matched = {m for m in all_names if f in m}
            if matched <= rest_set and not matched & done:
                break
        else:
            sys.exit(f"no filter takes {n} alone")
        rest_filters.append(f)
        done |= matched
    shards = [list(s) for s in SHARDS]
    per = -(-len(rest_filters) // REST_SHARDS)
    for k in range(REST_SHARDS):
        shards[len(shards) - REST_SHARDS + k] += rest_filters[k * per:(k + 1) * per]
    return shards


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=["count", "show", "run"])
    parser.add_argument("shard", nargs="?", type=int)
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--timeout", type=int, default=5400)
    args = parser.parse_args()
    if args.command == "count":
        print(len(SHARDS))
        return 0
    shards = plan(names())
    if args.command == "show":
        for k, shard in enumerate(shards, 1):
            print(k, " ".join(shard))
        return 0
    if args.shard is None or not 1 <= args.shard <= len(shards):
        parser.error(f"run takes a shard from 1 to {len(shards)}")
    failed = []
    for f in shards[args.shard - 1]:
        print(f"== --filter {f}", flush=True)
        run = subprocess.run(["ceesafec", "test", "--interp", "--filter", f,
                              "--timeout", str(args.timeout), "--jobs", str(args.jobs)])
        if run.returncode != 0:
            failed.append(f)
    if failed:
        print("failed: " + " ".join(failed), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

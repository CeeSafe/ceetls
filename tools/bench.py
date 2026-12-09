#!/usr/bin/env python3
"""The TLS 1.3 benchmark: ceetls against OpenSSL, BoringSSL, rustls, GnuTLS and Go's crypto/tls (docs/benchmark.md).

Each implementation has a harness under tools/bench/ that runs a client and a server in one thread (Go: one
goroutine each, GOMAXPROCS=1), their records passed in memory, and times each side's calls on its own. The
scenarios: full handshakes with a P-256 and with an RSA-2048 certificate, resumptions, and 16 KiB writes with each
of TLS 1.3's three AEADs. Every handshake uses X25519, TLS_AES_128_GCM_SHA256 and the certificates in
tools/bench/certs, and the client checks the server's chain and name.

    python3 -I tools/bench.py build --openssl /opt/homebrew/opt/openssl@3 [--openssl ...] \\
        [--boringssl CHECKOUT] [--gnutls PREFIX] [--rustls] [--go]
    python3 -I tools/bench.py run [--seconds 2] [--rounds 5] [--json results.json] [--only NAME ...]

`build` writes the harnesses to tools/bench/out; `run` runs each (implementation, scenario) `rounds` times, the
implementations in turn within a round, and prints the medians as Markdown.
"""

import argparse
import json
import os
import pathlib
import statistics
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent
BENCH = ROOT / "bench"
OUT = BENCH / "out"
CERTS = BENCH / "certs"
SCENARIOS = ["handshake-ecdsa", "handshake-rsa", "resume", "bulk-aes128", "bulk-aes256", "bulk-chacha"]
# Go's crypto/tls chooses TLS 1.3's suite itself.
SKIP = {"bench_go": {"bulk-aes256", "bulk-chacha"}}


def sh(cmd, **kw):
    print("+ " + " ".join(str(c) for c in cmd), file=sys.stderr)
    subprocess.run(cmd, check=True, **kw)


def build(args):
    OUT.mkdir(exist_ok=True)
    sh(["ceesafec", "build"], cwd=BENCH / "ceetls")
    (OUT / "bench_ceetls").unlink(missing_ok=True)
    (OUT / "bench_ceetls").symlink_to(BENCH / "ceetls" / "out" / "bench_ceetls")
    for prefix in args.openssl:
        prefix = pathlib.Path(prefix)
        version = subprocess.run([prefix / "bin" / "openssl", "version"], capture_output=True, text=True,
                                 check=True).stdout.split()[1]
        sh(["cc", "-O2", "-o", OUT / f"bench_openssl-{version}", BENCH / "c" / "openssl.c", f"-I{prefix}/include",
            f"-L{prefix}/lib", "-lssl", "-lcrypto", f"-Wl,-rpath,{prefix}/lib"])
    if args.boringssl:
        b = pathlib.Path(args.boringssl)
        cxx = ["-lc++"] if sys.platform == "darwin" else ["-lstdc++", "-lpthread"]
        sh(["cc", "-O2", "-o", OUT / "bench_boringssl", BENCH / "c" / "openssl.c", f"-I{b}/include",
            b / "build" / "libssl.a", b / "build" / "libcrypto.a", *cxx])
    if args.gnutls:
        p = pathlib.Path(args.gnutls)
        sh(["cc", "-O2", "-o", OUT / "bench_gnutls", BENCH / "c" / "gnutls.c", f"-I{p}/include", f"-L{p}/lib",
            "-lgnutls", f"-Wl,-rpath,{p}/lib"])
    if args.rustls:
        for provider in ["aws-lc-rs", "ring"]:
            target = OUT / f"rustls-{provider}"
            sh(["cargo", "build", "--release", "--features", provider], cwd=BENCH / "rustls",
               env={**os.environ, "CARGO_TARGET_DIR": str(target)})
            (OUT / f"bench_rustls-{provider}").unlink(missing_ok=True)
            (OUT / f"bench_rustls-{provider}").symlink_to(target / "release" / "bench_rustls")
    if args.go:
        sh(["go", "build", "-o", OUT / "bench_go", "."], cwd=BENCH / "go")


def run(args):
    programs = sorted(p for p in OUT.glob("bench_*") if p.is_file() and os.access(p, os.X_OK))
    if args.only:
        programs = [p for p in programs if any(o in p.name for o in args.only)]
    if not programs:
        sys.exit("no harness in tools/bench/out: run `build` first")
    samples = {}  # (impl, scenario) -> list of (client per second, server per second)
    for r in range(args.rounds):
        for scenario in SCENARIOS:
            for program in programs:
                if scenario in SKIP.get(program.name, ()):
                    continue
                line = subprocess.run([program, CERTS, scenario, str(args.seconds)], capture_output=True,
                                      text=True, check=True).stdout
                d = json.loads(line)
                amount = d["bytes"] / 1e6 if d["bytes"] else d["count"]
                rate = (amount / (d["client_ns"] / 1e9), amount / (d["server_ns"] / 1e9))
                samples.setdefault((d["impl"], scenario), []).append(rate)
                print(f"round {r + 1}: {d['impl']} {scenario}: client {rate[0]:.0f}, server {rate[1]:.0f}",
                      file=sys.stderr)
    medians = {k: (statistics.median(c for c, _ in v), statistics.median(s for _, s in v))
               for k, v in samples.items()}
    if args.json:
        pathlib.Path(args.json).write_text(json.dumps(
            [{"impl": i, "scenario": s, "client": c, "server": v, "samples": samples[(i, s)]}
             for (i, s), (c, v) in medians.items()], indent=1) + "\n")
    impls = sorted({i for i, _ in medians}, key=lambda i: (i != "ceetls", i))
    print("Handshakes a second on one core (client / server):\n")
    print("| | full, P-256 | full, RSA-2048 | resumed |")
    print("|---|---|---|---|")
    for i in impls:
        cells = []
        for s in ["handshake-ecdsa", "handshake-rsa", "resume"]:
            c, v = medians.get((i, s), (None, None))
            cells.append("—" if c is None else f"{c:,.0f} / {v:,.0f}")
        print(f"| {i} | " + " | ".join(cells) + " |")
    print("\nMB a second on one core, 16 KiB writes (sending / receiving):\n")
    print("| | AES-128-GCM | AES-256-GCM | ChaCha20-Poly1305 |")
    print("|---|---|---|---|")
    for i in impls:
        cells = []
        for s in ["bulk-aes128", "bulk-aes256", "bulk-chacha"]:
            c, v = medians.get((i, s), (None, None))
            cells.append("—" if c is None else f"{c:,.0f} / {v:,.0f}")
        print(f"| {i} | " + " | ".join(cells) + " |")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    b = sub.add_parser("build")
    b.add_argument("--openssl", action="append", default=[], help="an OpenSSL prefix (bin/openssl, include, lib)")
    b.add_argument("--boringssl", help="a BoringSSL checkout built with CMake into build/")
    b.add_argument("--gnutls", help="a GnuTLS prefix")
    b.add_argument("--rustls", action="store_true", help="rustls, with aws-lc-rs and with ring (cargo)")
    b.add_argument("--go", action="store_true", help="Go's crypto/tls")
    r = sub.add_parser("run")
    r.add_argument("--seconds", type=int, default=2)
    r.add_argument("--rounds", type=int, default=5)
    r.add_argument("--json")
    r.add_argument("--only", nargs="*")
    args = parser.parse_args()
    build(args) if args.command == "build" else run(args)


if __name__ == "__main__":
    main()

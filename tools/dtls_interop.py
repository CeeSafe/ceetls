#!/usr/bin/env python3
"""ceetls's DTLS 1.2 against OpenSSL's, over UDP on loopback (ADR 0004 §3).

Each case runs tools/dtls_interop (ceetls) against `openssl s_server -dtls1_2` or `s_client -dtls1_2`, with
use_srtp and the RFC 5764 exporter on both sides, and passes when both report the same 60 bytes of SRTP keying
material and each saw the other's certificate. Some cases make ceetls lose every Nth datagram it sends, so that
both sides' retransmission runs: OpenSSL resends on its timer, ceetls when OpenSSL resends.

    tools/dtls_interop.py [--openssl PATH]

Needs OpenSSL 3 (Homebrew's on macOS) and `ceesafec build` in tools/dtls_interop (done here).
"""
import argparse
import pathlib
import re
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
TOOL = ROOT / "tools" / "dtls_interop" / "out" / "dtls_interop"
SRTP = ["-use_srtp", "SRTP_AES128_CM_SHA1_80", "-keymatexport", "EXTRACTOR-dtls_srtp", "-keymatexportlen", "60"]


def material(text):
    m = re.search(r"Keying material: ([0-9A-F]+)", text)
    return m.group(1).lower() if m else None


def ours(text):
    m = re.search(r"srtp=([0-9a-f]+)", text)
    p = re.search(r"peer=([0-9A-F:]+)", text)
    return (m.group(1) if m else None), (p.group(1) if p else None)


def fingerprint(openssl, cert):
    out = subprocess.run([openssl, "x509", "-in", cert, "-noout", "-fingerprint", "-sha256"], capture_output=True,
                         text=True, check=True).stdout
    return out.strip().split("=", 1)[1]


def client_case(openssl, work, port, listen, lose):
    """ceetls's client against s_server."""
    args = [openssl, "s_server", "-dtls1_2", "-accept", str(port), "-cert", str(work / "c.pem"), "-key",
            str(work / "k.pem"), "-Verify", "1", "-naccept", "1", *SRTP]
    if listen:
        args.insert(3, "-listen")
    server = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.PIPE,
                              text=True)
    time.sleep(0.5)
    run = subprocess.run([str(TOOL), "client", str(port), str(lose)], capture_output=True, text=True, timeout=60)
    time.sleep(0.5)
    server.kill()
    theirs = server.communicate()[0]
    srtp, peer = ours(run.stdout)
    ok = run.returncode == 0 and srtp is not None and srtp == material(theirs) and peer == fingerprint(
        openssl, work / "c.pem")
    return ok, run.stdout + theirs


def server_case(openssl, work, port, lose):
    """s_client against ceetls's server."""
    server = subprocess.Popen([str(TOOL), "server", str(port), str(lose)], stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True)
    time.sleep(0.5)
    run = subprocess.run([openssl, "s_client", "-dtls1_2", "-connect", f"127.0.0.1:{port}", "-cert",
                          str(work / "c.pem"), "-key", str(work / "k.pem"), *SRTP], stdin=subprocess.DEVNULL,
                         capture_output=True, text=True, timeout=60)
    try:
        text = server.communicate(timeout=40)[0]
    except subprocess.TimeoutExpired:
        server.kill()
        text = server.communicate()[0]
    srtp, peer = ours(text)
    ok = server.returncode == 0 and srtp is not None and srtp == material(run.stdout) and peer == fingerprint(
        openssl, work / "c.pem") and "closed" in text
    return ok, text + run.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    default = "/opt/homebrew/opt/openssl@3/bin/openssl" if sys.platform == "darwin" else "openssl"
    parser.add_argument("--openssl", default=default)
    options = parser.parse_args()
    subprocess.run(["ceesafec", "build"], cwd=ROOT / "tools" / "dtls_interop", check=True, capture_output=True)
    with tempfile.TemporaryDirectory() as directory:
        work = pathlib.Path(directory)
        subprocess.run([options.openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                        "-nodes", "-keyout", str(work / "k.pem"), "-out", str(work / "c.pem"), "-subj",
                        "/CN=openssl", "-days", "30"], check=True, capture_output=True)
        cases = []
        port = 47300
        for lose in [0, 2, 3, 4]:
            for listen in [True, False]:
                cases.append((f"ceetls client, s_server{' -listen' if listen else ''}, ceetls loses 1 in {lose}",
                              lambda p=port, l=listen, n=lose: client_case(options.openssl, work, p, l, n)))
                port += 1
            cases.append((f"s_client, ceetls server, ceetls loses 1 in {lose}",
                          lambda p=port, n=lose: server_case(options.openssl, work, p, n)))
            port += 1
        failed = 0
        for name, case in cases:
            ok, log = case()
            print(("pass  " if ok else "FAIL  ") + name.replace("loses 1 in 0", "loses nothing"), flush=True)
            if not ok:
                failed += 1
                print("    " + log.strip().replace("\n", "\n    "))
        print(f"dtls interop: {len(cases) - failed} of {len(cases)} passed")
        return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""QUIC interop for ceetls_quic (ADR 0004 §3): CeeSafe.Web's own interop checks, run against its example servers
built on ceetls instead of OpenSSL.

CeeSafe.Web's examples name web_tls and web_quic. A root manifest's [patch] (CeeSafe ADR 0174) replaces a package
of that name wherever the build reaches it, so this script makes copies of ceetls_web and ceetls_quic named web_tls
and web_quic (their sources' imports renamed to match, their tests left out), copies an example beside them with a
[patch] naming them, builds it, and runs the example's interop script from the CeeSafe.Web checkout on the result.
CeeSafe.Web itself is only read.

    python3 tools/quic_interop.py --web ~/dev/CeeSafe.Web h3 [--curl "$(brew --prefix curl)/bin/curl"]
    python3 tools/quic_interop.py probe [name ...]

`h3` is examples/h3 with tests/interop/curl_h3.py: curl's HTTP/3 (nghttp3 over ngtcp2 with OpenSSL, an
independent stack) against web_http3's server on ceetls_quic. The checkout should be at the revision ceetls_web and
ceetls_quic pin (ceb684c); another is reported and tried.

`probe` is the other direction: ceetls_quic's client (quic/examples/probe) against public HTTP/3 servers, each
another QUIC stack, verified with the system's roots: a full handshake and a ticket, then a resumption that offers
0-RTT when the ticket allows it. A server passes when both handshakes complete, the second resumes, and 0-RTT is
accepted wherever it was offered. A server behind anycast may send the second connection to a machine that cannot
open the ticket, which then makes a full handshake, as RFC 8446 §4.6.1 allows (a wrong binder would fail it instead):
so a server has three tries, and the tries it took are shown. It needs the network; the default servers are PUBLIC.
"""
import argparse, pathlib, re, shlex, shutil, socket, subprocess, sys, tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
PIN = "ceb684c"


def run(cmd, cwd=None):
    print("$", " ".join(shlex.quote(str(c)) for c in cmd), flush=True)
    return subprocess.run([str(c) for c in cmd], cwd=cwd).returncode


def copy(src, dst):
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns("out", "tests", "ceesafe.lock"))


def edit(path, pairs):
    text = path.read_text()
    for old, new in pairs:
        if old not in text:
            sys.exit(f"quic_interop: {path} has no {old!r}: the copy no longer matches this script")
        text = text.replace(old, new)
    path.write_text(text)


def renamed(work):
    """web_tls and web_quic in `work`: ceetls_web and ceetls_quic under those names."""
    tls, quic = work / "web_tls", work / "web_quic"
    copy(ROOT / "web", tls)
    copy(ROOT / "quic", quic)
    edit(tls / "ceesafe.toml", [('name = "ceetls_web"', 'name = "web_tls"'),
                                ('ceetls = { path = ".." }', f'ceetls = {{ path = "{ROOT}" }}')])
    manifest = quic / "ceesafe.toml"
    edit(manifest, [('name = "ceetls_quic"', 'name = "web_quic"'),
                    ('ceetls = { path = ".." }', f'ceetls = {{ path = "{ROOT}" }}'),
                    ('ceetls_web = { path = "../web" }', f'web_tls = {{ path = "{tls}" }}')])
    manifest.write_text(re.sub(r'(?m)^tests = .*\n', "", manifest.read_text()))
    for source in (quic / "src").glob("*.cee"):
        text = source.read_text()
        text = text.replace("import ceetls_web;", "import web_tls;").replace("ceetls_web.", "web_tls.")
        source.write_text(text)
    return tls, quic


def example(web, work, name, tls, quic):
    """examples/`name` in `work`, its packages CeeSafe.Web's, but web_tls and web_quic patched to the copies."""
    root = work / name
    copy(web / "examples" / name, root)
    manifest = root / "ceesafe.toml"
    text = manifest.read_text().replace('path = "../../packages/', f'path = "{web}/packages/')
    text += ("\n[patch]\n"
             f'web_tls = {{ path = "{tls}" }}\n'
             f'web_quic = {{ path = "{quic}" }}\n'
             # The copies name these by git at the pin; the checkout's own are the same packages.
             f'web_core = {{ path = "{web}/packages/web_core" }}\n'
             f'web_transport = {{ path = "{web}/packages/web_transport" }}\n')
    manifest.write_text(text)
    return root


# Public HTTP/3 servers, each a different QUIC stack: quiche, Google's, nginx's, LiteSpeed's, mvfst.
PUBLIC = ["cloudflare-quic.com", "www.google.com", "quic.nginx.org", "www.litespeedtech.com", "www.facebook.com"]


def probe(names):
    """quic/examples/probe against each of `names`: 0 if every one passes."""
    root = ROOT / "quic" / "examples" / "probe"
    if run(["ceesafec", "build"], cwd=root) != 0:
        return 1
    passed = 0
    for name in names:
        try:
            address = socket.getaddrinfo(name, 443, socket.AF_INET, socket.SOCK_DGRAM)[0][4][0]
        except OSError as e:
            print(f"FAIL {name}: {e}")
            continue
        for attempt in range(1, 4):
            try:
                r = subprocess.run([root / "out" / "probe", name, address], capture_output=True, text=True,
                                   timeout=60)
                out = r.stdout
            except subprocess.TimeoutExpired:
                out = "probe: failed: no answer in 60 s"
            facts = dict(line[len("probe: "):].rsplit(" ", 1) for line in out.splitlines()
                         if line.startswith("probe: ") and line.count(" ") >= 2 and "failed" not in line)
            ok = ("probe: ok" in out and facts.get("handshake") == "yes" and facts.get("ticket") == "yes"
                  and facts.get("resumed") == "yes" and facts.get("0-rtt accepted") == facts.get("0-rtt offered"))
            if ok:
                break
        passed += ok
        summary = ", ".join(f"{k} {v}" for k, v in facts.items()) or out.strip()
        print(("ok  " if ok else "FAIL") + f" {name} ({address}), try {attempt}: {summary}")
    print(f"{passed} of {len(names)} servers passed")
    return 0 if passed == len(names) else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--web", help="for h3: a CeeSafe.Web checkout (read only)")
    ap.add_argument("--curl", default="curl", help="for h3: the command that runs a curl with HTTP/3")
    ap.add_argument("--work", help="where to build (default: a new temporary directory, kept)")
    ap.add_argument("check", choices=["h3", "probe"])
    ap.add_argument("names", nargs="*", help="for probe: the servers (default: a list of public ones)")
    args = ap.parse_args()
    if args.check == "probe":
        return probe(args.names or PUBLIC)
    if not args.web:
        ap.error("h3 needs --web")
    web = pathlib.Path(args.web).expanduser().resolve()
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=web, capture_output=True, text=True).stdout.strip()
    if not head.startswith(PIN):
        print(f"quic_interop: CeeSafe.Web is at {head[:9]}, not {PIN}: trying it anyway", flush=True)
    work = pathlib.Path(args.work or tempfile.mkdtemp(prefix="ceetls-quic-interop-")).resolve()
    work.mkdir(parents=True, exist_ok=True)
    for d in ("web_tls", "web_quic", args.check):
        shutil.rmtree(work / d, ignore_errors=True)
    tls, quic = renamed(work)
    root = example(web, work, args.check, tls, quic)
    if run(["ceesafec", "fetch"], cwd=root) != 0 or run(["ceesafec", "build"], cwd=root) != 0:
        return 1
    script = web / "tests" / "interop" / "curl_h3.py"
    return run([sys.executable, script, "--curl", args.curl, root / "out" / args.check])


if __name__ == "__main__":
    sys.exit(main())

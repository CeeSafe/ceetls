#!/usr/bin/env python3
"""QUIC interop for ceetls_quic (ADR 0004 §3): CeeSafe.Web's own interop checks, run against its example servers
built on ceetls instead of OpenSSL.

CeeSafe.Web's examples name web_tls and web_quic. A root manifest's [patch] (CeeSafe ADR 0174) replaces a package
of that name wherever the build reaches it, so this script makes copies of ceetls_web and ceetls_quic named web_tls
and web_quic (their sources' imports renamed to match, their tests left out), copies an example beside them with a
[patch] naming them, builds it, and runs the example's interop script from the CeeSafe.Web checkout on the result.
CeeSafe.Web itself is only read.

    python3 tools/quic_interop.py --web ~/dev/CeeSafe.Web h3 [--curl "$(brew --prefix curl)/bin/curl"]
    python3 tools/quic_interop.py --web ~/dev/CeeSafe.Web hq --client .../examples/.libs/osslhqclient
    python3 tools/quic_interop.py --web ~/dev/CeeSafe.Web ngtcp2-h3 --client .../examples/.libs/osslclient
    python3 tools/quic_interop.py ngtcp2-servers --examples .../ngtcp2-1.26.0/examples/.libs
    python3 tools/quic_interop.py --web ~/dev/CeeSafe.Web endpoint [--image ceetls-endpoint:latest]
    python3 tools/quic_interop.py probe [name ...]

`h3` is examples/h3 with tests/interop/curl_h3.py: curl's HTTP/3 (nghttp3 over ngtcp2 with OpenSSL, an
independent stack) against web_http3's server on ceetls_quic. The checkout should be at the revision ceetls_web and
ceetls_quic pin (ceb684c); another is reported and tried.

`hq` and `ngtcp2-h3` are ngtcp2's own example client, an independent QUIC and TLS stack (ngtcp2 1.26.0 with its
OpenSSL backend, OpenSSL 3.5 or later), against CeeSafe.Web's examples/hq and examples/h3 on ceetls_quic, through
CeeSafe.Web's tests/interop/quic.py and h3.py. The hq-interop client is built by hand (upstream wires that codec only
for wolfSSL): CeeSafe.Web's docs/milestones/M10.md has the commands.

`ngtcp2-servers` is the other direction against ngtcp2: ceetls_quic's client (quic/examples/probe) against ngtcp2's
example servers `osslserver` (h3) and `osslhqserver` (hq-interop, built as the client is), each with and without
Retry (`-V`), trusting the test CA: a full handshake and a ticket, then a resumption with 0-RTT accepted.

`endpoint` builds CeeSafe.Web's quic-interop-runner server (tests/interop/endpoint, Web ADR 0014 amendment 7) on
ceetls_quic, and, with --image on a Linux host with Docker, its image: CeeSafe.Web's Dockerfile on the runner's
endpoint base, without the OpenSSL that web_quic needs. The runner itself is run by hand (docs/quic-interop-runner.md).

`probe` is the other direction against the public: ceetls_quic's client (quic/examples/probe) against public HTTP/3 servers, each
another QUIC stack, verified with the system's roots: a full handshake and a ticket, then a resumption that offers
0-RTT when the ticket allows it. A server passes when both handshakes complete, the second resumes, and 0-RTT is
accepted wherever it was offered. A server behind anycast may send the second connection to a machine that cannot
open the ticket, which then makes a full handshake, as RFC 8446 §4.6.1 allows (a wrong binder would fail it instead):
so a server has three tries, and the tries it took are shown. It needs the network; the default servers are PUBLIC.
"""
import argparse, pathlib, re, shlex, shutil, socket, subprocess, sys, tempfile, time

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


def example(web, work, name, tls, quic, source=None):
    """examples/`name` (or `source`, a directory of the checkout) in `work`, its packages CeeSafe.Web's, but web_tls
    and web_quic patched to the copies."""
    root = work / name
    copy(web / (source or f"examples/{name}"), root)
    manifest = root / "ceesafe.toml"
    text = re.sub(r'path = "(\.\./)+packages/', f'path = "{web}/packages/', manifest.read_text())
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


def image(web, root, tag):
    """The runner's image of the endpoint built in `root`, tagged `tag`: CeeSafe.Web's Dockerfile, no OpenSSL."""
    docker = web / "tests" / "interop" / "endpoint" / "docker"
    context = pathlib.Path(tempfile.mkdtemp(prefix="ceetls-endpoint-image-"))
    try:
        shutil.copy(docker / "run_endpoint.sh", context)
        shutil.copy(root / "out" / "endpoint", context / "endpoint")
        (context / "lib").mkdir()  # the Dockerfile copies web_quic's OpenSSL from here: ceetls_quic has none
        (context / "lib" / "README").write_text("ceetls_quic links no OpenSSL.\n")
        dockerfile = (docker / "Dockerfile").read_text()
        (context / "Dockerfile").write_text("# ceetls: CeeSafe.Web's endpoint image, on ceetls_quic.\n" + dockerfile)
        return run(["docker", "build", "-q", "-t", tag, context])
    finally:
        shutil.rmtree(context)


def ngtcp2_servers(examples):
    """quic/examples/probe against ngtcp2's servers in `examples`: 0 if every case passes."""
    root = ROOT / "quic" / "examples" / "probe"
    if run(["ceesafec", "build"], cwd=root) != 0:
        return 1
    certs = ROOT / "web" / "tests" / "certs"
    cases = [("osslserver", "h3", []), ("osslserver", "h3", ["-V"]),
             ("osslhqserver", "hq", []), ("osslhqserver", "hq", ["-V"])]
    passed = 0
    for i, (binary, alpn, extra) in enumerate(cases):
        port = 14500 + i
        server = subprocess.Popen([examples / binary, "-q", *extra, "127.0.0.1", str(port), certs / "server.key",
                                   certs / "server.pem"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            time.sleep(0.5)
            try:
                out = subprocess.run([root / "out" / "probe", "localhost", "127.0.0.1", str(port), certs / "ca.pem",
                                      alpn], capture_output=True, text=True, timeout=60).stdout
            except subprocess.TimeoutExpired:
                out = "probe: failed: no answer in 60 s"
        finally:
            server.kill()
            server.wait()
        facts = dict(line[len("probe: "):].rsplit(" ", 1) for line in out.splitlines()
                     if line.startswith("probe: ") and line.count(" ") >= 2 and "failed" not in line)
        want = {"handshake": "yes", "alpn": "h3" if alpn == "h3" else "hq-interop",
                "retried": "yes" if extra else "no", "ticket": "yes", "0-rtt offered": "yes", "resumed": "yes",
                "0-rtt accepted": "yes"}
        ok = "probe: ok" in out and all(facts.get(k) == v for k, v in want.items())
        passed += ok
        summary = ", ".join(f"{k} {v}" for k, v in facts.items()) or out.strip()
        print(("ok  " if ok else "FAIL") + f" {binary} {' '.join(extra) or '(no Retry)'}: {summary}")
    print(f"{passed} of {len(cases)} cases passed")
    return 0 if passed == len(cases) else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--web", help="for h3: a CeeSafe.Web checkout (read only)")
    ap.add_argument("--curl", default="curl", help="for h3: the command that runs a curl with HTTP/3")
    ap.add_argument("--client", help="for hq and ngtcp2-h3: ngtcp2's osslhqclient or osslclient")
    ap.add_argument("--examples", help="for ngtcp2-servers: the directory of osslserver and osslhqserver")
    ap.add_argument("--image", help="for endpoint: also build this Docker image of it")
    ap.add_argument("--work", help="where to build (default: a new temporary directory, kept)")
    ap.add_argument("check", choices=["h3", "hq", "ngtcp2-h3", "ngtcp2-servers", "endpoint", "probe"])
    ap.add_argument("names", nargs="*", help="for probe: the servers (default: a list of public ones)")
    args = ap.parse_args()
    if args.check == "probe":
        return probe(args.names or PUBLIC)
    if args.check == "ngtcp2-servers":
        if not args.examples:
            ap.error("ngtcp2-servers needs --examples")
        return ngtcp2_servers(pathlib.Path(args.examples).expanduser().resolve())
    if not args.web:
        ap.error(f"{args.check} needs --web")
    if args.check in ("hq", "ngtcp2-h3") and not args.client:
        ap.error(f"{args.check} needs --client")
    web = pathlib.Path(args.web).expanduser().resolve()
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=web, capture_output=True, text=True).stdout.strip()
    if not head.startswith(PIN):
        print(f"quic_interop: CeeSafe.Web is at {head[:9]}, not {PIN}: trying it anyway", flush=True)
    work = pathlib.Path(args.work or tempfile.mkdtemp(prefix="ceetls-quic-interop-")).resolve()
    work.mkdir(parents=True, exist_ok=True)
    name = {"hq": "hq", "endpoint": "endpoint"}.get(args.check, "h3")
    for d in ("web_tls", "web_quic", name):
        shutil.rmtree(work / d, ignore_errors=True)
    tls, quic = renamed(work)
    source = "tests/interop/endpoint" if name == "endpoint" else None
    root = example(web, work, name, tls, quic, source)
    if run(["ceesafec", "fetch"], cwd=root) != 0 or run(["ceesafec", "build"], cwd=root) != 0:
        return 1
    if name == "endpoint":
        return image(web, root, args.image) if args.image else 0
    if args.check == "h3":
        script = web / "tests" / "interop" / "curl_h3.py"
        return run([sys.executable, script, "--curl", args.curl, root / "out" / name])
    script = web / "tests" / "interop" / ("quic.py" if name == "hq" else "h3.py")
    return run([sys.executable, script, "--client", pathlib.Path(args.client).expanduser().resolve(), root / "out" / name])


if __name__ == "__main__":
    sys.exit(main())

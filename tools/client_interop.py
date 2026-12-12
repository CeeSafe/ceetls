#!/usr/bin/env python3
"""ceetls's client against OpenSSL's s_server (ADR 0003 §3): every suite on every group, a HelloRetryRequest,
compatibility mode, resumption, ALPN, and an RSA-PSS, a P-256 and a P-384 certificate, then the chains the client
must refuse; then TLS 1.2 (§2.8) the same way, and the servers it refuses. The certificates are made here with OpenSSL. The client is tools/client_interop/, a sans-I/O loop
over its standard input and output; this script owns the sockets and passes the bytes (see its main.cee).

    python3 tools/client_interop.py     # needs OpenSSL 3; on macOS, Homebrew's openssl@3
"""

import os
import pathlib
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
TOOL = ROOT / "tools" / "client_interop"
OPENSSL = os.environ.get("OPENSSL", "/opt/homebrew/opt/openssl@3/bin/openssl")
if not pathlib.Path(OPENSSL).exists():
    OPENSSL = "openssl"
PORT = int(os.environ.get("PORT", "8543"))
SUITES = ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"]


def openssl(*args, cwd):
    subprocess.run([OPENSSL, *args], cwd=cwd, check=True, capture_output=True)


def make_certificates(work):
    """A P-256 CA; leaves for localhost with RSA-2048, P-256 and P-384 keys; one from another CA. (The expired one
    is web_tls's, from tests/vectors/x509: OpenSSL 3.0 cannot date a certificate in the past.)"""
    ext = work / "leaf.ext"
    ext.write_text("subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\n"
                   "keyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n")
    for ca in ("ca", "other"):
        openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "30",
                "-subj", "/CN=ceetls interop %s" % ca, "-keyout", "%s.key" % ca, "-out", "%s.pem" % ca, cwd=work)
    keys = {"rsa": ["-newkey", "rsa:2048"], "p256": ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"],
            "p384": ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384"]}
    for name, key in keys.items():
        openssl("req", *key, "-nodes", "-subj", "/CN=localhost", "-keyout", name + ".key", "-out", name + ".csr",
                cwd=work)
        openssl("x509", "-req", "-in", name + ".csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-days", "30",
                "-extfile", "leaf.ext", "-out", name + ".pem", cwd=work)
    openssl("x509", "-req", "-in", "p256.csr", "-CA", "other.pem", "-CAkey", "other.key", "-days", "30",
            "-extfile", "leaf.ext", "-out", "stranger.pem", cwd=work)
    # Client certificates (clientAuth): P-256, and RSA-2048 (signed with RSA-PSS, ADR 0003 §2.4).
    (work / "client.ext").write_text("basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\n"
                                     "extendedKeyUsage=clientAuth\n")
    for name, key in (("client", keys["p256"]), ("clientrsa", keys["rsa"])):
        openssl("req", *key, "-nodes", "-subj", "/CN=ceetls interop client", "-keyout", name + ".key",
                "-out", name + ".csr", cwd=work)
        openssl("x509", "-req", "-in", name + ".csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-days", "30",
                "-extfile", "client.ext", "-out", name + ".pem", cwd=work)


class Server:
    def __init__(self, work, cert, key, *extra, version="-tls1_3"):
        self.process = subprocess.Popen(
            [OPENSSL, "s_server", "-accept", str(PORT), "-cert", cert, "-key", key, version, "-www", *extra],
            cwd=work, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", PORT), timeout=1).close()
                return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("s_server did not start")

    def stop(self):
        self.process.kill()
        self.process.wait()


def read_exactly(stream, n):
    data = b""
    while len(data) < n:
        chunk = stream.read(n - len(data))
        if not chunk:
            return None
        data += chunk
    return data


def run_client(ca, host="localhost", suites="", groups="", alpn="", connections=1, certificate="", key="",
               address=None, ems=""):
    """Runs the client: its exit status and the lines it reported."""
    process = subprocess.Popen([str(TOOL / "out" / "client_interop"), ca, host, suites, groups, alpn,
                                str(connections), certificate, key, ems], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE)
    sock = None
    pump = None
    closing = threading.Event()
    # CLIENT_INTEROP_DUMP=<directory>: each connection's bytes, sent and received, for debugging.
    dump = os.environ.get("CLIENT_INTEROP_DUMP")
    count = 0

    def logged(name, data):
        if dump:
            with open(os.path.join(dump, f"{count}-{name}.bin"), "ab") as f:
                f.write(data)

    def from_server(s, closed):
        # The server's bytes, then the end of the stream, unless the client closed the connection first: its
        # reader must not see this connection's end during the next one.
        while True:
            try:
                data = s.recv(65536)
            except OSError:
                data = b""
            if closed.is_set():
                return
            logged("in", data)
            try:
                process.stdin.write(struct.pack(">I", len(data)) + data)
                process.stdin.flush()
            except (BrokenPipeError, ValueError):
                return
            if not data:
                return

    while True:
        header = read_exactly(process.stdout, 5)
        if header is None:
            break
        kind, length = header[0], struct.unpack(">I", header[1:])[0]
        data = read_exactly(process.stdout, length) if length else b""
        if kind == 1:
            count += 1
            sock = socket.create_connection(address or ("127.0.0.1", PORT), timeout=20)
            closing = threading.Event()
            pump = threading.Thread(target=from_server, args=(sock, closing), daemon=True)
            pump.start()
        elif kind == 2:
            logged("out", data)
            try:
                sock.sendall(data)
            except OSError:
                pass
        elif kind == 3:
            closing.set()
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            pump.join(5)
            sock.close()
            try:
                # The tool may have closed and stopped, on a failure.
                process.stdin.write(struct.pack(">I", 0xffffffff))
                process.stdin.flush()
            except (BrokenPipeError, ValueError):
                pass
    status = process.wait()
    return status, process.stderr.read().decode().splitlines()


def main():
    subprocess.run(["ceesafec", "build"], cwd=TOOL, check=True, capture_output=True)
    failures = []

    def expect(name, ok):
        print(("ok    " if ok else "FAIL  ") + name)
        if not ok:
            failures.append(name)

    with tempfile.TemporaryDirectory() as tmp:
        work = pathlib.Path(tmp)
        make_certificates(work)
        vectors = ROOT / "tests" / "vectors" / "x509"
        (work / "expired.pem").write_text((vectors / "web-expired.pem").read_text())
        (work / "expired.key").write_text((vectors / "web-expired.key").read_text())
        # The client trusts the CA made here and web_tls's, which issued the expired certificate.
        ca = (work / "ca.pem").read_text() + (vectors / "web-ca.pem").read_text()

        for key in ("rsa", "p256", "p384"):
            server = Server(work, key + ".pem", key + ".key")
            try:
                for suite in SUITES:
                    for group in ("x25519", "secp256r1", "secp384r1"):
                        status, lines = run_client(ca, suites=suite, groups=group)
                        expect("%s certificate, %s on %s" % (key, suite, group),
                               status == 0 and lines == ["connected %s resumed=0 alpn= received=yes" % suite])
                status, lines = run_client(ca, host="127.0.0.1")
                expect("%s certificate, by IP address" % key, status == 0 and len(lines) == 1)
                status, lines = run_client(ca, connections=2)
                expect("%s certificate, resumption" % key,
                       status == 0 and len(lines) == 2 and "resumed=1" in lines[1])
                status, lines = run_client(ca, host="example.com")
                expect("%s certificate, the wrong name refused" % key, status != 0)
            finally:
                server.stop()

        # A HelloRetryRequest: the server takes only P-384, the client's shares are x25519 and P-256.
        server = Server(work, "p256.pem", "p256.key", "-groups", "P-384")
        try:
            status, lines = run_client(ca)
            expect("a HelloRetryRequest for secp384r1", status == 0 and len(lines) == 1)
        finally:
            server.stop()

        server = Server(work, "p256.pem", "p256.key", "-alpn", "http/1.1")
        try:
            status, lines = run_client(ca, alpn="h2,http/1.1")
            expect("ALPN", status == 0 and len(lines) == 1 and "alpn=http/1.1" in lines[0])
        finally:
            server.stop()

        # Client certificates: s_server requires one from the CA (-Verify), and fails without it.
        server = Server(work, "p256.pem", "p256.key", "-Verify", "1", "-verify_return_error", "-CAfile", "ca.pem")
        try:
            status, lines = run_client(ca, certificate=(work / "client.pem").read_text(),
                                       key=(work / "client.key").read_text())
            expect("a client certificate", status == 0 and len(lines) == 1 and "certificate=sent" in lines[0])
            status, lines = run_client(ca, certificate=(work / "clientrsa.pem").read_text(),
                                       key=(work / "clientrsa.key").read_text())
            expect("an RSA client certificate", status == 0 and len(lines) == 1 and "certificate=sent" in lines[0])
            status, lines = run_client(ca, certificate=(work / "client.pem").read_text(),
                                       key=(work / "client.key").read_text(), connections=2)
            expect("a client certificate, then resumption",
                   status == 0 and len(lines) == 2 and "resumed=1" in lines[1])
            status, lines = run_client(ca)
            expect("no client certificate refused", status != 0)
        finally:
            server.stop()

        # TLS 1.2: every suite on every group for each certificate (signed with RSA-PSS or ECDSA), resumption with
        # a ticket, ALPN; then the servers refused: no extended master secret, a ServerKeyExchange signed with SHA-1
        # only, the wrong name.
        for key in ("rsa", "p256", "p384"):
            server = Server(work, key + ".pem", key + ".key", version="-tls1_2")
            try:
                for suite in SUITES:
                    for group in ("x25519", "secp256r1", "secp384r1"):
                        status, lines = run_client(ca, suites=suite, groups=group)
                        expect("TLS 1.2, %s certificate, %s on %s" % (key, suite, group),
                               status == 0 and lines == ["connected %s resumed=0 alpn= received=yes version=1.2" % suite])
                status, lines = run_client(ca, connections=2)
                expect("TLS 1.2, %s certificate, resumption" % key,
                       status == 0 and len(lines) == 2 and "resumed=1" in lines[1] and "version=1.2" in lines[1])
                status, lines = run_client(ca, host="example.com")
                expect("TLS 1.2, %s certificate, the wrong name refused" % key, status != 0)
            finally:
                server.stop()
        server = Server(work, "p256.pem", "p256.key", "-alpn", "http/1.1", version="-tls1_2")
        try:
            status, lines = run_client(ca, alpn="h2,http/1.1")
            expect("TLS 1.2, ALPN", status == 0 and len(lines) == 1 and "alpn=http/1.1" in lines[0])
        finally:
            server.stop()
        server = Server(work, "rsa.pem", "rsa.key", "-sigalgs", "RSA+SHA256", version="-tls1_2")
        try:
            status, lines = run_client(ca)
            expect("TLS 1.2, RSA PKCS#1 v1.5", status == 0 and len(lines) == 1 and "version=1.2" in lines[0])
        finally:
            server.stop()
        server = Server(work, "p256.pem", "p256.key", "-Verify", "1", "-verify_return_error", "-CAfile", "ca.pem",
                        version="-tls1_2")
        try:
            for client in ("client", "clientrsa"):
                status, lines = run_client(ca, certificate=(work / (client + ".pem")).read_text(),
                                           key=(work / (client + ".key")).read_text())
                expect("TLS 1.2, a %s certificate" % client,
                       status == 0 and len(lines) == 1 and "certificate=sent" in lines[0] and "version=1.2" in lines[0])
            status, lines = run_client(ca)
            expect("TLS 1.2, no client certificate refused", status != 0)
        finally:
            server.stop()
        refusals = [(["-sigalgs", "ECDSA+SHA1", "-cipher", "DEFAULT:@SECLEVEL=0"], "a SHA-1 signature")]
        # s_server has -no_ems from OpenSSL 3.1 on; Ubuntu 24.04's 3.0 does not (tools/interop.sh says the same).
        options = subprocess.run([OPENSSL, "s_server", "-help"], capture_output=True, text=True)
        if "-no_ems" in options.stdout + options.stderr:
            refusals.insert(0, (["-no_ems"], "no extended master secret"))
            # With the requirement off, the same server is taken with RFC 5246's master secret: data both ways, and
            # the session is not resumed (RFC 7627 §5.3).
            server = Server(work, "p256.pem", "p256.key", "-no_ems", version="-tls1_2")
            try:
                status, lines = run_client(ca, connections=2, ems="optional")
                expect("TLS 1.2, no extended master secret taken when optional",
                       status == 0 and len(lines) == 2 and all("version=1.2" in l and "received=yes" in l
                                                               and "resumed=0" in l for l in lines))
            finally:
                server.stop()
        else:
            print("skipped: TLS 1.2, no extended master secret refused (this OpenSSL has no -no_ems)")
        for extra, name in refusals:
            server = Server(work, "p256.pem", "p256.key", *extra, version="-tls1_2")
            try:
                status, lines = run_client(ca)
                expect("TLS 1.2, %s refused" % name, status != 0)
            finally:
                server.stop()

        for cert, key, name in (("stranger", "p256", "an unknown issuer"), ("expired", "expired",
                                                                             "an expired certificate")):
            server = Server(work, cert + ".pem", key + ".key")
            try:
                status, lines = run_client(ca)
                expect(name + " refused", status != 0)
            finally:
                server.stop()

    print("client interop: %s" % ("all passed" if not failures else "%d failed" % len(failures)))
    return 1 if failures else 0


def real(hosts):
    """By hand, not in CI (ADR 0003 §3): the client against real servers on port 443, trusting the system's roots,
    on each suite, then resuming."""
    subprocess.run(["ceesafec", "build"], cwd=TOOL, check=True, capture_output=True)
    failures = 0
    for host in hosts:
        for suites in SUITES + [""]:
            status, lines = run_client("system", host, suites, "", "http/1.1", 2 if not suites else 1,
                                       address=(host, 443))
            print(host, suites or "(every suite, resumed)", "ok" if status == 0 else "FAIL", "; ".join(lines))
            failures += status != 0
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(real(sys.argv[2:]) if sys.argv[1:2] == ["--real"] else main())

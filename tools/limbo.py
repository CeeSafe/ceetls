#!/usr/bin/env python3
"""Runs x509-limbo (https://github.com/C2SP/x509-limbo) against ceetls's chain checker (ADR 0003 §3).

limbo.json is fetched at the commit below into tools/limbo/out/ (it is 42 MB, so not committed). The cases within
ADR 0003 §2.3's scope are converted to the line format of tools/limbo/src/main.cee, run, and compared with
limbo's expectation. A case whose result differs must be listed, with the reason, in tools/limbo_known.txt; the
exit status is 1 if any other case differs, or if a listed case no longer does.

    python3 tools/limbo.py            # build the runner, fetch if needed, run, compare
    python3 tools/limbo.py --show ID  # one case's description and ceetls's answer
"""

import argparse
import datetime
import json
import pathlib
import re
import subprocess
import sys
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
RUNNER = ROOT / "tools" / "limbo"
CACHE = RUNNER / "out" / "limbo.json"
KNOWN = ROOT / "tools" / "limbo_known.txt"
COMMIT = "b12423782a88abead01141fa6582254e3eb49e74"
URL = "https://raw.githubusercontent.com/C2SP/x509-limbo/%s/limbo.json" % COMMIT

# Features outside ADR 0003 §2.3: revocation (§4.3), algorithms ceetls does not have, directoryName constraints
# and policies, which it does not check, a maximum depth other than its own, and the checks limbo marks pedantic.
SKIPPED_FEATURES = {
    "has-crl", "has-mldsa", "name-constraint-dn", "has-policy-constraints", "max-chain-depth",
    "pedantic-public-suffix-wildcard", "pedantic-rfc5280", "pedantic-serial-number", "pedantic-webpki-eku",
    "pedantic-webpki-subscriber-key", "rfc5280-incompatible-with-webpki",
}


def der_hex(pem):
    import base64
    body = re.sub(r"-----[^-]+-----", "", pem)
    return base64.b64decode("".join(body.split())).hex()


def in_scope(t):
    if set(t.get("features") or []) & SKIPPED_FEATURES:
        return False
    name = t.get("expected_peer_name")
    if name and name["kind"] not in ("DNS", "IP"):
        return False
    if t.get("expected_peer_names") or t.get("signature_algorithms"):
        return False
    # A required keyUsage or extendedKeyUsage other than what ceetls checks for the purpose.
    if (t.get("key_usage") or []) not in ([], ["digitalSignature"]):
        return False
    purpose = "serverAuth" if t["validation_kind"] == "SERVER" else "clientAuth"
    if (t.get("extended_key_usage") or []) not in ([], [purpose]):
        return False
    return True


def cases(data):
    out = []
    for t in data["testcases"]:
        if not in_scope(t):
            continue
        when = t.get("validation_time")
        seconds = int(datetime.datetime.fromisoformat(when).timestamp()) if when else 1800000000
        name = t.get("expected_peer_name")
        lines = ["case " + t["id"], "purpose " + ("server" if t["validation_kind"] == "SERVER" else "client"),
                 "time %d" % seconds, "host " + (name["value"] if name else "")]
        lines += ["trusted " + der_hex(p) for p in t["trusted_certs"]]
        lines += ["untrusted " + der_hex(p) for p in t["untrusted_intermediates"]]
        lines += ["peer " + der_hex(t["peer_certificate"]), "end"]
        out.append((t, "\n".join(lines) + "\n"))
    return out


def known():
    """The listed cases: id -> reason."""
    listed = {}
    for line in KNOWN.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            ident, _, why = line.partition(" ")
            listed[ident] = why.strip()
    return listed


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--show", help="one case's description and ceetls's answer")
    args = parser.parse_args()
    if not CACHE.exists():
        CACHE.parent.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(URL) as r:
            CACHE.write_bytes(r.read())
    data = json.loads(CACHE.read_text())
    subprocess.run(["ceesafec", "build"], cwd=RUNNER, check=True, capture_output=True)
    selected = cases(data)
    if args.show:
        selected = [c for c in selected if c[0]["id"] == args.show]
        if not selected:
            sys.exit("no such case in scope")
        print(selected[0][0]["description"])
    run = subprocess.run([str(RUNNER / "out" / "limbo")], input="".join(text for _, text in selected),
                         capture_output=True, text=True, check=True)
    answers = {}
    for line in run.stdout.splitlines():
        ident, _, rest = line.partition(" ")
        answers[ident] = rest
    if args.show:
        print(answers.get(args.show))
        return 0
    listed = known()
    unexpected, fixed = [], []
    passed = 0
    for t, _ in selected:
        got = answers.get(t["id"], "missing")
        want = "pass" if t["expected_result"] == "SUCCESS" else "fail"
        agrees = got.split(" ")[0] == want
        passed += agrees
        if not agrees and t["id"] not in listed:
            unexpected.append("%s: expected %s, got %s" % (t["id"], want, got))
        if agrees and t["id"] in listed:
            fixed.append(t["id"])
    total = len(data["testcases"])
    print("x509-limbo %s: %d cases, %d in scope; %d agree, %d differ (%d listed in %s)" % (
        COMMIT[:12], total, len(selected), passed, len(selected) - passed, len(listed), KNOWN.name))
    for u in unexpected:
        print("UNEXPECTED " + u)
    for f in fixed:
        print("NOW AGREES (remove from the list) " + f)
    return 1 if unexpected or fixed else 0


if __name__ == "__main__":
    sys.exit(main())

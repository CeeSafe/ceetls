"""ADR 0004 amendment 1: ceetls_http3 (http3/) is CeeSafe.Web's web_http3 on ceetls_quic. Its sources and tests are
web_http3's, at the CeeSafe.Web revision http3/ceesafe.lock records, but for one line: `import ceetls_quic;` where
web_http3 has `import web_quic;`. This checks that, file for file, and says what differs.

    python3 -I tools/http3_sync.py [--web PATH]     # PATH: a CeeSafe.Web checkout that has the revision

Without --web it clones CeeSafe.Web into a temporary directory. With --update it writes web_http3's files into http3/
instead (moving to a new revision: change the manifest's revs, `ceesafec fetch`, then --update, then test).
"""

import argparse
import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
HTTP3 = ROOT / "http3"
UPSTREAM = "https://github.com/CeeSafe/CeeSafe.Web.git"


def revision():
    """The CeeSafe.Web commit http3's lock pins (web_core's, which web_http shares)."""
    lock = (HTTP3 / "ceesafe.lock").read_text()
    commits = set(re.findall(r'source = "git\+https://github\.com/CeeSafe/CeeSafe\.Web\.git"\s*\ncommit = "([0-9a-f]{40})"',
                             lock))
    if len(commits) != 1:
        sys.exit(f"http3_sync: http3/ceesafe.lock pins {len(commits)} CeeSafe.Web commits, not one")
    return commits.pop()


def upstream_files(web, rev):
    """web_http3's .cee files under src/ and tests/ at `rev`, as {relative path: text}."""
    names = subprocess.run(["git", "-C", str(web), "ls-tree", "-r", "--name-only", rev, "packages/web_http3"],
                           check=True, capture_output=True, text=True).stdout.split()
    files = {}
    for name in names:
        rel = name.removeprefix("packages/web_http3/")
        if rel.endswith(".cee") and rel.split("/")[0] in ("src", "tests"):
            files[rel] = subprocess.run(["git", "-C", str(web), "show", f"{rev}:{name}"],
                                        check=True, capture_output=True, text=True).stdout
    return files


def ported(text):
    """What the file is in ceetls_http3: web_quic's import, and only it, becomes ceetls_quic's."""
    return re.sub(r"^import web_quic;$", "import ceetls_quic;", text, flags=re.M)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--web", help="a CeeSafe.Web checkout (default: a fresh clone)")
    parser.add_argument("--update", action="store_true", help="write web_http3's files into http3/")
    args = parser.parse_args()
    rev = revision()
    with tempfile.TemporaryDirectory() as tmp:
        web = pathlib.Path(args.web) if args.web else pathlib.Path(tmp) / "web"
        if not args.web:
            subprocess.run(["git", "clone", "--quiet", "--filter=blob:none", "--no-checkout", UPSTREAM, str(web)],
                           check=True)
        files = upstream_files(web, rev)
    if not files:
        sys.exit(f"http3_sync: no web_http3 sources at {rev[:12]}")
    ours = {str(p.relative_to(HTTP3)): p for p in sorted(HTTP3.glob("src/**/*.cee")) + sorted(HTTP3.glob("tests/**/*.cee"))}
    if args.update:
        for rel in ours.keys() - files.keys():
            ours[rel].unlink()
        for rel, text in files.items():
            path = HTTP3 / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(ported(text))
        print(f"http3_sync: wrote {len(files)} files from web_http3 at {rev[:12]}")
        return 0
    problems = []
    for rel in sorted(files.keys() - ours.keys()):
        problems.append(f"{rel}: in web_http3, not in http3/")
    for rel in sorted(ours.keys() - files.keys()):
        problems.append(f"{rel}: in http3/, not in web_http3")
    for rel in sorted(files.keys() & ours.keys()):
        if ours[rel].read_text() != ported(files[rel]):
            problems.append(f"{rel}: differs from web_http3's with the import changed")
    for p in problems:
        print(f"http3_sync: {p}")
    print(f"http3_sync: {len(files)} files against web_http3 at {rev[:12]}: {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

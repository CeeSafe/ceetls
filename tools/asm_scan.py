#!/usr/bin/env python3
"""ADR 0001 §4's assembly scan: the branches and selects in the code a C compiler makes of ceetls's functions.

It emits the package's C (`ceesafec build --emit c`), makes the named functions external so that `-O2` keeps them,
compiles to assembly with each compiler given, at the flags `ceesafec build` uses (tooling.md §4: `-std=c11
-ffp-contract=off -fno-math-errno -O2`), and lists every conditional branch, select and call in each function.
A reader then checks that each one depends on a length, a counter or an index bound, never on a secret.

    python3 tools/asm_scan.py [--cc clang] [--cc gcc-14] [function ...]

Functions are named by their C names (`ceeF_polyBlock`, `ceeM_8Poly1305_finish`); without any, the defaults below.
The exit status is 0; the scan reports, it does not judge.
"""

import argparse
import pathlib
import re
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent

DEFAULT = [
    "ceeF_carryOut",
    "ceeF_polyBlock",
    "ceeM_8Poly1305_update",
    "ceeM_8Poly1305_finish",
    "ceeF_chachaBlock",
    "ceeF_chachaXor",
    "ceeF_aeadTag",
    "ceeM_12ConstantTime_equal",
]

# Conditional branches, selects and calls: arm64 and x86-64.
INTERESTING = re.compile(
    r"\s+(b\.\w+|cbn?z|tbn?z|csel|csinc|csinv|csneg|csetm?|cinc|cinv|cneg|ccmp|ccmn|bl|"
    r"j(?!mp\b)\w+|cmov\w+|set\w+|call\w*)\b")


def functions_of(asm, name):
    lines = asm.split("\n")
    label = re.compile(r"^_?%s:" % re.escape(name))
    start = next((k for k, l in enumerate(lines) if label.match(l)), None)
    if start is None:
        return None
    end = start + 1
    while end < len(lines) and ".cfi_endproc" not in lines[end] and not re.match(r"^\s*\.size\s", lines[end]):
        end += 1
    return lines[start:end]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--cc", action="append", help="a C compiler (repeatable); default: clang")
    parser.add_argument("functions", nargs="*")
    args = parser.parse_args()
    compilers = args.cc or ["clang"]
    names = args.functions or DEFAULT

    with tempfile.TemporaryDirectory() as tmp:
        out = pathlib.Path(tmp)
        subprocess.run(["ceesafec", "build", "--emit", "c", "-o", str(out / "c")], cwd=ROOT, check=True)
        source = (out / "c" / "main.c").read_text()
        for name in names:
            source = re.sub(r"static (?:CEE_UNUSED |CEE_POLLED_INLINE |inline )*(\w+ \*?%s\()" % re.escape(name),
                            r"\1", source)
        (out / "c" / "scan.c").write_text(source)
        for cc in compilers:
            asm_path = out / ("scan-%s.s" % pathlib.Path(cc).name)
            subprocess.run([cc, "-std=c11", "-ffp-contract=off", "-fno-math-errno", "-O2", "-w", "-I", str(out / "c"),
                            "-S", "-o", str(asm_path), str(out / "c" / "scan.c")], check=True)
            asm = asm_path.read_text()
            print("== %s" % cc)
            for name in names:
                body = functions_of(asm, name)
                if body is None:
                    print("%s: not found (inlined everywhere, or renamed)" % name)
                    continue
                hits = [l.strip() for l in body if INTERESTING.match(l)]
                print("%s: %d lines, %d branches, selects and calls" % (name, len(body), len(hits)))
                for h in hits:
                    print("    " + h)


if __name__ == "__main__":
    main()

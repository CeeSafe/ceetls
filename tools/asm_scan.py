#!/usr/bin/env python3
"""ADR 0001 §4's assembly scan: the branches and selects in the code a C compiler makes of ceetls's functions.

It emits the package's C (`ceesafec build --emit c`), makes the named functions external so that `-O2` keeps them,
compiles to assembly with each compiler given, at the flags `ceesafec build` uses (tooling.md §4: `-std=c11
-ffp-contract=off -fno-math-errno -O2`), and lists every conditional branch, select and call in each function.
A reader then checks that each conditional branch depends on a length, a counter, an index bound or a public
constant, never on a secret. Selects (csel, cmov) are listed apart: they do not branch.

    python3 tools/asm_scan.py [--cc clang] [--cc gcc-14] [--branch-free] [function ...]

Functions are named by their C names (`ceeF_polyBlock`, `ceeM_8Poly1305_finish`); without any, the defaults below.
The scan reports; a reader judges. With --branch-free it also judges the functions of BRANCH_FREE, the arithmetic on
secrets that has no length, loop or check of its own: the exit status is 1 if any of them has a conditional branch
on any compiler given, or was not found. CI runs it so.
"""

import argparse
import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent

DEFAULT = [
    # The carries and masks of CeeSafe ADRs 0332 and 0324: one add-with-carry, and a barrier on each mask.
    "ceeF_bitMask",
    "ceeF_zeroMask",
    "ceeF_polyBlock",
    "ceeM_8Poly1305_update",
    "ceeM_8Poly1305_finish",
    "ceeF_chachaBlock",
    "ceeF_chachaXor",
    # Four blocks at a time (ADR 0005 §2.2, step 7): their loops' counters only.
    "ceeF_chachaBlocks4",
    "ceeF_xorBytes",
    "ceeM_12ConstantTime_equal",
    "ceeF_feMul",
    "ceeF_feSwap",
    "ceeF_feToBytes",
    "ceeF_x25519Ladder",
    "ceeF_mac",
    "ceeF_adc",
    "ceeF_sbb",
    "ceeF_reduceOnce",
    "ceeF_montMul",
    "ceeF_modAdd",
    "ceeF_modSub",
    "ceeF_pointAdd",
    "ceeF_pointDouble",
    "ceeF_scalarMul",
    # k·G by the comb over the generated table, and its mixed addition (ADR 0005 §2.2, step 4).
    "ceeF_baseMul",
    "ceeF_pointAddAffine",
    "ceeF_toAffine",
    "ceeF_ecdsaSign",
    # P-384 (ADR 0003 §2.4): the same arithmetic on six limbs.
    "ceeF_reduceOnce6",
    "ceeF_montMul6",
    "ceeF_modAdd6",
    "ceeF_modSub6",
    "ceeF_lessMask6",
    "ceeF_p384Add",
    # P-384's comb and mixed addition (ADR 0005 §2.2, step 4).
    "ceeF_p384BaseMul",
    "ceeF_p384AddAffine",
    "ceeF_p384Double",
    "ceeF_p384ScalarMul",
    "ceeF_p384ToAffine",
    "ceeF_p384EcdsaSign",
    # RSA signing (ADR 0003 §2.4): Montgomery arithmetic modulo the primes and n, whose loops run over the limb
    # counts (public), and the private operation.
    "ceeF_ctReduceOnce",
    "ceeF_ctMultiply",
    "ceeM_9CtModulus_mul",
    "ceeM_9CtModulus_reduceWide",
    "ceeM_9CtModulus_power",
    "ceeM_9CtModulus_square",
    "ceeM_9CtModulus_mulInto",
    "ceeM_9CtModulus_squareInto",
    # lib/std's Montgomery (CeeSafe ADR 0340), which mulInto, squareInto and RsaPublicKey.montMul call: its own code,
    # whose loops run over the limb count, and the checks of the lengths and m0 (public). The runtime's MULX/ADX and
    # column kernels are not in main.c; CeeSafe's tools/montgomery_check.py and ADR 0340 cover them.
    "ceeM_10Montgomery_multiply",
    "ceeM_10Montgomery_square",
    "ceeF_montgomeryMultiply",
    "ceeF_montgomeryCheck",
    "ceeM_13RsaPrivateKey_half",
    "ceeM_13RsaPrivateKey_privateOperation",
    # The CRT recombination (ADR 0005 §2.2, step 2). The blinding pair's freshBlinding and takeBlinding are inlined
    # into privateOperation; their own branches test the pair's use count, the lock and the randomness's result.
    "ceeM_13RsaPrivateKey_combine",
    # ADR 0002 §3.4: the record's open, whose padding search must select, not branch, on the plaintext's bytes; the
    # search is lastNonZero (ADR 0005 §2.2, step 1), whose branches are its loops' bounds over the record's length.
    "ceeM_16RecordProtection_open",
    "ceeF_lastNonZero",
    # Variable time on purpose (ADR 0005 §2.1): ECDSA verification, whose every input is public, branches on the
    # NAF digits of its scalars. Listed so that a reader sees it; it must never be given a secret.
    "ceeF_ecdsaVerifyPublic",
    "ceeF_p384EcdsaVerifyPublic",
    "ceeF_wnaf5Public",
    # P-384's 6-limb steps: no branch with clang; with GCC on x86-64, only their loops' counters (against 6, or 48
    # bytes).
    "ceeF_select6",
    "ceeF_lessMask6",
    "ceeF_equal6",
    "ceeF_reduceOnce6",
    "ceeF_modAdd6",
    "ceeF_modSub6",
]

# Conditional branches (arm64, x86-64): what ADR 0001 §4 rules out on secrets.
BRANCH = re.compile(r"\s+(b\.\w+|cbn?z|tbn?z|j(?!mp\b)\w+)\b")
# Conditional selects and sets: constant-time on both (Arm lists CSEL among its data-independent-timing
# instructions; x86's CMOV does not branch), so reported apart, for the record.
SELECT = re.compile(r"\s+(csel|csinc|csinv|csneg|csetm?|cinc|cinv|cneg|ccmp|ccmn|cmov\w+|set\w+)\b")
# A stack protector's canary: x86-64 Linux's %fs:40, and the guard symbol elsewhere.
STACK_GUARD = re.compile(r"%fs:(40|0x28)\b|stack_chk_guard")
CALL = re.compile(r"\s+(bl|call\w*)\b")


# The functions that must have no conditional branch at all, on any compiler: their only inputs are secrets and
# constants, so any branch would be on a secret. The others branch on lengths, loop counters and public checks,
# which a reader tells apart.
BRANCH_FREE = [
    # The carries are `carryingAdd` and `borrowingSub` (CeeSafe ADR 0332), inlined into adc, sbb and mac; each mask
    # made from a carry goes through `Secret.barrier` (ADR 0324), here and in P-384 and RSA.
    "ceeF_bitMask",
    "ceeF_zeroMask",
    "ceeF_polyBlock",
    "ceeF_feMul",
    "ceeF_feSwap",
    # X25519's squaring, its product by a24, and their shared carry (ADR 0005 §2.2, step 7).
    "ceeF_feSquare",
    "ceeF_feMulA24",
    "ceeF_feCarry",
    "ceeF_productParts",
    "ceeF_feToBytes",
    "ceeF_mac",
    "ceeF_adc",
    "ceeF_sbb",
    # P-256's field multiplication written out (ADR 0006 §2.2, step 2).
    "ceeF_fpMontMul",
    # P-384's field multiplication written out (ADR 0006 §2.2, step 2).
    "ceeF_p384FpMontMul",
    "ceeF_reduceOnce",
    "ceeF_modAdd",
    "ceeF_modSub",
    # P-256's and P-384's masks and selects on secret coordinates and scalars. P-384's 6-limb select, equality, mask
    # and field steps are not here: GCC on x86-64 keeps their 6-step loops, whose only branches are on the counter
    # (DEFAULT lists them, for a reader).
    "ceeF_select4",
    "ceeF_isZero4",
    "ceeF_lessMask",
    "ceeF_isZero6",
    # The record's content type, found behind its padding in constant time (ADR 0005 §2.2, step 1).
    "ceeF_nonZeroMask",
]


def functions_of(asm, name):
    lines = asm.split("\n")
    label = re.compile(r"^_?%s:" % re.escape(name))
    start = next((k for k, l in enumerate(lines) if label.match(l)), None)
    if start is None:
        return None
    end = start + 1
    # The end: clang's .cfi_endproc, ELF's .size, GCC's LFE label on Mach-O (it writes its own unwind tables), or
    # failing those, the next function's label (Mach-O's symbols start with '_'; ELF has .size).
    while end < len(lines) and ".cfi_endproc" not in lines[end] and not re.match(r"^\s*\.size\s", lines[end]) \
            and not re.match(r"^L?LFE\d+:", lines[end]) and not re.match(r"^_[A-Za-z]\w*:", lines[end]):
        end += 1
    return lines[start:end]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--cc", action="append", help="a C compiler (repeatable); default: clang")
    parser.add_argument("--branch-free", action="store_true",
                        help="fail if a function of BRANCH_FREE has a conditional branch")
    parser.add_argument("functions", nargs="*")
    args = parser.parse_args()
    failures = []
    compilers = args.cc or ["clang"]
    names = args.functions or DEFAULT
    if args.branch_free:
        names = names + [n for n in BRANCH_FREE if n not in names]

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
                    if args.branch_free and name in BRANCH_FREE:
                        failures.append("%s on %s: not found" % (name, cc))
                    continue
                # Each branch with the instructions before it, so a reader sees what it tests. A stack
                # protector's check (the canary compared before the return) is public, and kept apart: the guard
                # is loaded up to eight lines before the branch (arm64 clang puts the frame's reload between).
                branches, guards = [], []
                for k, l in enumerate(body):
                    if BRANCH.match(l):
                        before = [b.strip() for b in body[max(0, k - 8):k] if b.strip() and not b.strip().startswith(".")]
                        entry = (l.strip(), before[-3:])
                        (guards if any(STACK_GUARD.search(b) for b in before) else branches).append(entry)
                selects = [l.strip() for l in body if SELECT.match(l)]
                calls = sorted(set(l.strip() for l in body if CALL.match(l)))
                print("%s: %d lines, %d conditional branches, %d stack-guard checks, %d selects, %d callees" % (
                    name, len(body), len(branches), len(guards), len(selects), len(calls)))
                if args.branch_free and name in BRANCH_FREE and branches:
                    failures.append("%s on %s: %d conditional branches" % (name, cc, len(branches)))
                for h, before in branches:
                    print("    branch  %-24s after: %s" % (h, " | ".join(before)))
                for h in selects:
                    print("    select  " + h)
                for h in calls:
                    print("    call    " + h)
    if args.branch_free:
        if failures:
            print("\nBRANCH-FREE FUNCTIONS THAT BRANCH:")
            for f in failures:
                print("    " + f)
            return 1
        print("\nbranch-free: %d functions, no conditional branch on %s" % (len(BRANCH_FREE), ", ".join(compilers)))
    return 0


if __name__ == "__main__":
    sys.exit(main())

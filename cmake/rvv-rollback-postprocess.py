#!/usr/bin/env python3
"""Make rvv-rollback output assemblable and safe for RVV 0.7.1 toolchains.

The rollback script translates two things that need help:

* It leaves the v1.0 tail/mask policy operands (``,ta,ma``) in place, while the 0.7.1 assembler
  has no such syntax.
* Whole-register moves (``vmv1r.v``) have no 0.7.1 counterpart, so the script expands them into a
  ``csrr vl`` / ``csrr vtype`` / ``vsetvli`` / ``vmv.v.v`` / ``vsetvl`` sequence that parks ``t0``
  and ``t1`` at ``0(sp)`` and ``8(sp)``. In a leaf function with its own stack frame that silently
  overwrites the caller's spills, so the pair is wrapped in a real 16-byte stack adjustment.

Usage: rvv-rollback-postprocess.py <input.s> <output.s>
"""

import re
import sys

POLICY = re.compile(r",\s*(ta|tu|ma|mu)\b")

SAVE = re.compile(r"^\s*sd\s+t0,\s*0\(sp\)\s*$")
SAVE2 = re.compile(r"^\s*sd\s+t1,\s*8\(sp\)\s*$")
RESTORE = re.compile(r"^\s*ld\s+t1,\s*8\(sp\)\s*$")


def main(argv):
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    with open(argv[1], "r", encoding="utf-8") as handle:
        lines = handle.readlines()

    output = []
    pending_save = False
    for line in lines:
        if SAVE.match(line):
            pending_save = True
            output.append("\taddi\tsp, sp, -16\t# rvv-rollback frame\n")
            output.append(line)
            continue
        if pending_save and SAVE2.match(line):
            output.append(line)
            pending_save = False
            continue
        if RESTORE.match(line):
            output.append(line)
            output.append("\taddi\tsp, sp, 16\t# rvv-rollback frame\n")
            continue
        output.append(POLICY.sub("", line))

    with open(argv[2], "w", encoding="utf-8") as handle:
        handle.writelines(output)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

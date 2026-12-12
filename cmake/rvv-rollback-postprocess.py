#!/usr/bin/env python3
"""Remove leftover RVV 1.0 policies from vsetvli in an external rollback's output.

The in-tree translator owns its stack frames. Never infer frame boundaries from
individual sd/ld instructions: they may be unrelated compiler-generated spills.
"""

import re
import sys

POLICY = re.compile(r"(\s*(?:[.\w$]+:\s*)?vsetvli\s+[^#;]+?),\s*t[au]\s*,\s*m[au]\s*$")
LEGACY = re.compile(r"\s*#\s*Replacing Line:.*\b(?:vsetivli|v(?:l|s|mv)[1248]r\w*\.v)\b")


def postprocess(line, number):
    # The upstream expansion writes to the current frame, and can even omit
    # the vector operation. Adjusting sp afterwards cannot repair a lost load,
    # nor a base register already overwritten by one of the CSR temporaries.
    if LEGACY.match(line):
        raise ValueError(f"line {number}: unsafe legacy rollback expansion; use the vendored translator")
    code, sep, comment = line.rstrip("\r\n").partition("#")
    match = POLICY.fullmatch(code)
    if not match:
        return line
    return match[1] + (" " + sep + comment if sep else "") + "\n"


def main(argv):
    if len(argv) != 3:
        print("Usage: rvv-rollback-postprocess.py <input.s> <output.s>", file=sys.stderr)
        return 2
    try:
        with open(argv[1], encoding="utf-8") as handle:
            output = [postprocess(line, i) for i, line in enumerate(handle, 1)]
        with open(argv[2], "w", encoding="utf-8") as handle:
            handle.writelines(output)
    except (OSError, ValueError) as error:
        print(f"rvv-rollback-postprocess: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

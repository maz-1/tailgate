#!/usr/bin/env python3
"""Translate compiler-generated RVV 1.0 kernels for the RV64 C906 (RVV 0.7.1, VLEN=128)."""

__author__ = "Joseph Lee - EPCC (j.lee@epcc.ed.ac.uk)"
__version__ = "0.1.3"
__license__ = "MIT"

import argparse
import re
import sys
from pathlib import Path


# Match complete mnemonics, never substrings of labels, operands or comments.
RENAMES = {
    "vfncvt.xu.f.w": "vfncvt.xu.f.v", "vfncvt.x.f.w": "vfncvt.x.f.v",
    "vfncvt.f.xu.w": "vfncvt.f.xu.v", "vfncvt.f.x.w": "vfncvt.f.x.v",
    "vfncvt.f.f.w": "vfncvt.f.f.v", "vfredusum.vs": "vfredsum.vs",
    "vfwredusum.vs": "vfwredsum.vs", "vmandn.mm": "vmandnot.mm",
    "vmorn.mm": "vmornot.mm", "vmmv.m": "vmcpy.m", "vcpop.m": "vmpopc.m",
    "vpopc.m": "vmpopc.m", "vfirst.m": "vmfirst.m",
}
for stem in ("vnclip", "vnclipu", "vnsra", "vnsrl"):
    for suffix in "vxi":
        RENAMES[f"{stem}.w{suffix}"] = f"{stem}.v{suffix}"

# Integer operations used by the kernels which retain their assembler spelling.
UNCHANGED = re.compile(
    r"v(?:add|sub|rsub|and|or|xor|sll|srl|sra|mul|mulh|mulhu|mulhsu|divu?|remu?|"
    r"minu?|maxu?|macc|nmsac|madd|nmsub|wmulu?|wmulsu|wmaccu?|wmaccsu|wmaccus|"
    r"waddu?|wsubu?|mv|merge|slideup|slidedown|slide1up|slide1down|rgather|"
    r"mseq|msne|msltu?|msleu?|msgtu?|mand|mnand|mor|mnor|mxor|mxnor|mnot|mclr|mset|"
    r"redsum|redminu?|redmaxu?|redand|redor|redxor|id|iota|neg|not)\.[a-z]+(?:\.[a-z]+)?"
)
WHOLE = re.compile(r"(vl|vs|vmv)([1248])r(?:e(8|16|32|64))?\.v")
MEMORY = re.compile(r"(vl|vs|vls|vss)e(8|16|32|64)\.v")
WIDTH = {8: "b", 16: "h", 32: "w", 64: "e"}
REGISTER = r"(?:x(?:[12]?[0-9]|3[01])|zero|ra|sp|gp|tp|fp|t[0-6]|a[0-7]|s(?:[0-9]|1[01]))"
LABEL = re.compile(r"\s*(?:[.\w$]+:)\s*")
ARCH = re.compile(r'(\s*\.attribute\s+(?:arch|5)\s*,\s*")([^"\n]+)(".*)')


def vector_group(reg, count):
    if not re.fullmatch(r"v(?:[12]?[0-9]|3[01])", reg) or int(reg[1:]) % count:
        raise ValueError(f"invalid or unaligned m{count} group: {reg!r}")
    return int(reg[1:])


def memory_base(operand):
    match = re.fullmatch(rf"0?\(({REGISTER})\)", operand)
    if not match:
        raise ValueError(f"expected a zero-offset register address, got {operand!r}")
    return match[1]


def vector_mask(ops, count):
    if len(ops) == count:
        return ""
    if len(ops) == count + 1 and ops[-1] == "v0.t":
        return ", v0.t"
    raise ValueError(f"expected {count} operands and optional v0.t")


def whole_register(match, ops):
    """Use VLMAX to transfer exactly N complete registers, restoring both CSRs."""
    kind, count, bits = match.groups()
    if len(ops) != 2 or (bits and kind != "vl"):
        raise ValueError("invalid whole-register instruction (no mask allowed)")
    dest, source = ops
    vector_group(dest, int(count))
    # Save to a new, aligned frame, not into the caller's frame. A spill can
    # itself be relative to sp or either of the two CSR scratch registers.
    base = None
    if kind == "vmv":
        vector_group(source, int(count))
        opcode = "vmv.v.v"
        sew = 32
    else:
        base = memory_base(source)
        # Byte loads/stores for untyped spills need no extra alignment.
        sew = int(bits or 8)
        opcode = kind + WIDTH[sew] + ".v"
    vl, vtype = [t for t, x in (("t0", "x5"), ("t1", "x6"), ("t2", "x7"))
                 if base not in (t, x)][:2]
    stack = base in ("sp", "x2")
    size = 32 if stack else 16
    body = [f"addi sp, sp, -{size}", f"sd {vl}, 0(sp)", f"sd {vtype}, 8(sp)"]
    if stack:
        body += ["sd t2, 16(sp)", "addi t2, sp, 32"]
        source = "(t2)"
    body += [f"csrr {vl}, vl", f"csrr {vtype}, vtype", f"vsetvli x0, x0, e{sew}, m{count}",
             f"{opcode} {dest}, {source}", f"vsetvl x0, {vl}, {vtype}"]
    if stack:
        body.append("ld t2, 16(sp)")
    return body + [f"ld {vl}, 0(sp)", f"ld {vtype}, 8(sp)", f"addi sp, sp, {size}"]


def extend(opcode, ops, shape):
    mask = vector_mask(ops, 2)
    if not shape:
        raise ValueError("extension needs an explicit vsetvli in the same basic block")
    sew, lmul = shape
    # RVV 1.0 describes the destination; a 0.7 widening add describes the
    # source. Halving *both* fields preserves VL capacity and mask spacing.
    if sew < 16:
        raise ValueError("extension requires source SEW >= 8")
    vd, vs = ops[:2]
    dest = vector_group(vd, lmul)
    source = vector_group(vs, max(1, lmul // 2))
    if dest <= source < dest + lmul or (mask and dest == 0):
        raise ValueError("overlapping widening register groups or mask")
    signed = opcode == "vsext.vf2"
    if lmul == 1:
        # There is no mf2 in the draft. A widening add at m1 would destroy
        # vd+1. Spill only the active narrow input (at most VLEN/16 = 8
        # bytes), restore the original configuration, then use a draft
        # sign/zero-extending load, which also uses the original mask layout.
        width = WIDTH[sew // 2]
        load = f"vl{width}{'' if signed else 'u'}.v"
        return ["addi sp, sp, -16", "sd t0, 8(sp)", "csrr t0, vl",
                f"vsetvli x0, t0, e{sew // 2}, m1", f"vs{width}.v {vs}, (sp)",
                f"vsetvli x0, t0, e{sew}, m1", f"{load} {vd}, (sp){mask}",
                "sd zero, 0(sp)", "ld t0, 8(sp)", "addi sp, sp, 16"]
    add = "vwadd.vx" if signed else "vwaddu.vx"
    return ["addi sp, sp, -16", "sd t0, 0(sp)", "csrr t0, vl",
            f"vsetvli x0, t0, e{sew // 2}, m{lmul // 2}", f"{add} {vd}, {vs}, x0{mask}",
            f"vsetvli x0, t0, e{sew}, m{lmul}", "ld t0, 0(sp)", "addi sp, sp, 16"]


def configure(ops, args):
    if len(ops) not in (4, 6) or (len(ops) == 6 and
            (ops[4] not in ("ta", "tu") or ops[5] not in ("ma", "mu"))):
        raise ValueError("invalid vector configuration or policies")
    rd, rs, sew, lmul = ops[:4]
    if not all(re.fullmatch(REGISTER, r) for r in (rd, rs)):
        raise ValueError("invalid vsetvli register")
    if sew not in ("e8", "e16", "e32", "e64") or lmul not in ("m1", "m2", "m4", "m8"):
        raise ValueError("unsupported SEW or fractional/invalid LMUL")
    # Draft instructions may zero the tail. A live partial tail cannot be
    # preserved by deleting a tu policy. A proven full VL has no such tail.
    if len(ops) == 6 and ops[4] == "tu" and (rs not in ("zero", "x0") or rd in ("zero", "x0")):
        raise ValueError("tail-undisturbed requires a proven full VL")
    args.shape = (int(sew[1:]), int(lmul[1:]))
    # LowerVsetivli supplies policy-free x0 forms for a proven full VL. RVV
    # 1.0's original zero,zero form instead means keep the previous VL.
    if len(ops) == 6 and rd in ("zero", "x0") and rs in ("zero", "x0"):
        return ["addi sp, sp, -16", "sd t0, 0(sp)", "csrr t0, vl",
                f"vsetvli x0, t0, {sew}, {lmul}", "ld t0, 0(sp)", "addi sp, sp, 16"]
    return ["vsetvli " + ", ".join(ops[:4])]


def translate(opcode, operands, args):
    ops = [op.strip() for op in operands.split(",")]
    shape = getattr(args, "shape", None)
    if opcode in ("call", "tail", "jal", "jalr", "ret", "jr"):
        args.shape = None
    if opcode == "csrr" and len(ops) == 2 and ops[1] in ("vlenb", "0xc22"):
        # vlenb is independent of the current VL, SEW and LMUL.
        return [f"li {ops[0]}, 16"]
    if not opcode.startswith("v"):
        return None
    if not all(ops):
        raise ValueError("empty operand")
    if opcode == "vsetvli":
        return configure(ops, args)
    if opcode in ("vsext.vf2", "vzext.vf2"):
        return extend(opcode, ops, shape)
    whole = WHOLE.fullmatch(opcode)
    if whole:
        return whole_register(whole, ops)
    memory = MEMORY.fullmatch(opcode)
    if memory:
        kind, bits = memory.groups()
        vector_mask(ops, 3 if len(kind) == 3 else 2)
        memory_base(ops[1])
        if shape and shape[0] != int(bits):
            raise ValueError("memory EEW differs from current SEW")
        return [f"{kind}{WIDTH[int(bits)]}.v {operands}"]
    if opcode in RENAMES:
        return [f"{RENAMES[opcode]} {operands}"]
    if UNCHANGED.fullmatch(opcode):
        return None
    # In particular: fractional LMUL, arbitrary vsetvl/vsetivli, segmented or
    # indexed accesses (index EEW is not data SEW), and multi-stage extensions.
    raise ValueError("unsupported RVV instruction")


def replace_instruction(line, linenum, args):
    """Translate a line, keeping comments, labels and non-code text intact."""
    raw = line.rstrip("\r\n")
    attr = ARCH.fullmatch(raw)
    if attr:
        extensions = attr[2].split("_")
        if args.base_isa_version < 2.0:
            extensions = [e for e in extensions if e not in ("zicsr2p0", "zifencei2p0")]
        if "v1p0" in extensions:
            extensions = [e for e in extensions if not re.fullmatch(r"v1p0|zve\d+[xfd]1p0|zvl\d+b1p0", e)]
            extensions.append("v0p7")
        return attr[1] + "_".join(extensions) + attr[3] + "\n"
    code, mark, comment = raw.partition("#")
    prefix = ""
    while (label := LABEL.match(code)):
        prefix += label[0]
        code = code[label.end():]
        args.shape = None
    fields = code.split(None, 1)
    if not fields or fields[0].startswith("."):
        return line
    opcode = fields[0]
    try:
        if ";" in code:
            raise ValueError("multiple statements on one line")
        body = translate(opcode, fields[1].strip() if len(fields) > 1 else "", args)
    except ValueError as err:
        raise ValueError(f"line {linenum}: {code.strip()}: {err}") from err
    if body is None:
        return line
    suffix = f" {mark}{comment}" if mark else ""
    result = prefix + "\t" + "\n\t".join(body) + suffix + "\n"
    if args.verbose:
        print(f"line {linenum}: {raw}\n{result}", end="")
    return result


def main(args):
    source = Path(args.filename)
    target = Path(args.outfile) if args.outfile else source.with_name(source.stem + "-rvv0p7.s")
    if source.resolve() == target.resolve():
        raise ValueError("input and output paths must differ")
    with source.open(encoding="utf-8") as handle:
        output = "".join(replace_instruction(line, i, args) for i, line in enumerate(handle, 1))
    target.write_text(output, encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("filename")
    parser.add_argument("-o", "--outfile")
    parser.add_argument("-v", "--verbose", action="count", default=0)
    parser.add_argument("--version", action="version", version="%(prog)s " + __version__)
    parser.add_argument("-b", "--base_isa_version", default=1.0, type=float)
    try:
        main(parser.parse_args())
    except (OSError, ValueError) as error:
        sys.exit(f"rvv-rollback: {error}")

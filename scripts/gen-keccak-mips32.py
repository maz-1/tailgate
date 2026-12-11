#!/usr/bin/env python3
"""Emit the MIPS32r2 Keccak-f1600 permutation used for ML-KEM-768.

libsodium's portable Keccak unrolls all 24 rounds through macros (~56 KiB of code on
mipsel), which overflows the MT7621 32 KiB L1 instruction cache and costs ~2.3 k cycles
per round.  This generator emits a compact single-round loop instead: the state stays in
memory, theta's C/D vectors go to a small stack frame, and rho+pi+chi are fused per
output row so no 200-byte B buffer is needed.

Usage: scripts/gen-keccak-mips32.py > src/core/crypto/impl/Keccak1600Mips32r2.S
"""

import re

RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]

# Rotation offsets indexed [x][y] (Keccak reference r[x][y]).
ROT = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]

# pi permutes all 25 lanes, so the fused rho+pi+chi output cannot be written back over the
# lanes later rows still read: the round writes a private B buffer and copies it back.
B_BASE = 0
C_BASE = 200
D_BASE = 240
FRAME = 304
RA_OFF = 300
S0_OFF = 288
S1_OFF = 292
S2_OFF = 296

out = []


def emit(line=""):
    out.append(line)


def lo(index):
    return f"{index * 8}(s0)"


def hi(index):
    return f"{index * 8 + 4}(s0)"


def rotate(lo_reg, hi_reg, r):
    """64-bit rotate of the register pair in place, using v0/v1 as scratch."""
    lines = []
    if r == 0:
        return lines
    if r == 32:
        lines.append("move v0, %s" % lo_reg)
        lines.append("move %s, %s" % (lo_reg, hi_reg))
        lines.append("move %s, v0" % hi_reg)
        return lines
    if r < 32:
        s = 32 - r
        lines.append("sll v0, %s, %d" % (hi_reg, r))
        lines.append("srl v1, %s, %d" % (lo_reg, s))
        lines.append("or  v0, v0, v1")
        lines.append("sll v1, %s, %d" % (lo_reg, r))
        lines.append("srl %s, %s, %d" % (lo_reg, hi_reg, s))
        lines.append("or  %s, v1, %s" % (lo_reg, lo_reg))
        lines.append("move %s, v0" % hi_reg)
    else:
        r -= 32
        s = 32 - r
        lines.append("sll v0, %s, %d" % (lo_reg, r))
        lines.append("srl v1, %s, %d" % (hi_reg, s))
        lines.append("or  v0, v0, v1")
        lines.append("sll v1, %s, %d" % (hi_reg, r))
        lines.append("srl %s, %s, %d" % (lo_reg, lo_reg, s))
        lines.append("or  %s, v1, %s" % (lo_reg, lo_reg))
        lines.append("move %s, v0" % hi_reg)
    return lines


def emit_theta():
    for x in range(5):
        emit("lw   t0, %s" % lo(x))
        emit("lw   t1, %s" % hi(x))
        for y in range(1, 5):
            emit("lw   v0, %s" % lo(x + 5 * y))
            emit("xor  t0, t0, v0")
            emit("lw   v1, %s" % hi(x + 5 * y))
            emit("xor  t1, t1, v1")
        emit("sw   t0, %d(sp)" % (C_BASE + x * 8))
        emit("sw   t1, %d(sp)" % (C_BASE + x * 8 + 4))
    for x in range(5):
        a = (x + 4) % 5
        b = (x + 1) % 5
        emit("lw   t0, %d(sp)" % (C_BASE + a * 8))
        emit("lw   t1, %d(sp)" % (C_BASE + a * 8 + 4))
        emit("lw   a0, %d(sp)" % (C_BASE + b * 8))
        emit("lw   a1, %d(sp)" % (C_BASE + b * 8 + 4))
        # rotate needs its operands in registers other than the v0/v1 scratch pair
        for line in rotate("a0", "a1", 1):
            emit(line)
        emit("xor  t0, t0, a0")
        emit("xor  t1, t1, a1")
        emit("sw   t0, %d(sp)" % (D_BASE + x * 8))
        emit("sw   t1, %d(sp)" % (D_BASE + x * 8 + 4))


def emit_row(y_out):
    """Load the five source lanes of output row y_out, rotate, then chi in registers."""
    regs = [(f"t{2 * i}", f"t{2 * i + 1}") for i in range(5)]
    for x_out in range(5):
        y = x_out
        x = (3 * (y_out - 3 * x_out)) % 5
        lreg, hreg = regs[x_out]
        emit("lw   %s, %s" % (lreg, lo(x + 5 * y)))
        emit("lw   %s, %s" % (hreg, hi(x + 5 * y)))
        emit("lw   v0, %d(sp)" % (D_BASE + x * 8))
        emit("xor  %s, %s, v0" % (lreg, lreg))
        emit("lw   v1, %d(sp)" % (D_BASE + x * 8 + 4))
        emit("xor  %s, %s, v1" % (hreg, hreg))
        for line in rotate(lreg, hreg, ROT[x][y]):
            emit(line)

    # chi: out[x] = in[x] ^ (~in[x+1] & in[x+2]); out[0]/out[1] land in a0/a1 first so the
    # in[0..3] lanes they still need are not overwritten.
    for x_out in (0, 1):
        l0, h0 = regs[x_out]
        l1, h1 = regs[(x_out + 1) % 5]
        l2, h2 = regs[(x_out + 2) % 5]
        emit("nor  a2, %s, zero" % l1)
        emit("nor  a3, %s, zero" % h1)
        emit("and  a2, a2, %s" % l2)
        emit("and  a3, a3, %s" % h2)
        emit("xor  a0, %s, a2" % l0)
        emit("xor  a1, %s, a3" % h0)
        emit("sw   a0, %d($sp)" % (B_BASE + (x_out + 5 * y_out) * 8))
        emit("sw   a1, %d($sp)" % (B_BASE + (x_out + 5 * y_out) * 8 + 4))

    for x_out in (2, 3, 4):
        l0, h0 = regs[x_out]
        l1, h1 = regs[(x_out + 1) % 5]
        l2, h2 = regs[(x_out + 2) % 5]
        emit("nor  a2, %s, zero" % l1)
        emit("nor  a3, %s, zero" % h1)
        emit("and  a2, a2, %s" % l2)
        emit("and  a3, a3, %s" % h2)
        emit("xor  %s, %s, a2" % (l0, l0))
        emit("xor  %s, %s, a3" % (h0, h0))
        emit("sw   %s, %d($sp)" % (l0, B_BASE + (x_out + 5 * y_out) * 8))
        emit("sw   %s, %d($sp)" % (h0, B_BASE + (x_out + 5 * y_out) * 8 + 4))


def main():
    emit("# Generated by scripts/gen-keccak-mips32.py -- do not edit by hand.")
    emit("# MIPS32r2 Keccak-f1600: compact round loop for the MT7621 (1004Kc).")
    emit("")
    emit("    .text")
    emit("    .set    nomips16")
    emit("    .set    nomicromips")
    emit("")
    emit("    .globl  tailgate_keccak1600_mips_permute_24")
    emit("    .globl  tailgate_keccak1600_mips_permute_12")
    emit("    .type   tailgate_keccak1600_mips_permute_24, @function")
    emit("    .type   tailgate_keccak1600_mips_permute_12, @function")
    emit("")
    emit("tailgate_keccak1600_mips_permute_24:")
    emit("    li      a1, 0")
    emit("    li      a2, 24")
    emit("    b       tailgate_keccak1600_mips_core")
    emit("    nop")
    emit("")
    emit("tailgate_keccak1600_mips_permute_12:")
    emit("    li      a1, 96")
    emit("    li      a2, 12")
    emit("")
    emit("tailgate_keccak1600_mips_core:")
    emit("    addiu   sp, sp, -%d" % FRAME)
    emit("    sw      ra, %d(sp)" % RA_OFF)
    emit("    sw      s0, %d(sp)" % S0_OFF)
    emit("    sw      s1, %d(sp)" % S1_OFF)
    emit("    sw      s2, %d(sp)" % S2_OFF)
    emit("    move    s0, a0")
    emit("    move    s2, a2")
    emit("    lui     s1, %hi(tailgate_keccak_rc)")
    emit("    addiu   s1, s1, %lo(tailgate_keccak_rc)")
    emit("    addu    s1, s1, a1")
    emit("")
    emit("1:")
    emit_theta()
    for y in range(5):
        emit_row(y)
    # Copy the permuted buffer back over the state, then apply iota.
    for i in range(25):
        emit("    lw      t0, %d(sp)" % (B_BASE + i * 8))
        emit("    lw      t1, %d(sp)" % (B_BASE + i * 8 + 4))
        emit("    sw      t0, %s" % lo(i))
        emit("    sw      t1, %s" % hi(i))
    emit("    lw      t0, 0(s0)")
    emit("    lw      t1, 4(s0)")
    emit("    lw      v0, 0(s1)")
    emit("    lw      v1, 4(s1)")
    emit("    xor     t0, t0, v0")
    emit("    xor     t1, t1, v1")
    emit("    sw      t0, 0(s0)")
    emit("    sw      t1, 4(s0)")
    emit("    addiu   s1, s1, 8")
    emit("    addiu   s2, s2, -1")
    emit("    bnez    s2, 1b")
    emit("    nop")
    emit("")
    emit("    lw      ra, %d(sp)" % RA_OFF)
    emit("    lw      s0, %d(sp)" % S0_OFF)
    emit("    lw      s1, %d(sp)" % S1_OFF)
    emit("    lw      s2, %d(sp)" % S2_OFF)
    # Restore the frame before the jump: with reorder enabled GAS will not move the stack
    # adjustment into the jr delay slot, so emitting it after the jr leaves it dead code.
    emit("    addiu   sp, sp, %d" % FRAME)
    emit("    jr      ra")
    emit("    nop")
    emit("")
    emit("    .size   tailgate_keccak1600_mips_permute_24, .-tailgate_keccak1600_mips_permute_24")
    emit("    .size   tailgate_keccak1600_mips_permute_12, .-tailgate_keccak1600_mips_permute_12")
    emit("")
    emit("    .section .rodata")
    emit("    .balign 8")
    emit("tailgate_keccak_rc:")
    for rc in RC:
        emit("    .word   0x%08x, 0x%08x" % (rc & 0xFFFFFFFF, (rc >> 32) & 0xFFFFFFFF))
    emit("")
    emit('    .section .note.GNU-stack,"",@progbits')
    # This binutils build only accepts $-prefixed register names, so add the prefix here
    # instead of repeating it in every emit() above.
    registers = re.compile(r"(?<![\w$])(t[0-9]|s[0-9]|a[0-3]|v[0-1]|sp|ra|zero|gp)(?![\w])")
    print("\n".join(registers.sub(r"$\1", line) for line in out))


if __name__ == "__main__":
    main()

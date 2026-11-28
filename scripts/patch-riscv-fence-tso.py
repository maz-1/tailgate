#!/usr/bin/env python3
"""Rewrite RISC-V fence.tso instructions to fence rw,rw for pre-TSO cores (e.g. T-Head C906)."""

import argparse
import os
import struct
import subprocess
import sys


FENCE_TSO_LE = b"\x0f\x00\x30\x83"  # 0x8330000f: fence.tso
FENCE_RWRW_LE = b"\x0f\x00\x30\x03"  # 0x0330000f: fence rw,rw
EM_RISCV = 243


def find_text_section(path: str) -> tuple[int, int, int]:
    with open(path, "rb") as fh:
        ehdr = fh.read(64)
        if len(ehdr) < 64 or ehdr[:4] != b"\x7fELF" or ehdr[4] != 2 or ehdr[5] != 1:
            raise RuntimeError(f"{path}: expected 64-bit little-endian ELF executable")
        e_machine = struct.unpack_from("<H", ehdr, 18)[0]
        if e_machine != EM_RISCV:
            raise RuntimeError(f"{path}: expected EM_RISCV ({EM_RISCV}), got {e_machine}")
        e_shoff = struct.unpack_from("<Q", ehdr, 40)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", ehdr, 58)
        fh.seek(e_shoff + e_shstrndx * e_shentsize)
        shstr_hdr = fh.read(e_shentsize)
        shstr_off, shstr_size = struct.unpack_from("<QQ", shstr_hdr, 24)
        fh.seek(shstr_off)
        shstrtab = fh.read(shstr_size)

        for index in range(e_shnum):
            fh.seek(e_shoff + index * e_shentsize)
            shdr = fh.read(e_shentsize)
            sh_name_off = struct.unpack_from("<I", shdr, 0)[0]
            end = shstrtab.find(b"\x00", sh_name_off)
            name = shstrtab[sh_name_off:end].decode("ascii", errors="replace")
            if name == ".text":
                sh_addr, sh_offset, sh_size = struct.unpack_from("<QQQ", shdr, 16)
                return sh_addr, sh_offset, sh_size
    raise RuntimeError(f"{path}: .text section not found")


def find_fence_tso_vmas(objdump: str, path: str) -> list[int]:
    dis = subprocess.check_output([objdump, "-d", path], text=True)
    vmas: list[int] = []
    for line in dis.splitlines():
        if "fence.tso" not in line or ":" not in line:
            continue
        addr_part, rest = line.split(":", 1)
        tokens = rest.split()
        if len(tokens) >= 2 and tokens[0] == "8330000f" and tokens[1] == "fence.tso":
            vmas.append(int(addr_part.strip(), 16))
    return vmas


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--objdump", required=True, help="Path to riscv64 objdump")
    parser.add_argument("binary", help="ELF binary to patch in place")
    args = parser.parse_args()

    if not os.path.isfile(args.binary):
        raise FileNotFoundError(args.binary)

    text_vma, text_off, text_size = find_text_section(args.binary)
    vmas = find_fence_tso_vmas(args.objdump, args.binary)
    if not vmas:
        return 0

    with open(args.binary, "r+b") as fh:
        for vma in vmas:
            if not (text_vma <= vma <= text_vma + text_size - 4):
                raise RuntimeError(f"fence.tso VMA {hex(vma)} falls outside .text")
            file_off = text_off + (vma - text_vma)
            fh.seek(file_off)
            insn = fh.read(4)
            if insn != FENCE_TSO_LE:
                raise RuntimeError(
                    f"unexpected instruction bytes at {hex(vma)}: {insn.hex()}"
                )
            fh.seek(file_off)
            fh.write(FENCE_RWRW_LE)

    remaining = find_fence_tso_vmas(args.objdump, args.binary)
    if remaining:
        raise RuntimeError(
            f"fence.tso instructions still present after patch: {[hex(x) for x in remaining]}"
        )
    print(f"Patched {len(vmas)} fence.tso -> fence rw,rw in {args.binary}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

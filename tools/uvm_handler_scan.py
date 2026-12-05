#!/usr/bin/env python3
"""Offline scan of dumped UVM handler table entries.

Reads target/uvm-handler-table.bin (4096 x u64, runtime pointers minus the
module base are IDA VAs) and disassembles selected opcode handlers from the
actual libsgmainso ELF. Read-only; does not modify native state.
"""
import struct
import sys

from capstone import CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, Cs

SO = "src/main/resources/native/arm64-v8a/libsgmainso-6.8.260901.so"
TABLE = "target/uvm-handler-table.bin"
MODULE_BASE = 0x40004000

DEFAULT_OPS = [
    0x0, 0x8, 0xA, 0xE, 0x11, 0x173, 0x174, 0x187, 0x1E6, 0x1EA,
    0x1EC, 0x1ED, 0x1EE, 0x1EF, 0x1F9, 0x1FC, 0x206, 0x20A, 0x21B,
    0x21C, 0x221, 0x223, 0x224, 0x22D, 0x240, 0x252, 0x264, 0x265,
    0x26E, 0x27A, 0x27D, 0x27E, 0x27F, 0x291, 0x292, 0x293, 0x296,
    0x2A1,
]


def load_segments(path):
    with open(path, "rb") as f:
        data = f.read()
    if data[:4] != b"\x7fELF" or data[4] != 2:
        raise RuntimeError("not ELF64")
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phentsize = struct.unpack_from("<H", data, 54)[0]
    phnum = struct.unpack_from("<H", data, 56)[0]
    segs = []
    for i in range(phnum):
        off = phoff + i * phentsize
        p_type, _flags = struct.unpack_from("<II", data, off)
        p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, _align = struct.unpack_from("<QQQQQQ", data, off + 8)
        if p_type == 1:  # PT_LOAD
            segs.append((p_vaddr, p_filesz, p_offset))
    return data, segs


def va_to_off(data, segs, va):
    for vaddr, filesz, off in segs:
        if vaddr <= va < vaddr + filesz:
            return off + va - vaddr
    raise KeyError(hex(va))


def main():
    ops = DEFAULT_OPS
    if len(sys.argv) > 1:
        ops = [int(x, 0) for x in sys.argv[1:]]
    data, segs = load_segments(SO)
    with open(TABLE, "rb") as f:
        table = f.read()
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    md.detail = False
    for op in ops:
        ptr = struct.unpack_from("<Q", table, op * 8)[0]
        va = ptr - MODULE_BASE
        if not (0 < va < 0x300000):
            print("op=0x%x handler=%s" % (op, hex(ptr)))
            continue
        try:
            off = va_to_off(data, segs, va)
        except KeyError:
            print("op=0x%x handler=0x%x no segment" % (op, va))
            continue
        code = data[off:off + 64]
        insns = []
        for insn in md.disasm(code, va):
            insns.append("%s %s" % (insn.mnemonic, insn.op_str))
            if len(insns) >= 10:
                break
        print("op=0x%x handler=0x%x" % (op, va))
        for s in insns:
            print("    " + s)


if __name__ == "__main__":
    main()

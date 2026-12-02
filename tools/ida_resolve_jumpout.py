"""Resolve IDA `JUMPOUT` computed-branch stubs by emulating with Unicorn.

SG native (libsgmainso-6.8.261102.so) hides every JNI export and key handler
behind opaque-predicate `BR Xn` stubs, so IDA F5 truncates with JUMPOUT.
This script re-emulates the exact instruction window with a controlled stack,
captures the branch destination, and asks IDA (via ida_mcp_client) to decompile
the real target.

Usage:
    python tools/ida_resolve_jumpout.py
    python tools/ida_resolve_jumpout.py 0xe68b0 0xe6974 0x58770 0x1b5b9c
"""
import os
import sys
import struct

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm64_const import (UC_ARM64_REG_X19, UC_ARM64_REG_X8, UC_ARM64_REG_X3,
                                 UC_ARM64_REG_SP)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ida_mcp_client import call

SO = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "src", "main", "resources", "native", "arm64-v8a", "libsgmainso-6.8.261102.so",
)
# ELF load base used by IDA (load segment vaddr), and where we map it in Unicorn.
BASE = 0x0
STACK = 0x70000000
STACK_SIZE = 0x200000
MAX_INSNS = 64

DEFAULT_TARGETS = ["0xe68b0", "0xe6974", "0x58770", "0x1b5b9c"]


def load_elf_bytes(path):
    """Read the whole ELF image flat-mapped at vaddr 0 (works for ET_DYN p_vaddr=0)."""
    with open(path, "rb") as f:
        return f.read()


def resolve(start_ea, insns=None):
    """Emulate from start_ea until the first unconditional computed BR, return target."""
    code = load_elf_bytes(SO)
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(BASE, ((len(code) + 0x100000) + 0xFFF) & ~0xFFF)
    mu.mem_write(BASE, code)
    mu.mem_map(STACK - STACK_SIZE, STACK_SIZE)
    mu.reg_write(UC_ARM64_REG_SP, STACK - 0x1000)  # valid stack for STP/LDR
    mu.reg_write(UC_ARM64_REG_X19, 0)  # JNI_OnLoad compares X19 against env later

    found = {"target": None, "count": 0}

    def hook(uc, address, size, user):
        found["count"] += 1
        # Detect `BR Xn`: 0xd61f0000 | (Rn << 5). Read the raw instruction.
        raw = struct.unpack("<I", uc.mem_read(address, 4))[0]
        if (raw & 0xFFFFFC1F) == 0xD61F0000:
            reg = (raw >> 5) & 0x1F
            val = uc.reg_read(UC_ARM64_REG_X8 if reg == 8 else
                              UC_ARM64_REG_X3 if reg == 3 else
                              getattr(__import__("unicorn.arm64_const", fromlist=["x"]),
                                      "UC_ARM64_REG_X%d" % reg))
            found["target"] = val
            uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, hook)
    try:
        mu.emu_start(BASE + start_ea, BASE + start_ea + 0x1000, count=MAX_INSNS)
    except Exception as exc:
        found["error"] = str(exc)
    found["insns"] = found["count"]
    return found


def main():
    targets = [int(x, 0) for x in sys.argv[1:]] or [int(x, 0) for x in DEFAULT_TARGETS]
    report = {}
    for ea in targets:
        r = resolve(ea)
        report[hex(ea)] = r
        print("[resolve] %s -> %s (insns=%s%s)" % (
            hex(ea), hex(r["target"]) if r["target"] else None,
            r.get("insns"), " err=" + r.get("error", "") if r.get("error") else ""))
        if r["target"]:
            dec = call("decompile", {"addr": hex(r["target"])}, rid=200)
            text = dec if isinstance(dec, str) else dec.get("code", "")
            print("[decompile target %s]" % hex(r["target"]))
            print((text or "")[:1500])
            print()
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ida_jumpout_report.txt")
    with open(out, "w", encoding="utf-8") as f:
        for k, v in report.items():
            f.write("%s -> %s\n" % (k, hex(v["target"]) if v["target"] else "UNRESOLVED"))
    print("[report] written to", out)


if __name__ == "__main__":
    main()

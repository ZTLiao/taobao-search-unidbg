"""Recursively resolve SG native JUMPOUT chains with Unicorn.

For each seed address, emulate until the first computed `BR Xn`, then restart
emulation at the resolved target (fresh context) and repeat. Produces the full
chain of real code blocks hidden behind IDA's JUMPOUT stubs, and asks IDA MCP
to decompile each resolved block.

Usage:
    python tools/ida_resolve_recursive.py 0xe6974 0x58770 0xe68b0
    python tools/ida_resolve_recursive.py --depth 8 0xe6974
"""
import os
import sys
import struct

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm64_const import UC_ARM64_REG_SP, UC_ARM64_REG_X19, UC_ARM64_REG_X0

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ida_mcp_client import call

SO = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "src", "main", "resources", "native", "arm64-v8a", "libsgmainso-6.8.261102.so",
)
STACK = 0x70000000
STACK_SIZE = 0x200000
MAX_INSNS = 96
CODE = open(SO, "rb").read()


def reg_read(uc, reg):
    try:
        return uc.reg_read(reg)
    except Exception:
        return 0


def step(start_ea):
    """Emulate from start_ea, return (target, n_insns, error)."""
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(0, ((len(CODE) + 0x200000) + 0xFFF) & ~0xFFF)
    mu.mem_write(0, CODE)
    mu.mem_map(STACK - STACK_SIZE, STACK_SIZE)
    mu.reg_write(UC_ARM64_REG_SP, STACK - 0x1000)
    mu.reg_write(UC_ARM64_REG_X19, 0)
    mu.reg_write(UC_ARM64_REG_X0, 0)
    found = {"target": None, "n": 0, "error": None}

    def hook(uc, address, size, user):
        found["n"] += 1
        raw = struct.unpack("<I", uc.mem_read(address, 4))[0]
        # BR Xn: 0xD61F0000 | (Rn<<5); also BRAA/BRAB variants ignored.
        if (raw & 0xFFFFFC1F) == 0xD61F0000:
            rn = (raw >> 5) & 0x1F
            if rn == 19:
                val = reg_read(uc, UC_ARM64_REG_X19)
            elif rn == 0:
                val = reg_read(uc, UC_ARM64_REG_X0)
            else:
                import unicorn.arm64_const as A
                val = reg_read(uc, getattr(A, "UC_ARM64_REG_X%d" % rn, UC_ARM64_REG_X0))
            found["target"] = val
            uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, hook)
    try:
        mu.emu_start(start_ea, start_ea + 0x2000, count=MAX_INSNS)
    except Exception as exc:
        found["error"] = str(exc)
    return found["target"], found["n"], found["error"]


def chain(seed, depth=8):
    nodes = []
    seen = set()
    cur = seed
    for _ in range(depth):
        if cur in seen or cur is None or cur == 0:
            break
        seen.add(cur)
        tgt, n, err = step(cur)
        nodes.append({"addr": cur, "target": tgt, "insns": n, "error": err})
        if not tgt or not (0 < tgt < len(CODE)):
            break
        cur = tgt
    return nodes


def main():
    args = sys.argv[1:]
    depth = 8
    if "--depth" in args:
        i = args.index("--depth")
        depth = int(args[i + 1])
        del args[i:i + 2]
    seeds = [int(x, 0) for x in args] or [0xE6974, 0xE68B0, 0x58770, 0x1B5B9C]
    for s in seeds:
        print("=== chain from %s (depth=%d) ===" % (hex(s), depth))
        for node in chain(s, depth):
            print("  %s -> %s  (insns=%d%s)" % (
                hex(node["addr"]),
                hex(node["target"]) if node["target"] else "STOP",
                node["insns"],
                " err=" + node["error"] if node["error"] else ""))
        # decompile the deepest resolved block (most likely the real logic)
        reached = [n["target"] for n in chain(s, depth) if n["target"]]
        if reached:
            last = reached[-1]
            dec = call("decompile", {"addr": hex(last)}, rid=300)
            text = dec if isinstance(dec, str) else dec.get("code", "")
            print("  [F5 @ deepest %s]" % hex(last))
            for line in (text or "").splitlines()[:28]:
                print("    " + line)
        print()


if __name__ == "__main__":
    main()

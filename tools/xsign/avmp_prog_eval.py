"""按 ARM64 精确语义求值 AVMP 直线 PROG。

avmp_symbolic_slice.py 产生的每个节点都保存了：
  - op: ARM64 指令助记符
  - args: 源寄存器表达式（{"v": node_id}）按指令文本顺序 + 立即数按文本顺序
  - insn: 原始 ARM64 汇编文本（用于判定 W/X 操作宽度）
  - val_a / val_b: 现场 A/B 实测结果

旧 avmp_prog_extract.py 把这些 op 映射到 pure_xsign_generator.eval_step 的
简化 ALU 集合，存在三类错误：
  1) mov / umulh / clz 等高频 op 直接 unsupported；
  2) 不区分 W(32 位) / X(64 位) 写回宽度；
  3) 把 `add x0, x1, #imm, lsl #k`、`ubfiz` 这类带移位/位域语义的指令
     错当成二元 add/lsl。

本模块直接按 ARM64 语义求值，并用 `val_a` 自检每一条指令的精确性。
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
FIRST_REG_RE = re.compile(r"^\s*([xwbqhsd])(\d+)\b")
SHIFT_RE = re.compile(r"\b(lsl|lsr|asr|ror)\s+#(-?(?:0x[0-9a-fA-F]+|\d+))")


def u64(v: int) -> int:
    return int(v) & MASK64


def sign_extend(v: int, bits: int) -> int:
    v &= (1 << bits) - 1
    sign = 1 << (bits - 1)
    return v - (1 << bits) if v & sign else v


def dst_width(insn: str) -> int:
    m = FIRST_REG_RE.match(insn or "")
    if not m:
        return 64
    return 32 if m.group(1) in ("w", "s") else 64


def resolve(arg: Any, vals: List[int]) -> int:
    if isinstance(arg, dict) and "v" in arg:
        return vals[int(arg["v"])]
    if isinstance(arg, str):
        m = re.fullmatch(r"v(\d+)", arg)
        if m:
            return vals[int(m.group(1))]
        return int(arg, 0)
    if isinstance(arg, list) and len(arg) == 1 and isinstance(arg[0], int):
        return arg[0]
    return int(arg)


def is_ssa(arg: Any) -> bool:
    return isinstance(arg, dict) and "v" in arg


def split_args(args: List[Any]) -> Tuple[List[int], List[int]]:
    """按 slice_builder 的生成规则拆出 (寄存器表达式参数, 立即数参数)。"""
    regs = [a for a in args if is_ssa(a) or isinstance(a, str)]
    imms = [int(a) for a in args if isinstance(a, int)]
    return regs, imms


def shift_amount(arg: Any, width: int) -> int:
    v = resolve(arg, [])
    return v & (width - 1)


def eval_node(op: str, args: List[Any], insn: str, vals: List[int],
              c434: bytes, tbl: bytes, tbl_base: int) -> int:
    """求单个 PROG 节点的值；返回 64 位无符号结果。"""
    if op == "in":
        a = args[0]
        if isinstance(a, dict) and "in" in a:
            idx = int(a["in"])
            size = int(a.get("size", 1))
            return int.from_bytes(c434[idx:idx + size], "little")
        idx = resolve(a, vals)
        return c434[idx] if 0 <= idx < len(c434) else 0
    if op == "memld":
        addr = resolve(args[0], vals) - tbl_base
        size = int(resolve(args[1], vals)) if len(args) > 1 else 1
        if addr < 0 or addr + size > len(tbl):
            return 0
        return int.from_bytes(tbl[addr:addr + size], "little")
    if op == "mem":
        # 污点 store 节点：载荷是写值本身的 SSA 表达式，纯搬运。
        return resolve(args[0], vals) if args else 0
    if op == "combine":
        a, sh, b = args[0], int(args[1]["shift"]), args[2]
        av = resolve(a, vals) if is_ssa(a) else int(a)
        bv = resolve(b, vals) if is_ssa(b) else int(b)
        return u64((av & ((1 << sh) - 1)) | (bv << sh))

    regs, imms = split_args(args)
    w = dst_width(insn)
    mask = MASK32 if w == 32 else MASK64
    bits = w

    def rv(i: int) -> int:
        return resolve(regs[i], vals)

    def iv(i: int, default: int = 0) -> int:
        return imms[i] if i < len(imms) else default

    # 搬运 / 立即数装载
    if op in ("mov", "movz"):
        if not regs and imms:
            return u64(imms[0] & mask)
        if regs and not imms:
            return u64(rv(0) & mask)
        return u64(rv(0) & mask)
    if op == "movn":
        return u64((~iv(0)) & mask)
    if op == "mvn":
        return u64((~rv(0)) & mask)
    if op == "neg":
        return u64((-rv(0)) & mask)

    # 二元逻辑/算术。arm64 的 `add/adds/and/...` 立即数形式可带末尾 lsl #k。
    if op in ("add", "adds", "sub", "subs", "and", "ands", "orr", "orrs",
              "eor", "eors", "eon", "bic", "bics", "orn"):
        sh = 0
        if len(imms) >= 2 and SHIFT_RE.search(insn):
            sh = int(SHIFT_RE.search(insn).group(2), 0)
        a = rv(0) if regs else 0
        if len(regs) >= 2:
            b = rv(1)
        elif imms:
            b = iv(0) << sh
        else:
            b = 0
        a &= mask
        b &= mask
        if op in ("add", "adds"):
            res = a + b
        elif op in ("sub", "subs"):
            res = a - b
        elif op in ("and", "ands"):
            res = a & b
        elif op in ("orr", "orrs"):
            res = a | b
        elif op == "eor" or op == "eors":
            res = a ^ b
        elif op == "eon":
            res = a ^ (~b)
        elif op in ("bic", "bics"):
            res = a & (~b)
        else:  # orn
            res = a | (~b)
        return u64(res & mask)

    # 移位。ARM64 寄存器移位取低 bits 位，立即数移位也可能是别名指令。
    if op in ("lsl", "lsr", "asr", "ror"):
        a = rv(0) & mask
        if len(regs) >= 2:
            sh = resolve(regs[1], vals) & (bits - 1)
        elif imms:
            sh = iv(0) & (bits - 1)
        else:
            sh = 0
        # 对 W 寄存器，先将 a 归一到 32 位再移位，最后写回 32 位。
        if op == "lsl":
            res = (a << sh) & mask
        elif op == "lsr":
            res = (a >> sh) & mask
        elif op == "asr":
            sa = sign_extend(a, bits)
            res = (sa >> sh) & mask
        else:
            sh %= bits
            res = (((a >> sh) | (a << (bits - sh))) & mask) if sh else a
        return u64(res)

    if op in ("lslv", "lsrv", "asrv", "rorv"):
        return eval_node(op.replace("v", ""), args, insn, vals, c434, tbl, tbl_base)

    # 位域提取/插入
    if op in ("extract", "ubfx"):
        a = rv(0) & mask
        lsb = iv(0)
        width = iv(1)
        return u64((a >> lsb) & ((1 << width) - 1))
    if op == "sbfx":
        a = sign_extend(rv(0) & mask, bits)
        lsb = iv(0)
        width = iv(1)
        return u64((a >> lsb) & ((1 << width) - 1))
    if op == "ubfiz":
        a = rv(0) & mask
        lsb = iv(0)
        width = iv(1)
        return u64(((a & ((1 << width) - 1)) << lsb) & mask)
    if op == "bfi" or op == "bfxil":
        dst = rv(0) & mask
        src = rv(1) & mask
        lsb = iv(0)
        width = iv(1)
        m = ((1 << width) - 1) << lsb
        return u64((dst & ~m) | ((src << lsb) & m))
    if op == "extr":
        a, b = (rv(0) & mask), (rv(1) & mask)
        lsb = iv(0)
        return u64(((a >> lsb) | (b << (bits - lsb))) & mask)

    # 扩展 / 位操作
    if op in ("sxtb", "sxth", "sxtw"):
        nb = {"sxtb": 8, "sxth": 16, "sxtw": 32}[op]
        return u64(sign_extend(rv(0), nb))
    if op in ("uxtb", "uxth", "uxtw"):
        nb = {"uxtb": 8, "uxth": 16, "uxtw": 32}[op]
        return u64(rv(0) & ((1 << nb) - 1))
    if op == "clz":
        a = rv(0) & mask
        return u64(bits - a.bit_length()) if a else u64(bits)
    if op == "rbit":
        a = rv(0) & mask
        return u64(int(format(a, "0%db" % bits)[::-1], 2))
    if op == "rev":
        a = rv(0) & mask
        return u64(int.from_bytes(a.to_bytes(bits // 8, "little")[::-1], "little"))
    if op == "rev16":
        a = rv(0) & mask
        bs = bytearray(a.to_bytes(bits // 8, "little"))
        for i in range(0, len(bs), 2):
            bs[i], bs[i + 1] = bs[i + 1], bs[i]
        return u64(int.from_bytes(bytes(bs), "little"))
    if op == "rev32":
        a = rv(0) & mask
        bs = bytearray(a.to_bytes(bits // 8, "little"))
        for i in range(0, len(bs), 4):
            bs[i:i + 4] = bs[i:i + 4][::-1]
        return u64(int.from_bytes(bytes(bs), "little"))

    # 乘除
    if op in ("mul", "mneg"):
        a, b = rv(0) & mask, rv(1) & mask
        return u64((-(a * b) if op == "mneg" else a * b) & mask)
    if op in ("smull", "umull"):
        a, b = rv(0) & mask, rv(1) & mask
        if op == "smull":
            a, b = sign_extend(a, bits), sign_extend(b, bits)
        return u64((a * b) & mask)
    if op in ("smulh", "umulh"):
        a, b = rv(0) & mask, rv(1) & mask
        if op == "smulh":
            a, b = sign_extend(a, bits), sign_extend(b, bits)
            return u64((a * b) >> (2 * bits - 64) if bits < 64 else (a * b) >> 64)
        return u64((a * b) >> bits)
    if op in ("udiv", "sdiv"):
        a, b = rv(0) & mask, rv(1) & mask
        if b == 0:
            return 0
        if op == "sdiv":
            a, b = sign_extend(a, bits), sign_extend(b, bits)
            q = abs(a) // abs(b)
            if (a < 0) != (b < 0):
                q = -q
            return u64(q & mask)
        return u64((a // b) & mask)
    if op in ("madd", "msub", "smaddl", "umaddl", "smsubl", "umsubl"):
        a, b, c = rv(0) & mask, rv(1) & mask, rv(2) & mask
        if op.startswith("s"):
            a, b = sign_extend(a, 32), sign_extend(b, 32)
        else:
            a, b = a & MASK32, b & MASK32
        prod = a * b
        return u64((c - prod if "sub" in op else c + prod) & mask)
    if op in ("cset", "csetm"):
        return u64(mask if op == "csetm" else 1)
    raise ValueError("PROG 未支持 op: %s (%s)" % (op, insn))


def evaluate(prog: List[dict], c434: bytes, tbl: bytes, tbl_base: int) -> List[int]:
    vals: List[int] = []
    for st in prog:
        vals.append(eval_node(st["op"], st["args"], st.get("insn", ""),
                              vals, c434, tbl, tbl_base))
    return vals


def selftest(nodes_path: str) -> int:
    import collections
    import json
    import pathlib
    nodes = json.loads(pathlib.Path(nodes_path).read_text(encoding="utf-8"))
    ok: collections.Counter = collections.Counter()
    bad: collections.Counter = collections.Counter()
    examples: List[str] = []
    unresolved = 0
    for n in nodes:
        if n["op"] == "sym":
            continue
        # 用现场 val_a 作为前序 SSA 值，检验当前节点语义是否与 ARM64 实测一致
        vals = {d: int(nodes[d]["val_a"], 16)
                for d in n.get("deps", [])}
        try:
            got = eval_node(n["op"], n["args"], n.get("insn", ""), vals,
                            b"\x00" * 16, b"", 0)
        except (ValueError, IndexError, KeyError):
            unresolved += 1
            continue
        exp = int(n["val_a"], 16)
        if got == exp:
            ok[n["op"]] += 1
        else:
            bad[n["op"]] += 1
            if len(examples) < 15:
                examples.append("%s op=%s insn=%s got=0x%x exp=0x%x args=%s" %
                                (n["step"], n["op"], n["insn"], got, exp,
                                 n["args"][:5]))
    print("OK=%d BAD=%d UNRESOLVED=%d" % (sum(ok.values()), sum(bad.values()), unresolved))
    print("OK ops=%s" % ok.most_common())
    print("BAD ops=%s" % bad.most_common())
    for e in examples:
        print("  " + e)
    return 0 if not bad else 2


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == "--selftest":
        raise SystemExit(selftest(sys.argv[2]))
    print("use --selftest <nodes.json>")

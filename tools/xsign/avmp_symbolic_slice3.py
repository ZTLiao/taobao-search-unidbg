"""A/B/C 三路值流符号切片（消除二路 A/B 碰撞）。

背景
----
avmp_symbolic_slice.py 只在两路样本上判定常量：va == vb 就折叠成常量。
live-chk-A/B/C 的 steps.bin 证明存在 26 个 `A==B != C` 的步，二路切片
会把这些值错误折叠，导致 target/xsign-prog-chk.json 在 C 样本 13/13 全错。

本工具把同一个 AVMP 直线 trace 的 A/B/C 三侧同步传播：
  - 只有 va == vb == vc 才是常量；任意一路不同立即建符号叶；
  - 摘要输入叶要求三路低字节在同一偏移同时匹配；
  - (val_a, val_b, val_c) 三元观测值用于复用既有污点节点，避免断链；
  - 字节级内存别名同时记录三路字节值，任一路漂移即失效。

输出 nodes.json 同时包含 val_a/val_b/val_c 和 vals 三元组，供
avmp_prog_extract.py --sample-c 做三路闭环校验。
"""

from __future__ import annotations

import argparse
import collections
import json
import pathlib
import re
from typing import Any, Dict, List, Optional, Set, Tuple

MASK64 = (1 << 64) - 1
REG_RE = re.compile(r"\b([xwbqhsd])(\d+)\b")
IMM_RE = re.compile(r"#(-?(?:0x[0-9a-fA-F]+|\d+))")
FIRST_REG_RE = re.compile(r"^\s*([xwbqhsd])(\d+)\b")

LOAD_OPS = {"ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrsw", "ldp",
            "ldur", "ldurb", "ldurh", "ldursb", "ldursh", "ldar", "ldarb",
            "ldarh", "ld1", "ld2", "ld3", "ld4"}
STORE_OPS = {"str", "strb", "strh", "stp", "stur", "sturb", "sturh",
             "stlr", "stlrb", "stlrh", "st1", "st2", "st3", "st4"}
SKIP_OPS = {"nop", "dmb", "dsb", "isb", "svc", "br", "blr", "ret", "cbz",
            "cbnz", "tbz", "tbnz", "b", "b.eq", "b.ne", "b.gt", "b.ge",
            "b.lt", "b.le", "b.hi", "b.hs", "b.lo", "b.ls", "b.mi", "b.pl",
            "b.vc", "b.vs", "mrs", "msr", "cmp", "cmn", "tst", "ccmp", "ccmn"}
ALU_OPS = {
    "add", "adds", "sub", "subs", "and", "ands", "orr", "orrs", "eor",
    "eors", "eon", "bic", "bics", "orn", "lsl", "lsr", "asr", "ror",
    "mul", "mneg", "smull", "umull", "sdiv", "udiv", "smulh", "umulh",
    "madd", "msub", "smaddl", "umaddl", "smsubl", "umsubl", "mvn", "neg",
    "negs", "sxtb", "sxth", "sxtw", "uxtb", "uxth", "ubfx", "ubfiz",
    "sbfx", "bfi", "bfxil", "extr", "clz", "rbit", "rev", "rev16", "rev32",
    "lslv", "lsrv", "asrv", "rorv", "cset", "csetm", "mov", "movz", "movn",
    "movk", "adr", "adrp", "uxtw",
}

Val3 = Tuple[int, int, int]


def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser()
    ap.add_argument("--trace-a", required=True)
    ap.add_argument("--trace-b", required=True)
    ap.add_argument("--trace-c", required=True)
    ap.add_argument("--sample-a", required=True)
    ap.add_argument("--sample-b", required=True)
    ap.add_argument("--sample-c", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--max-records", type=int, default=0, help="0=全部")
    ap.add_argument("--max-nodes", type=int, default=300000)
    ap.add_argument("--progress", type=int, default=1000000)
    return ap.parse_args()


def reg_index(token: str) -> Optional[int]:
    m = FIRST_REG_RE.match(token or "")
    if not m:
        return None
    idx = int(m.group(2))
    return idx if idx <= 30 else None


def regs_of(insn: str) -> List[int]:
    out: List[int] = []
    for m in REG_RE.finditer(insn or ""):
        idx = int(m.group(2))
        if idx <= 30:
            out.append(idx)
    return out


def imms_of(insn: str) -> List[int]:
    out: List[int] = []
    for m in IMM_RE.finditer(insn or ""):
        try:
            out.append(int(m.group(1), 0))
        except ValueError:
            pass
    return out


def load_sample(path: str) -> str:
    p = pathlib.Path(path)
    if not p.exists():
        return ""
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return ""
    return str(d.get("a1", "")) + str(d.get("appended", ""))


def digest_info(raws: List[bytes], texts: List[bytes]) -> Optional[Tuple[int, int]]:
    """三路同偏移匹配摘要输入片段，高阶字节三侧必须全零。"""
    if any(not t for t in texts):
        return None
    for k in range(8, 0, -1):
        if any(any(r[k:]) for r in raws):
            continue
        parts = [r[:k] for r in raws]
        offs = [t.find(p) for t, p in zip(texts, parts)]
        if all(o >= 0 for o in offs) and len(set(offs)) == 1:
            return (offs[0], k)
    return None


SHIFT_KINDS = {"lsl", "lsr", "asr", "ror"}
EXT_KINDS = {"uxtb", "uxth", "uxtw", "sxtb", "sxth", "sxtw"}


def parse_alu_operands(insn: str) -> List[dict]:
    """解析 capstone 的 o 字段（不含助记符）："x3, x10, x3, lsl #6"。

    返回操作数列表（不含目的寄存器）：
      {"reg": idx, "width32": bool, "mod": "lsl"|"uxtw"|None, "amt": int|None}
      {"imm": int}
    """
    parts = [t.strip() for t in (insn or "").split(",") if t.strip()]
    ops: List[dict] = []
    for raw in parts[1:]:
        toks = raw.lower().split()
        if not toks:
            continue
        t = toks[0]
        if t in SHIFT_KINDS or t in EXT_KINDS:
            if ops and "imm" not in ops[-1]:
                ops[-1]["mod"] = t
                if len(toks) > 1 and toks[1].startswith("#"):
                    try:
                        ops[-1]["amt"] = int(toks[1][1:], 0)
                    except ValueError:
                        pass
            continue
        if t.startswith("#"):
            try:
                v = int(t[1:], 0)
            except ValueError:
                continue
            if ops and "imm" not in ops[-1] and "mod" in ops[-1] \
                    and ops[-1]["mod"] in SHIFT_KINDS \
                    and ops[-1].get("amt") is None:
                ops[-1]["amt"] = v
            else:
                ops.append({"imm": v})
            continue
        if t in ("xzr", "wzr", "sp", "wsp"):
            ops.append({"imm": 0})
            continue
        m = re.fullmatch(r"([xw])(\d+)", t)
        if m:
            reg = int(m.group(2))
            if reg > 30:
                ops.append({"imm": 0})
                continue
            ops.append({"reg": reg, "width32": m.group(1) == "w",
                        "mod": None, "amt": None})
            continue
        # 其它操作数（如寄存器列表/地址）不在 ALU 分支出现，忽略
    return ops


def apply_mod_vals(vals: Val3, op: dict) -> Val3:
    """对三路寄存器值应用 shift/extend 修饰（64 位口径）。"""
    mod = op.get("mod")
    if not mod:
        return vals
    amt = int(op.get("amt") or 0)
    out = []
    for v in vals:
        x = v & MASK64
        if mod == "lsl":
            r = (x << (amt & 63)) & MASK64
        elif mod == "lsr":
            r = x >> (amt & 63)
        elif mod == "asr":
            if x & (1 << 63):
                r = x >> (amt & 63) | ((~0 << (64 - (amt & 63))) & MASK64)
            else:
                r = x >> (amt & 63)
        elif mod == "ror":
            r = ((x >> (amt & 63)) | (x << ((64 - amt) & 63))) & MASK64
        elif mod == "uxtb":
            r = x & 0xFF
        elif mod == "uxth":
            r = x & 0xFFFF
        elif mod == "uxtw":
            r = x & 0xFFFFFFFF
        elif mod in ("sxtb", "sxth", "sxtw"):
            bits = {"sxtb": 8, "sxth": 16, "sxtw": 32}[mod]
            vv = x & ((1 << bits) - 1)
            if vv & (1 << (bits - 1)):
                vv -= 1 << bits
            r = vv & MASK64
        else:
            r = x
        out.append(r & MASK64)
    return (out[0], out[1], out[2])


class SliceBuilder3:
    def __init__(self, texts: List[str], max_nodes: int):
        self.texts = texts
        self.text_bytes = [t.encode("utf-8", errors="replace") for t in texts]
        self.max_nodes = max_nodes
        self.nodes: List[dict] = []
        self.tainted: Set[int] = set()
        self.reg_expr: Dict[int, int] = {}
        self.reg_val: Dict[int, Val3] = {}
        # addr -> (expr_id_or_None, byte_offset_in_expr, (b_a, b_b, b_c))
        self.mem_byte: Dict[int, Tuple[Optional[int], int, Tuple[int, int, int]]] = {}
        self.sym_leaves: Dict[Tuple[Any, ...], int] = {}
        self.value_index: Dict[Tuple[int, int, int], int] = {}
        self.leaf_aliases = 0
        self.sym_counter = 0
        self.align_errors = 0
        self.op_counter: collections.Counter = collections.Counter()
        self.leaf_counter: collections.Counter = collections.Counter()
        self.records = 0

    def add_node(self, op: str, args: List[Any], vals: Val3,
                 pc: int, step: int, insn: str, kind: str = "alu",
                 extra: Optional[dict] = None) -> int:
        idx = len(self.nodes)
        deps: Set[int] = set()
        for a in args:
            if isinstance(a, dict) and isinstance(a.get("v"), int):
                d = a["v"]
                if d in self.tainted:
                    deps.add(d)
        node = {
            "id": idx,
            "op": op,
            "args": args,
            "val_a": hex(vals[0] & MASK64),
            "val_b": hex(vals[1] & MASK64),
            "val_c": hex(vals[2] & MASK64),
            "vals": [hex(v & MASK64) for v in vals],
            "pc": hex(pc),
            "step": step,
            "insn": insn,
            "kind": kind,
            "deps": sorted(deps),
        }
        if extra:
            node.update(extra)
        self.nodes.append(node)
        if deps or op == "sym":
            self.tainted.add(idx)
            if op != "sym":
                self.value_index.setdefault(
                    tuple(v & MASK64 for v in vals), idx)
        return idx

    def sym_leaf(self, addrs: Val3, pc: int, vals: Val3, insn: str,
                 addr_expr: Optional[int] = None) -> int:
        raws = [(v & MASK64).to_bytes(8, "little") for v in vals]
        info = digest_info(raws, self.text_bytes)
        label = "digest[%d:%d]" % (info[0], info[1]) if info else None
        key = (addrs, label or "raw", pc, vals)
        if key in self.sym_leaves:
            existing = self.sym_leaves[key]
            if addr_expr is not None and self.nodes[existing].get("addr_expr") is None:
                self.nodes[existing]["addr_expr"] = addr_expr
                self.nodes[existing]["args"].append({"v": addr_expr})
            return existing
        if addr_expr is None and label is None:
            prev = self.value_index.get(tuple(v & MASK64 for v in vals))
            if prev is not None:
                self.leaf_aliases += 1
                return prev
        self.sym_counter += 1
        name = label or "mem@0x%x" % addrs[0]
        args: List[Any] = [name]
        if addr_expr is not None:
            args.append({"v": addr_expr})
        extra = {
            "addr": hex(addrs[0]), "addr_b": hex(addrs[1]),
            "addr_c": hex(addrs[2]), "symbol": name,
            "addr_expr": addr_expr,
        }
        if info is not None:
            extra["digest_offset"] = info[0]
            extra["digest_size"] = info[1]
        idx = self.add_node("sym", args, vals, pc, -1, insn,
                            kind="symbolic_leaf", extra=extra)
        self.sym_leaves[key] = idx
        self.leaf_counter[name] += 1
        return idx

    def const_or_leaf(self, vals: Val3, addrs: Val3, pc: int, insn: str,
                      addr_expr: Optional[int] = None) -> Optional[int]:
        """三路全同才返回 None（常量），否则建符号叶。"""
        if vals[0] == vals[1] == vals[2]:
            return None
        return self.sym_leaf(addrs, pc, vals, insn, addr_expr)

    def arg_for_reg(self, idx: int, vals: Val3, pc: int, insn: str) -> Any:
        if idx in self.reg_expr:
            return {"v": self.reg_expr[idx]}
        prev = self.reg_val.get(idx, vals)
        if not (prev[0] == prev[1] == prev[2]):
            leaf = self.sym_leaf(
                (0x10000000 + idx,) * 3, pc, prev,
                insn + " (reg x%d)" % idx)
            return {"v": leaf}
        return prev[0] & MASK64

    def set_reg(self, idx: int, expr: Optional[int], vals: Val3) -> None:
        if expr is None:
            self.reg_expr.pop(idx, None)
        else:
            self.reg_expr[idx] = expr
        self.reg_val[idx] = vals

    @staticmethod
    def write_val(writes: List[list], reg: int, s: int, old: int) -> int:
        """三路 trace 的 w 列表按“值变化才记录”裁剪，某一路可能缺该寄存器写；
        缺省时沿用该路旧值。"""
        for x in writes[s]:
            if int(x[0]) == reg:
                return int(x[2])
        return int(old)

    @staticmethod
    def write_vals(writes: List[list], reg: int,
                   old: Val3) -> Val3:
        return (SliceBuilder3.write_val(writes, reg, 0, old[0]),
                SliceBuilder3.write_val(writes, reg, 1, old[1]),
                SliceBuilder3.write_val(writes, reg, 2, old[2]))

    def mem_load(self, addr: int, size: int, vals: Val3,
                 pc: int, step: int, insn: str) -> Optional[int]:
        if size <= 0 or size > 16:
            return None
        exprs = set()
        offs = []
        calc = [0, 0, 0]
        mask = (1 << (8 * size)) - 1
        for i in range(size):
            rec = self.mem_byte.get(addr + i)
            if rec is None:
                return None
            e, off, b3 = rec
            exprs.add(e)
            offs.append(off)
            for s in range(3):
                calc[s] |= b3[s] << (8 * i)
        if any(calc[s] != (vals[s] & mask) for s in range(3)):
            return None
        if len(exprs) == 1:
            e = next(iter(exprs))
            if e is None:
                return None
            if offs != list(range(offs[0], offs[0] + size)):
                return None
            if offs[0] == 0 and size >= 8:
                return e
            if len(self.nodes) >= self.max_nodes:
                return None
            return self.add_node("extract", [{"v": e}, 8 * offs[0], 8 * size],
                                 vals, pc, step, insn, kind="partial_load")
        if len(self.nodes) + size * 3 >= self.max_nodes:
            return None
        parts = []
        for i in range(size):
            e, off, b3 = self.mem_byte[addr + i]
            v3 = tuple((vals[s] >> (8 * i)) & 0xFF for s in range(3))
            if e is None:
                if not (v3[0] == v3[1] == v3[2]):
                    leaf = self.const_or_leaf(v3, (addr + i,) * 3, pc, insn)
                    if leaf is None:
                        parts.append(v3[0])
                    else:
                        self.mem_byte[addr + i] = (leaf, 0, v3)
                        parts.append({"v": leaf})
                else:
                    parts.append(v3[0])
            else:
                b = self.add_node("extract", [{"v": e}, 8 * off, 8], v3,
                                  pc, step, insn, kind="combine_byte")
                parts.append({"v": b})
        cur = parts[0]
        for i in range(1, size):
            if isinstance(cur, int) and isinstance(parts[i], int):
                cur |= parts[i] << (8 * i)
            else:
                cur = {"v": self.add_node(
                    "combine", [cur, {"shift": 8 * i}, parts[i]],
                    tuple(vals[s] & ((1 << (8 * (i + 1))) - 1) for s in range(3)),
                    pc, step, insn, kind="combine_load")}
        return cur["v"] if isinstance(cur, dict) else cur

    def mem_store(self, addr: int, size: int, expr: Optional[int],
                  vals: Val3) -> None:
        if size <= 0 or size > 16:
            return
        for i in range(size):
            b3 = tuple((vals[s] >> (8 * i)) & 0xFF for s in range(3))
            self.mem_byte[addr + i] = (expr, i, b3)

    def process(self, a: dict, b: dict, c: dict) -> None:
        if (a.get("step") != b.get("step") or a.get("step") != c.get("step")
                or a.get("pc") != b.get("pc") or a.get("pc") != c.get("pc")
                or a.get("o") != b.get("o") or a.get("o") != c.get("o")):
            self.align_errors += 1
            return

        pc = int(a.get("pc", 0) or 0)
        step = int(a.get("step", -1) or -1)
        insn = str(a.get("o", "") or "")
        m = str(a.get("m", "") or "").lower()
        self.op_counter[m] += 1

        recs = (a, b, c)
        loads = [r.get("l") or [] for r in recs]
        stores = [r.get("s") or [] for r in recs]
        writes = [r.get("w") or [] for r in recs]

        if m == "dispatch_tail":
            for i in range(min(len(writes[0]), len(writes[1]), len(writes[2]))):
                r = int(writes[0][i][0])
                vals = (int(writes[0][i][2]), int(writes[1][i][2]),
                        int(writes[2][i][2]))
                if r > 30:
                    continue
                if vals[0] == vals[1] == vals[2]:
                    self.set_reg(r, None, vals)
                    continue
                prev = self.value_index.get(tuple(v & MASK64 for v in vals))
                if prev is not None:
                    self.leaf_aliases += 1
                    self.set_reg(r, prev, vals)
                else:
                    leaf = self.sym_leaf((0x10000000 + r,) * 3, pc, vals,
                                         "dispatch_tail x%d" % r)
                    self.set_reg(r, leaf, vals)
            return

        if m in LOAD_OPS:
            left = insn.split("[")[0]
            dest_regs: List[int] = []
            for gm in re.finditer(r"(?<![a-z0-9])([xw])(\d+)", left):
                ri = int(gm.group(2))
                if ri <= 30:
                    dest_regs.append(ri)
            if not dest_regs:
                first = reg_index(insn)
                if first is not None:
                    dest_regs = [first]
            dests = set(dest_regs)
            nload = min(len(loads[0]), len(loads[1]), len(loads[2]))
            for i in range(nload):
                addr = int(loads[0][i][0])
                addrs = (addr, int(loads[1][i][0]), int(loads[2][i][0]))
                size = int(loads[0][i][1])
                vals = (int(loads[0][i][2]), int(loads[1][i][2]),
                        int(loads[2][i][2]))
                addr_args: List[Any] = []
                addr_expr = None
                if len(set(addrs)) > 1 and len(self.nodes) < self.max_nodes:
                    for r in regs_of(insn):
                        if r in dests:
                            continue
                        pa = tuple(self.reg_val.get(r, (0, 0, 0)))
                        addr_args.append(self.arg_for_reg(r, pa, pc, insn))
                    if any(isinstance(x, dict) and x.get("v") in self.tainted
                           for x in addr_args):
                        addr_expr = self.add_node("add", addr_args, addrs,
                                                  pc, step, insn,
                                                  kind="address_expr")
                cached = self.mem_load(addr, size, vals, pc, step, insn)
                if cached is not None:
                    expr = cached
                else:
                    expr = self.const_or_leaf(vals, addrs, pc, insn, addr_expr)
                    if expr is not None and addr_expr is not None:
                        n = self.nodes[expr]
                        if n.get("addr_expr") is None:
                            n["addr_expr"] = addr_expr
                self.mem_store(addr, size, expr, vals)
                d = (dest_regs[i] if i < len(dest_regs)
                     else (dest_regs[-1] if dest_regs else None))
                if d is not None:
                    self.set_reg(d, expr, vals)
            return

        if m in STORE_OPS:
            # stp 等一条指令多个 store 时，每个元素对应各自源寄存器
            left = insn.split("[")[0]
            src_regs: List[int] = []
            for gm in re.finditer(r"(?<![a-z0-9])([xw])(\d+)", left):
                ri = int(gm.group(2))
                if ri <= 30:
                    src_regs.append(ri)
            nstore = min(len(stores[0]), len(stores[1]), len(stores[2]))
            for i in range(nstore):
                src = (src_regs[i] if i < len(src_regs)
                       else (src_regs[-1] if src_regs else None))
                addr = int(stores[0][i][0])
                addrs = (addr, int(stores[1][i][0]), int(stores[2][i][0]))
                size = int(stores[0][i][1])
                vals = tuple(int(stores[s][i][2]) for s in range(3))
                # 先看源寄存器是否已有结构性污点表达式：即使三路观测值恰好相同
                # （如进位 bit 在 A/B/C 同为 1），也必须保留表达式，不能按值折叠成常量。
                src_expr = None
                if src is not None:
                    if src in self.reg_expr:
                        src_expr = {"v": self.reg_expr[src]}
                    elif not (vals[0] == vals[1] == vals[2]):
                        src_expr = self.arg_for_reg(src, vals, pc, insn)
                if src_expr is not None:
                    expr = src_expr
                elif vals[0] == vals[1] == vals[2]:
                    self.mem_store(addr, size, None, vals)
                    continue
                else:
                    expr = {"v": self.sym_leaf(addrs, pc, vals, insn)}
                if isinstance(expr, dict):
                    node_id = int(expr["v"])
                    if len(self.nodes) < self.max_nodes:
                        node_id = self.add_node(
                            "mem", [expr], vals, pc, step, insn,
                            kind="tainted_store",
                            extra={"addr": hex(addr), "size": size,
                                   "mem_class": "heap_or_state"})
                    self.mem_store(addr, size, node_id, vals)
                else:
                    self.mem_store(addr, size, None, vals)
            return

        if m in SKIP_OPS:
            return

        if m in ALU_OPS or m.startswith("b."):
            if m.startswith("b."):
                return
            dests: Set[int] = set()
            first = reg_index(insn)
            if first is not None:
                dests.add(first)
            for s in range(3):
                for x in writes[s]:
                    dests.add(int(x[0]))
            ops = parse_alu_operands(insn)
            args = []
            for op in ops:
                if "imm" in op:
                    args.append(op["imm"])
                    continue
                r = int(op["reg"])
                pa = tuple(self.reg_val.get(r, (0, 0, 0)))
                a = self.arg_for_reg(r, pa, pc, insn)
                mod = op.get("mod")
                if not mod:
                    args.append(a)
                    continue
                if isinstance(a, int):
                    # 常量操作数：直接按修饰后的三路寄存器值判断
                    mv = apply_mod_vals((a, a, a), op)
                    args.append(mv[0])
                    continue
                mvals = apply_mod_vals(pa, op)
                if mod == "uxtw" or mod in ("uxtb", "uxth"):
                    mask = {"uxtw": 0xFFFFFFFF, "uxtb": 0xFF,
                            "uxth": 0xFFFF}[mod]
                    aid = self.add_node("and", [a, mask], mvals, pc, step,
                                        insn + " (%s)" % mod)
                else:
                    nargs: List[Any] = [a]
                    if mod in SHIFT_KINDS:
                        nargs.append(int(op.get("amt") or 0))
                    aid = self.add_node(mod, nargs, mvals, pc, step,
                                        insn + " (%s)" % mod)
                args.append({"v": aid})
            tainted_args = any(isinstance(x, dict) and x.get("v") in self.tainted
                               for x in args)
            expr = None
            if tainted_args and len(self.nodes) < self.max_nodes:
                d0 = min(dests) if dests else 0
                old0 = self.reg_val.get(d0, (0, 0, 0))
                vals = self.write_vals(writes, d0, old0)
                expr = self.add_node(m, args, vals, pc, step, insn)
            for d in dests:
                old = self.reg_val.get(d, (0, 0, 0))
                vals = self.write_vals(writes, d, old)
                self.set_reg(d, expr, vals)
            return

        regs_un = sorted({int(x[0]) for s in range(3) for x in writes[s]})
        if not regs_un:
            return
        for d in regs_un:
            old = self.reg_val.get(d, (0, 0, 0))
            vals = self.write_vals(writes, d, old)
            if not (vals[0] == vals[1] == vals[2]) and len(self.nodes) < self.max_nodes:
                expr = self.add_node("sym", ["unmodeled@0x%x" % pc], vals,
                                     pc, step, insn, kind="symbolic_leaf",
                                     extra={"addr": hex(pc),
                                            "symbol": "unmodeled@0x%x" % pc})
                self.set_reg(d, expr, vals)
            else:
                self.set_reg(d, None, vals)

    def report(self, nonces: List[bytes]) -> dict:
        candidates = []
        for node in self.nodes:
            if node["kind"] == "symbolic_leaf" or node["id"] not in self.tainted:
                continue
            raws = [int(node["vals"][s], 16).to_bytes(8, "little")
                    for s in range(3)]
            matched: Set[int] = set()
            for i in range(10):
                if all(any(raws[s][j] == nonces[s][i] for j in range(8))
                       for s in range(3)):
                    matched.add(i)
            if matched:
                candidates.append({
                    "id": node["id"], "step": node["step"],
                    "pc": node["pc"], "op": node["op"],
                    "vals": node["vals"],
                    "matched_nonce_bytes": sorted(matched),
                    "deps": node.get("deps", []),
                })
        candidates.sort(key=lambda x: (-len(x["matched_nonce_bytes"]), x["step"]))
        return {
            "records_processed": self.records,
            "align_errors": self.align_errors,
            "nodes": len(self.nodes),
            "tainted_nodes": len(self.tainted),
            "symbolic_leaves": self.sym_counter,
            "leaf_aliases": self.leaf_aliases,
            "leaf_labels": dict(self.leaf_counter.most_common(200)),
            "op_counter": dict(self.op_counter.most_common(30)),
            "nonce_candidates": candidates[:200],
            "nonce_candidate_count": len(candidates),
        }


def main() -> int:
    args = parse_args()
    texts = [load_sample(getattr(args, "sample_" + t)) for t in "abc"]
    nonces: List[bytes] = []
    try:
        import sys
        sys.path.insert(0, str(pathlib.Path(__file__).parent))
        import xsign_codec_taobao as codec
        for t in "abc":
            s = json.loads(pathlib.Path(getattr(args, "sample_" + t)).read_text(
                encoding="utf-8"))
            pa = bytes.fromhex(codec.decode(s["x-sign"])["normalized"])
            nonces.append(pa[11:21])
    except Exception as ex:
        print("[SYMSLICE3] nonce extraction failed: %s" % ex)
        nonces = [b""] * 3

    builder = SliceBuilder3(texts, args.max_nodes)
    with pathlib.Path(args.trace_a).open(encoding="utf-8") as fa, \
            pathlib.Path(args.trace_b).open(encoding="utf-8") as fb, \
            pathlib.Path(args.trace_c).open(encoding="utf-8") as fc:
        for i, (la, lb, lc) in enumerate(zip(fa, fb, fc)):
            if args.max_records and i >= args.max_records:
                break
            try:
                a, b, c = json.loads(la), json.loads(lb), json.loads(lc)
            except Exception:
                continue
            builder.process(a, b, c)
            builder.records = i + 1
            if args.progress and (i + 1) % args.progress == 0:
                print("[SYMSLICE3] records=%d nodes=%d tainted=%d sym=%d" %
                      (i + 1, len(builder.nodes), len(builder.tainted),
                       builder.sym_counter))
    report = builder.report(nonces)
    out = pathlib.Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    nodes_path = out.with_suffix(".nodes.json")
    nodes_path.write_text(json.dumps(builder.nodes, ensure_ascii=False),
                          encoding="utf-8")
    report["nonces"] = [n.hex() for n in nonces]
    report["trace_a"] = args.trace_a
    report["trace_b"] = args.trace_b
    report["trace_c"] = args.trace_c
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False),
                   encoding="utf-8")
    print("[SYMSLICE3] records=%d align_errors=%d nodes=%d tainted=%d sym=%d" %
          (report["records_processed"], report["align_errors"],
           report["nodes"], report["tainted_nodes"], report["symbolic_leaves"]))
    print("[SYMSLICE3] leaf_labels=%s" %
          json.dumps(report["leaf_labels"], ensure_ascii=False)[:1200])
    print("[SYMSLICE3] nonce_candidates=%d wrote=%s nodes=%s" %
          (report["nonce_candidate_count"], out, nodes_path))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

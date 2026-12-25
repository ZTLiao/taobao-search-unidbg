"""从 A/B 指令 trace 构造值流符号切片（first real producer 提取器）。

旧 avmp_dep_graph.py 的问题是：只要某个 load 没被单一 seed 地址标成符号，就把
现场值折叠成常量。A/B 稳态 dump 证明摘要输入片段会进入 x25/x27 和栈槽，
这些 load 必须作为符号叶子，而不是 A 样本专用常量。

本工具按 A/B 记录逐条对齐：
  - 同一条 load，若 A/B 读值不同且该地址没有更早的符号化 store，则创建符号叶子；
  - 同一条 store，若写值受符号影响，则把表达式挂到目标地址；
  - 后续 load 优先读取地址上的表达式，避免重复造叶子；
  - 寄存器、内存、ALU 全部按表达式传播，只保留受符号影响的节点。

输出是“符号切片”而不是最终 PROG：它用于确认 nonce 的 first real producer，
并给 avmp_prog_fold.py 提供不再含 A/B 不稳定常量的真实依赖链。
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


def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser()
    ap.add_argument("--trace-a", default="target/avmp-miku-seedL-A/insn-trace-full.jsonl")
    ap.add_argument("--trace-b", default="target/avmp-miku-seedL-B/insn-trace-full.jsonl")
    ap.add_argument("--sample-a", default="target/avmp-miku-seedL-A/sign-input.json")
    ap.add_argument("--sample-b", default="target/avmp-miku-seedL-B/sign-input.json")
    ap.add_argument("--out", default="target/avmp-symbolic-slice.json")
    ap.add_argument("--max-records", type=int, default=0, help="0=全部")
    ap.add_argument("--max-nodes", type=int, default=60000)
    ap.add_argument("--progress", type=int, default=500000)
    # 设备快照对齐：avmp_guided_replay.py 每步用 steps.bin 直接覆写
    # x25/x27/栈/帧, 该写入不经过 on_store; 若不同步, 符号切片会保留上一步
    # 的残留表达式, 直到某次 load 的实际快照值与残留值不符才被迫造新叶子。
    ap.add_argument("--steps-a", default="")
    ap.add_argument("--steps-b", default="")
    ap.add_argument("--reg-x25", type=lambda s: int(s, 0), default=0x40bee2a0)
    ap.add_argument("--reg-x27", type=lambda s: int(s, 0), default=0x40bee260)
    ap.add_argument("--frame-area", type=lambda s: int(s, 0), default=0x200000000)
    ap.add_argument("--stack-below", type=lambda s: int(s, 0), default=0x400)
    ap.add_argument("--step-rec", type=int, default=20800)
    return ap.parse_args()


def parse_int(value: Any) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, int):
        return value
    try:
        return int(str(value), 0)
    except (TypeError, ValueError):
        return None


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
        v = parse_int(m.group(1))
        if v is not None:
            out.append(v)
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


def digest_info(raw_a: bytes, raw_b: bytes, text_a: str,
                text_b: str) -> Optional[Tuple[int, int]]:
    """在摘要输入文本中定位 (raw_a, raw_b) 的同偏移字节片段。

    8 字节 load 往往只有低 4 字节落在摘要输入里、高 4 字节为尾零，
    因此从大到小尝试有效字节数 k，返回 (offset, k)。
    """
    if not text_a or not text_b:
        return None
    ba = text_a.encode("utf-8", errors="replace")
    bb = text_b.encode("utf-8", errors="replace")
    for k in range(8, 0, -1):
        # 高阶字节必须全零：8 字节计算值低位字节偶然等于摘要输入某字节时，
        # 不能把它标成 1 字节外部输入，否则 PROG 会把 8 字节状态折叠成常量。
        if any(raw_a[k:]) or any(raw_b[k:]):
            continue
        ra, rb = raw_a[:k], raw_b[:k]
        off_a = ba.find(ra)
        off_b = bb.find(rb)
        if off_a >= 0 and off_b >= 0 and off_a == off_b:
            return (off_a, k)
    return None


def digest_label(raw_a: bytes, raw_b: bytes, text_a: str, text_b: str) -> Optional[str]:
    info = digest_info(raw_a, raw_b, text_a, text_b)
    return "digest[%d:%d]" % (info[0], info[1]) if info else None


class SliceBuilder:
    def __init__(self, text_a: str, text_b: str, max_nodes: int):
        self.text_a = text_a
        self.text_b = text_b
        self.max_nodes = max_nodes
        self.nodes: List[dict] = []
        self.tainted: Set[int] = set()
        self.reg_expr: Dict[int, int] = {}
        self.reg_val: Dict[int, Tuple[int, int]] = {}
        # 字节级精确内存别名：addr -> (expr_id_or_None, byte_value_a)
        # 旧实现只按单地址键索引，partial load/store 会命中同地址但大小不同的
        # 表达式（0x68 被当成 0x60 传播）。逐字节记录后重叠写入自然失效。
        # addr -> (expr_id_or_None, byte_offset_in_expr, byte_value_a, byte_value_b)
        # 增加 B 侧字节值后，设备快照对齐可同时校验 A/B 两侧是否漂移。
        self.mem_byte: Dict[int, Tuple[Optional[int], int, int, int]] = {}
        self.sym_leaves: Dict[Tuple[int, str, int], int] = {}
        # (val_a, val_b) -> 最早算出该 64 位值的污点节点 id。
        # 设备快照对齐会在内存漂移时重造叶子，但同一个 128 位 A/B 观测值
        # 几乎必然是同一条白盒状态链上的重复出现，复用即可把链接回摘要输入。
        self.value_index: Dict[Tuple[int, int], int] = {}
        self.leaf_aliases = 0
        self.sym_counter = 0
        self.align_errors = 0
        self.sync_drops = 0
        self.sync_bytes = 0
        self.op_counter: collections.Counter = collections.Counter()
        self.leaf_counter: collections.Counter = collections.Counter()

    def add_node(self, op: str, args: List[Any], va: int, vb: int,
                 pc: int, step: int, insn: str, kind: str = "alu",
                 extra: Optional[dict] = None) -> int:
        idx = len(self.nodes)
        # 只记录直接依赖。此前把每个节点的传递闭包都写进 deps，
        # 7 万节点会产生 8.5GB 的 nodes.json，且下游抽取根本不需要闭包：
        # tainted 集合本身是单调的，直接依赖已足够判定传播。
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
            "val_a": hex(va & ((1 << 64) - 1)),
            "val_b": hex(vb & ((1 << 64) - 1)),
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
                self.value_index.setdefault((va & MASK64, vb & MASK64), idx)
        return idx

    def sym_leaf(self, addr: int, pc: int, va: int, vb: int, insn: str,
                 addr_expr: Optional[int] = None,
                 addr_b: Optional[int] = None) -> int:
        addr_b = addr if addr_b is None else addr_b
        raw_a = (va & ((1 << 64) - 1)).to_bytes(8, "little")
        raw_b = (vb & ((1 << 64) - 1)).to_bytes(8, "little")
        info = digest_info(raw_a, raw_b, self.text_a, self.text_b)
        label = "digest[%d:%d]" % (info[0], info[1]) if info else None
        # 必须把观测值纳入键：同一 x25 槽 / 同一 PC 在不同时刻会读出不同
        # A/B 值（如 step 4886 的 0x39/0x65 与 step 4898 的 0x00/0x31），
        # 只按地址+PC 缓存会把旧叶子错误复用到新值上。
        key = (addr, addr_b, label or "raw", pc, va, vb)
        if key in self.sym_leaves:
            existing = self.sym_leaves[key]
            if addr_expr is not None and self.nodes[existing].get("addr_expr") is None:
                self.nodes[existing]["addr_expr"] = addr_expr
                self.nodes[existing]["args"].append({"v": addr_expr})
            return existing
        # 快照对齐导致的重复叶子：若同一 128 位 A/B 值已由更早的污点节点
        # 算出，直接复用那个节点，避免白盒状态链在 x25 槽处断开。
        # TBL 查表叶子 (addr_expr 非空) 不参与，以保留 DEREF 换色语义。
        if addr_expr is None and label is None:
            prev = self.value_index.get((va & MASK64, vb & MASK64))
            if prev is not None:
                self.leaf_aliases += 1
                return prev
        self.sym_counter += 1
        name = label or "mem@0x%x" % addr
        args: List[Any] = [name]
        if addr_expr is not None:
            args.append({"v": addr_expr})
        extra = {"addr": hex(addr), "addr_b": hex(addr_b),
                 "symbol": name, "addr_expr": addr_expr}
        if info is not None:
            extra["digest_offset"] = info[0]
            extra["digest_size"] = info[1]
        idx = self.add_node("sym", args, va, vb, pc, -1, insn,
                            kind="symbolic_leaf", extra=extra)
        self.sym_leaves[key] = idx
        self.leaf_counter[name] += 1
        return idx

    def const_or_leaf(self, va: int, vb: int, addr: int, pc: int,
                      insn: str, addr_expr: Optional[int] = None,
                      addr_b: Optional[int] = None) -> Optional[int]:
        """返回表达式节点 id；稳定常量返回 None，常量值由调用方从 val 表取。"""
        if va != vb:
            return self.sym_leaf(addr, pc, va, vb, insn, addr_expr, addr_b)
        return None

    def arg_for_reg(self, idx: int, va: int, vb: int, pc: int,
                    insn: str) -> Any:
        if idx in self.reg_expr:
            return {"v": self.reg_expr[idx]}
        prev = self.reg_val.get(idx, (va, vb))
        if prev[0] != prev[1]:
            leaf = self.sym_leaf(0x10000000 + idx, pc, prev[0], prev[1],
                                 insn + " (reg x%d)" % idx)
            return {"v": leaf}
        return prev[0] & ((1 << 64) - 1)

    def set_reg(self, idx: int, expr: Optional[int], va: int, vb: int) -> None:
        if expr is None:
            self.reg_expr.pop(idx, None)
        else:
            self.reg_expr[idx] = expr
        self.reg_val[idx] = (va, vb)

    def mem_load(self, addr: int, size: int, va: int, vb: int,
                 pc: int, step: int, insn: str) -> Optional[int]:
        """返回覆盖该 load 的符号表达式 id；确认 A/B 具体值一致才复用。

        部分读取（如 4B word 存储后读 1B）必须生成 extract(expr, 8*k, 8*size)，
        否则整 word 表达式会被误当成单字节值，导致 0x5ef7d5e7 被当成 0xd5。
        """
        if size <= 0 or size > 16:
            return None
        exprs = set()
        offs = []
        val = val_b = 0
        for i in range(size):
            rec = self.mem_byte.get(addr + i)
            if rec is None:
                return None
            e, off, bv, bvb = rec
            exprs.add(e)
            offs.append(off)
            val |= bv << (8 * i)
            val_b |= bvb << (8 * i)
        mask = (1 << (8 * size)) - 1
        if val != (va & mask) or val_b != (vb & mask):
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
                                 va, vb, pc, step, insn, kind="partial_load")
        # 混合表达式的字节拼接：按字节 extract 后左移并 orr 重组。
        # 关键：常量字节如果 A/B 不同，它本身就是一个符号字节，不能硬编码
        # 成 A 样本值；否则单字节覆盖 x25 槽后 B 侧会整链算错。
        if len(self.nodes) + size * 3 >= self.max_nodes:
            return None
        parts = []
        for i in range(size):
            e, off, _, _ = self.mem_byte[addr + i]
            ba, bb = (va >> (8 * i)) & 0xFF, (vb >> (8 * i)) & 0xFF
            if e is None:
                if ba != bb:
                    leaf = self.const_or_leaf(ba, bb, addr + i, pc, insn)
                    if leaf is None:
                        parts.append(ba)
                    else:
                        self.mem_byte[addr + i] = (leaf, 0, ba, bb)
                        parts.append({"v": leaf})
                else:
                    parts.append(ba)
            else:
                b = self.add_node("extract", [{"v": e}, 8 * off, 8],
                                  ba, bb,
                                  pc, step, insn, kind="combine_byte")
                parts.append({"v": b})
        cur = parts[0]
        for i in range(1, size):
            if isinstance(cur, int) and isinstance(parts[i], int):
                cur |= parts[i] << (8 * i)
            else:
                cur = {"v": self.add_node(
                    "combine", [cur, {"shift": 8 * i}, parts[i]],
                    va & ((1 << (8 * (i + 1))) - 1),
                    vb & ((1 << (8 * (i + 1))) - 1),
                    pc, step, insn, kind="combine_load")}
        return cur["v"] if isinstance(cur, dict) else cur

    def mem_store(self, addr: int, size: int, expr: Optional[int],
                  va: int, vb: int) -> None:
        if size <= 0 or size > 16:
            return
        for i in range(size):
            self.mem_byte[addr + i] = (
                expr, i, (va >> (8 * i)) & 0xFF, (vb >> (8 * i)) & 0xFF)

    def sync_snapshot_region(self, base: int, raw_a: bytes, raw_b: bytes) -> None:
        """用设备快照校正字节级别名表，丢弃与设备不一致的残留表达式。"""
        n = min(len(raw_a), len(raw_b))
        for i in range(n):
            addr = base + i
            ba, bb = raw_a[i], raw_b[i]
            rec = self.mem_byte.get(addr)
            if rec is None:
                continue
            self.sync_bytes += 1
            if rec[2] != ba or rec[3] != bb:
                self.mem_byte[addr] = (None, 0, ba, bb)
                self.sync_drops += 1

    def process(self, a: dict, b: dict) -> None:
        if (a.get("step") != b.get("step") or a.get("pc") != b.get("pc")
                or a.get("o") != b.get("o")):
            self.align_errors += 1
            return

        pc = int(a.get("pc", 0) or 0)
        step = int(a.get("step", -1) or -1)
        insn = str(a.get("o", "") or "")
        m = str(a.get("m", "") or "").lower()
        self.op_counter[m] += 1

        loads_a = a.get("l") or []
        loads_b = b.get("l") or []
        stores_a = a.get("s") or []
        stores_b = b.get("s") or []
        writes_a = a.get("w") or []
        writes_b = b.get("w") or []

        if m == "dispatch_tail":
            # 设备 tail 跳板对 GPR 的写：由 avmp_trace_gpr_align.py 按
            # steps.bin 快照补记，A/B 逐条配对。优先复用已计算值，避免
            # 把同一白盒状态字重复造叶。
            for wa, wb in zip(writes_a, writes_b):
                r, va, vb = int(wa[0]), int(wa[2]), int(wb[2])
                if r > 30:
                    continue
                if va == vb:
                    self.set_reg(r, None, va, vb)
                    continue
                prev = self.value_index.get((va & MASK64, vb & MASK64))
                if prev is not None:
                    self.leaf_aliases += 1
                    self.set_reg(r, prev, va, vb)
                else:
                    leaf = self.sym_leaf(0x10000000 + r, pc, va, vb,
                                         "dispatch_tail x%d" % r)
                    self.set_reg(r, leaf, va, vb)
            return

        if m in LOAD_OPS:
            dests = {int(x[0]) for x in writes_a}
            if not dests:
                first = reg_index(insn)
                if first is not None:
                    dests = {first}
            for i, la in enumerate(loads_a):
                if i >= len(loads_b):
                    break
                lb = loads_b[i]
                addr, size = int(la[0]), int(la[1])
                addr_b = int(lb[0])
                va, vb = int(la[2]), int(lb[2])
                # 地址表达式：TBL 查表的关键。A/B 读到的字符不同，往往不是
                # 表里的内容变了，而是 c434 派生出的索引不同。
                #
                # 关键校准：只有 A/B 实际读取地址不同（addr != addr_b）时才
                # 说明索引受符号影响。静态缓冲区（c434 字节、MD5 中间态、
                # 栈槽）的地址 A/B 恒等，此前对这些 load 也构造 addr_expr，
                # 把恰好污点的 pc 寄存器误当成地址项，使 12 个 TBL 索引被
                # 虚假地挂到整条早期 MD5 链上。
                addr_args: List[Any] = []
                addr_expr = None
                if addr != addr_b and len(self.nodes) < self.max_nodes:
                    for r in regs_of(insn):
                        if r in dests:
                            continue
                        pa_, pb_ = self.reg_val.get(r, (0, 0))
                        addr_args.append(self.arg_for_reg(r, pa_, pb_, pc, insn))
                    if any(isinstance(x, dict) and x.get("v") in self.tainted
                           for x in addr_args):
                        addr_expr = self.add_node("add", addr_args, addr, addr_b,
                                                  pc, step, insn,
                                                  kind="address_expr",
                                                  extra={"addr_b": hex(addr_b)})
                cached = self.mem_load(addr, size, va, vb, pc, step, insn)
                if cached is not None:
                    expr = cached
                else:
                    expr = self.const_or_leaf(va, vb, addr, pc, insn, addr_expr)
                    if expr is not None and addr_expr is not None:
                        n = self.nodes[expr]
                        if n.get("addr_expr") is None:
                            n["addr_expr"] = addr_expr
                            n["addr_b"] = hex(addr_b)
                self.mem_store(addr, size, expr, va, vb)
                # ldp / ld1 等多载荷指令：第 i 个载荷写入第 i 个目标寄存器。
                # 旧实现把最后一个载荷的值广播给所有 dests，导致早期链寄存器错位。
                if len(writes_a) == len(loads_a) and len(writes_b) == len(loads_b):
                    d = int(writes_a[i][0])
                    self.set_reg(d, expr, int(writes_a[i][2]), int(writes_b[i][2]))
                else:
                    for d in dests:
                        self.set_reg(d, expr, va, vb)
            return

        if m in STORE_OPS:
            src = reg_index(insn)
            for i, sa in enumerate(stores_a):
                if i >= len(stores_b):
                    break
                sb = stores_b[i]
                addr, size = int(sa[0]), int(sa[1])
                va, vb = int(sa[2]), int(sb[2])
                if va == vb:
                    # A/B 写值完全相同：即便源寄存器残留早期阶段的污点表达式，
                    # 这条 store 也不可能传播 A/B 差异。此前对它建 mem 节点会把
                    # 早期 MD5 输入链的假依赖一路带进 c434 后的 TBL 索引链。
                    self.mem_store(addr, size, None, va, vb)
                    continue
                if src is not None:
                    expr = self.arg_for_reg(src, va, vb, pc, insn)
                else:
                    expr = {"v": self.sym_leaf(addr, pc, va, vb, insn, None,
                                               int(sb[0]))}
                if isinstance(expr, dict):
                    node_id = int(expr["v"])
                    if len(self.nodes) < self.max_nodes:
                        node_id = self.add_node(
                            "mem", [expr], va, vb, pc, step, insn,
                            kind="tainted_store",
                            extra={"addr": hex(addr), "size": size,
                                   "mem_class": "heap_or_state"})
                    self.mem_store(addr, size, node_id, va, vb)
                else:
                    self.mem_store(addr, size, None, va, vb)
            return

        if m in SKIP_OPS:
            return

        if m in ALU_OPS or m.startswith("b."):
            dests = {int(x[0]) for x in writes_a}
            if not dests and m in ALU_OPS:
                first = reg_index(insn)
                if first is not None:
                    dests = {first}
            src_regs = [r for r in regs_of(insn) if r not in dests]
            args: List[Any] = []
            for r in src_regs:
                va, vb = self.reg_val.get(r, (0, 0))
                args.append(self.arg_for_reg(r, va, vb, pc, insn))
            for imm in imms_of(insn):
                args.append(imm)
            tainted_args = any(isinstance(x, dict) and x.get("v") in self.tainted
                               for x in args)
            expr = None
            if tainted_args and len(self.nodes) < self.max_nodes:
                va = int(writes_a[0][2]) if writes_a else 0
                vb = int(writes_b[0][2]) if writes_b else 0
                expr = self.add_node(m, args, va, vb, pc, step, insn)
            for d in dests:
                va = int(writes_a[0][2]) if writes_a else self.reg_val.get(d, (0, 0))[0]
                vb = int(writes_b[0][2]) if writes_b else self.reg_val.get(d, (0, 0))[1]
                self.set_reg(d, expr, va, vb)
            return

        # 未建模指令：如果它改写寄存器且 A/B 写值不同，保守地造符号叶子，
        # 避免把真实差异误折叠成常量。
        for i, wa in enumerate(writes_a):
            if i >= len(writes_b):
                break
            d = int(wa[0])
            va, vb = int(wa[2]), int(writes_b[i][2])
            if va != vb and len(self.nodes) < self.max_nodes:
                expr = self.add_node("sym", ["unmodeled@0x%x" % pc], va, vb,
                                     pc, step, insn, kind="symbolic_leaf",
                                     extra={"addr": hex(pc), "symbol": "unmodeled@0x%x" % pc})
                self.set_reg(d, expr, va, vb)
            else:
                self.set_reg(d, None, va, vb)

    def report(self, nonce_a: bytes, nonce_b: bytes) -> dict:
        candidates = []
        for node in self.nodes:
            if node["kind"] == "symbolic_leaf" or node["id"] not in self.tainted:
                continue
            va = int(node["val_a"], 16)
            vb = int(node["val_b"], 16)
            ba = va.to_bytes(8, "little")
            bb = vb.to_bytes(8, "little")
            matched: Set[int] = set()
            for i in range(10):
                na, nb = nonce_a[i], nonce_b[i]
                if any(ba[j] == na and bb[j] == nb for j in range(8)):
                    matched.add(i)
            if matched:
                candidates.append({
                    "id": node["id"],
                    "step": node["step"],
                    "pc": node["pc"],
                    "op": node["op"],
                    "insn": node["insn"],
                    "val_a": node["val_a"],
                    "val_b": node["val_b"],
                    "matched_nonce_bytes": sorted(matched),
                    "deps": node.get("deps", []),
                })
        candidates.sort(key=lambda x: (-len(x["matched_nonce_bytes"]), x["step"]))
        return {
            "records_processed": getattr(self, "records", 0),
            "align_errors": self.align_errors,
            "nodes": len(self.nodes),
            "tainted_nodes": len(self.tainted),
            "symbolic_leaves": self.sym_counter,
            "leaf_labels": dict(self.leaf_counter.most_common(200)),
            "op_counter": dict(self.op_counter.most_common(30)),
            "nonce_candidates": candidates[:200],
            "nonce_candidate_count": len(candidates),
        }


class SnapshotSync:
    """在每个 step 边界按设备 steps.bin 校正符号切片的字节别名表。

    avmp_guided_replay.py 每步开头把 x25/x27/栈/帧从设备快照直接写回内存，
    这些写入没有 on_store 事件。若切片器不感知，残留表达式会跨步污染，
    直到某次 load 的快照值与残留字节不符才被动造新叶子。
    """

    STEP_X25 = 0x1000
    STEP_X27 = 0x1000
    STEP_FRAME = 0x40
    STEP_GPRS = 31 * 8
    STEP_SP = 8
    STEP_STACK = 0x3000

    def __init__(self, args: argparse.Namespace):
        self.enabled = bool(args.steps_a and args.steps_b)
        self.fa = self.fb = None
        self.step_rec = args.step_rec
        self.reg_x25 = args.reg_x25
        self.reg_x27 = args.reg_x27
        self.frame_area = args.frame_area
        self.stack_below = args.stack_below
        if self.enabled:
            self.fa = open(args.steps_a, "rb")
            self.fb = open(args.steps_b, "rb")
        self.last_step = -1

    def sync(self, builder: "SliceBuilder", step: int) -> None:
        if not self.enabled or step <= self.last_step or step < 0:
            return
        self.last_step = step
        off = step * self.step_rec
        self.fa.seek(off)
        self.fb.seek(off)
        sa = self.fa.read(self.step_rec)
        sb = self.fb.read(self.step_rec)
        if len(sa) < self.step_rec or len(sb) < self.step_rec:
            return
        o27 = self.STEP_X25
        oframe = o27 + self.STEP_X27
        ogpr = oframe + self.STEP_FRAME
        osp = ogpr + self.STEP_GPRS
        ostack = osp + self.STEP_SP
        builder.sync_snapshot_region(
            self.reg_x25, sa[0:o27], sb[0:o27])
        builder.sync_snapshot_region(
            self.reg_x27, sa[o27:oframe], sb[o27:oframe])
        # frame 快照落在 frame_area + row["frame"]（逐 step 变动），并且
        # frame 的每次读/写都经过 on_load/on_store，故不在此处固定基址同步。
        sp = int.from_bytes(sa[osp:ostack], "little")
        stack_base = (sp - self.stack_below) & 0xffffffffffffffff
        builder.sync_snapshot_region(
            stack_base, sa[ostack:ostack + self.STEP_STACK],
            sb[ostack:ostack + self.STEP_STACK])

    def close(self) -> None:
        if self.fa is not None:
            self.fa.close()
        if self.fb is not None:
            self.fb.close()


def main() -> int:
    args = parse_args()
    text_a = load_sample(args.sample_a)
    text_b = load_sample(args.sample_b)

    try:
        import sys
        sys.path.insert(0, str(pathlib.Path(__file__).parent))
        import xsign_codec_taobao as codec
        sample_a = json.loads(pathlib.Path(args.sample_a).read_text(encoding="utf-8"))
        sample_b = json.loads(pathlib.Path(args.sample_b).read_text(encoding="utf-8"))
        pa = bytes.fromhex(codec.decode(sample_a["x-sign"])["normalized"])
        pb = bytes.fromhex(codec.decode(sample_b["x-sign"])["normalized"])
        nonce_a, nonce_b = pa[11:21], pb[11:21]
    except Exception as ex:
        print("[SYMSLICE] nonce extraction failed: %s" % ex)
        nonce_a = nonce_b = b""

    builder = SliceBuilder(text_a, text_b, args.max_nodes)
    syncer = SnapshotSync(args)
    try:
        with pathlib.Path(args.trace_a).open(encoding="utf-8") as fa, \
                pathlib.Path(args.trace_b).open(encoding="utf-8") as fb:
            for i, (la, lb) in enumerate(zip(fa, fb)):
                if args.max_records and i >= args.max_records:
                    break
                try:
                    a, b = json.loads(la), json.loads(lb)
                except Exception:
                    continue
                syncer.sync(builder, int(a.get("step", -1)))
                builder.process(a, b)
                builder.records = i + 1
                if args.progress and (i + 1) % args.progress == 0:
                    print("[SYMSLICE] records=%d nodes=%d tainted=%d sym=%d "
                          "sync_drops=%d" %
                          (i + 1, len(builder.nodes), len(builder.tainted),
                           builder.sym_counter, builder.sync_drops))
    finally:
        syncer.close()

    report = builder.report(nonce_a, nonce_b)
    report["snapshot_sync"] = syncer.enabled
    report["sync_bytes"] = builder.sync_bytes
    report["sync_drops"] = builder.sync_drops
    report["leaf_aliases"] = builder.leaf_aliases
    report["nonce_a"] = nonce_a.hex()
    report["nonce_b"] = nonce_b.hex()
    report["trace_a"] = args.trace_a
    report["trace_b"] = args.trace_b

    out = pathlib.Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    # 节点单独落盘，避免 report 过大；report 保留候选索引。
    nodes_path = out.with_suffix(".nodes.json")
    nodes_path.write_text(json.dumps(builder.nodes, ensure_ascii=False),
                          encoding="utf-8")
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False),
                   encoding="utf-8")

    print("[SYMSLICE] records=%d align_errors=%d nodes=%d tainted=%d sym=%d" %
          (report["records_processed"], report["align_errors"],
           report["nodes"], report["tainted_nodes"], report["symbolic_leaves"]))
    print("[SYMSLICE] leaf_labels=%s" %
          json.dumps(report["leaf_labels"], ensure_ascii=False)[:1200])
    print("[SYMSLICE] nonce_candidates=%d wrote=%s nodes=%s" %
          (report["nonce_candidate_count"], out, nodes_path))
    for c in report["nonce_candidates"][:12]:
        print("  id=%d step=%d pc=%s op=%s bytes=%s valA=%s" %
              (c["id"], c["step"], c["pc"], c["op"],
               c["matched_nonce_bytes"], c["val_a"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

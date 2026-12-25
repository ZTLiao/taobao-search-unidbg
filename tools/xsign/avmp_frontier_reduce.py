"""以设备 A/B trace 实测值为准，对 x25 前沿状态字做反向数据流归约。

full13 符号切片已把 12 个动态 sign 字符精确复现到 380 节点 PROG，但仍有
6 个 x25 前沿状态字（0x40bee350 x4 / 0x40bee368 / 0x40bee2b0）未归约到
a1 + appended 摘要输入。离线解释器与设备内存在少量字节偏差，直接延长符号
传播会引入大量单字节伪叶子；本工具改用设备 A/B trace 的实测写值建立一次
性索引，再做 O(log n) 反向数据流查询：

    (r, val_a, val_b) -> [(step, idx)]          寄存器写索引
    (val_a, val_b)    -> [(step, idx, addr)]    8 字节内存写索引

设备每步把 x25 整体从 steps.bin 恢复，故同一 64 位值常被搬到别的槽；
索引按值而非按地址查找，自然穿透 snapshot 搬运。终止条件是命中摘要输入
缓冲区 digestInputAddr..+digestInputLen。
"""

from __future__ import annotations

import argparse
import bisect
import json
import pathlib
import pickle
import re
import sys
from typing import Any, Dict, List, Optional, Set, Tuple

MASK64 = (1 << 64) - 1
REG_RE = re.compile(r"\b([xwbqhsd])(\d+)\b")
LOAD_OPS = {"ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrsw", "ldp",
            "ldur", "ldurb", "ldurh", "ldursb", "ldursh",
            "ldar", "ldarb", "ldarh", "ld1"}
ALU_OPS = {"add", "adds", "sub", "subs", "and", "ands", "orr", "orrs",
           "eor", "eors", "eon", "bic", "bics", "orn", "lsl", "lsr", "asr",
           "ror", "mul", "mneg", "smull", "umull", "sdiv", "udiv",
           "smulh", "umulh", "madd", "msub", "smaddl", "umaddl",
           "smsubl", "umsubl", "mvn", "neg", "negs", "sxtb", "sxth",
           "sxtw", "uxtb", "uxth", "ubfx", "ubfiz", "sbfx", "bfi",
           "bfxil", "extr", "clz", "rbit", "rev", "rev16", "rev32",
           "lslv", "lsrv", "asrv", "rorv", "cset", "csetm", "mov",
           "movz", "movn", "movk", "adr", "adrp", "uxtw"}


def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser()
    ap.add_argument("--trace-a", default="target/avmp-miku-full-A/insn-trace-full.jsonl")
    ap.add_argument("--trace-b", default="target/avmp-miku-full-B/insn-trace-full.jsonl")
    ap.add_argument("--sample-a", default="target/avmp-dump-full-A/sign-input.json")
    ap.add_argument("--sample-b", default="target/avmp-dump-full-B/sign-input.json")
    ap.add_argument("--nodes", default="target/avmp-symbolic-slice-full13.nodes.json")
    ap.add_argument("--index", default="target/avmp-device-write-index.pkl")
    ap.add_argument("--rebuild-index", action="store_true")
    ap.add_argument("--out", default="target/xsign-frontier-reduce.json")
    ap.add_argument("--max-depth", type=int, default=600)
    ap.add_argument("--mode", choices=["reg", "mem"], default="mem",
                    help="mem=仅用设备内存真值 l/s + x25 快照（推荐）；reg=含 GPR w")
    return ap.parse_args()


class TraceReader:
    GPR_OFF = 0x2040
    GPR_N = 31
    STEP_REC = 20800

    def __init__(self, path: str, steps_bin: str = ""):
        self.path = path
        self.starts: List[int] = []
        self.steps: List[int] = []
        self.fh = open(path, "rb")
        self.cache: Dict[int, List[dict]] = {}
        self.reg_cache: Dict[int, List[Tuple[int, ...]]] = {}
        self.steps_fh = open(steps_bin, "rb") if steps_bin else None
        off = 0
        last = -1
        for line in self.fh:
            if line.startswith(b'{"step":'):
                end = line.find(b',', 8)
                try:
                    st = int(line[8:end])
                except ValueError:
                    st = last
            else:
                st = last
            if st != last:
                self.starts.append(off)
                self.steps.append(st)
                last = st
            off += len(line)

    def step(self, s: int) -> List[dict]:
        if s in self.cache:
            return self.cache[s]
        i = bisect.bisect_left(self.steps, s)
        if i >= len(self.steps) or self.steps[i] != s:
            return []
        end = self.starts[i + 1] if i + 1 < len(self.starts) else None
        self.fh.seek(self.starts[i])
        data = self.fh.read(end - self.starts[i]) if end else self.fh.read()
        out = [json.loads(line) for line in data.splitlines()]
        if len(self.cache) > 300:
            self.cache.clear()
        self.cache[s] = out
        return out

    def reg_state(self, s: int) -> List[Tuple[int, ...]]:
        """step s 起始 GPR 快照 + 前序 w 重放 -> 每条指令执行前的寄存器值。"""
        if s in self.reg_cache:
            return self.reg_cache[s]
        recs = self.step(s)
        if self.steps_fh is not None:
            self.steps_fh.seek(s * self.STEP_REC + self.GPR_OFF)
            raw = self.steps_fh.read(self.GPR_N * 8)
            regs = [int.from_bytes(raw[i * 8:i * 8 + 8], "little")
                    for i in range(self.GPR_N)]
        else:
            regs = [0] * self.GPR_N
        states = [tuple(regs)]
        for rec in recs:
            for w in rec.get("w") or []:
                if w[0] < self.GPR_N:
                    regs[w[0]] = w[2]
            states.append(tuple(regs))
        if len(self.reg_cache) > 200:
            self.reg_cache.clear()
        self.reg_cache[s] = states
        return states

    def close(self) -> None:
        self.fh.close()
        if self.steps_fh is not None:
            self.steps_fh.close()


class DeviceValueIndex:
    def __init__(self, path_a: str, path_b: str, cache: str, rebuild: bool):
        self.reg_writes: Dict[Tuple[int, int, int], List[Tuple[int, int]]] = {}
        self.mem_stores: Dict[Tuple[int, int], List[Tuple[int, int, int]]] = {}
        if not rebuild and pathlib.Path(cache).exists():
            with open(cache, "rb") as fh:
                self.reg_writes, self.mem_stores = pickle.load(fh)
            print("[INDEX] loaded %s reg_keys=%d mem_keys=%d" %
                  (cache, len(self.reg_writes), len(self.mem_stores)))
            return
        fa, fb = open(path_a, "rb"), open(path_b, "rb")
        step = -1
        idx = 0
        for la, lb in zip(fa, fb):
            a, b = json.loads(la), json.loads(lb)
            if a["step"] != step:
                step = a["step"]
                idx = 0
            for wa, wb in zip(a.get("w") or [], b.get("w") or []):
                va, vb = wa[2], wb[2]
                if va != vb:
                    self.reg_writes.setdefault((wa[0], va, vb), []).append(
                        (step, idx))
            for sa, sb in zip(a.get("s") or [], b.get("s") or []):
                if sa[1] == 8 and sa[2] != sb[2]:
                    self.mem_stores.setdefault((sa[2], sb[2]), []).append(
                        (step, idx, sa[0]))
            idx += 1
        fa.close()
        fb.close()
        pathlib.Path(cache).parent.mkdir(parents=True, exist_ok=True)
        with open(cache, "wb") as fh:
            pickle.dump((self.reg_writes, self.mem_stores), fh,
                        protocol=pickle.HIGHEST_PROTOCOL)
        print("[INDEX] built %s reg_keys=%d mem_keys=%d" %
              (cache, len(self.reg_writes), len(self.mem_stores)))

    def reg_def(self, r: int, s: int, idx: int,
                va: int, vb: int) -> Optional[Tuple[int, int]]:
        lst = self.reg_writes.get((r, va, vb))
        if not lst:
            return None
        pos = bisect.bisect_left(lst, (s, idx)) - 1
        return lst[pos] if pos >= 0 else None

    def store_before(self, va: int, vb: int, s: int, idx: int,
                     addr: Optional[int] = None,
                     x25_only: bool = False) -> Optional[Tuple[int, int, int]]:
        lst = self.mem_stores.get((va, vb))
        if not lst:
            return None
        pos = bisect.bisect_left(lst, (s, idx, 1 << 62)) - 1
        while pos >= 0:
            st, ix, ad = lst[pos]
            if addr is None or ad == addr:
                if not x25_only or 0x40bee2a0 <= ad < 0x40bee3a0:
                    return (st, ix, ad)
            pos -= 1
        return None


class Reducer:
    def __init__(self, ra: TraceReader, rb: TraceReader,
                 index: DeviceValueIndex,
                 digest_a: str, digest_b: str,
                 digest_addr: int, digest_len: int,
                 max_depth: int):
        self.ra, self.rb, self.index = ra, rb, index
        self.digest_a = digest_a.encode("utf-8", errors="replace")
        self.digest_b = digest_b.encode("utf-8", errors="replace")
        self.digest_addr = digest_addr
        self.digest_len = digest_len
        self.max_depth = max_depth
        self.mode = "mem"
        self.nodes: Dict[Tuple[Any, ...], dict] = {}
        self.active: Set[Tuple[Any, ...]] = set()
        self.digest_leaves: Set[int] = set()
        self.other_leaves: Set[str] = set()

    def key(self, kind: str, *args: Any) -> Tuple[Any, ...]:
        return (kind,) + args

    def add(self, key: Tuple[Any, ...], kind: str, **kw: Any) -> Tuple[Any, ...]:
        if key not in self.nodes:
            rec = {"kind": kind}
            rec.update(kw)
            self.nodes[key] = rec
        return key

    def digest_offset(self, addr: int, va: int, vb: int) -> Optional[int]:
        if not (self.digest_addr <= addr < self.digest_addr + self.digest_len):
            return None
        off = addr - self.digest_addr
        rawa = (va & MASK64).to_bytes(8, "little")
        rawb = (vb & MASK64).to_bytes(8, "little")
        oa = self.digest_a.find(rawa)
        ob = self.digest_b.find(rawb)
        if oa >= 0 and ob >= 0 and oa == ob:
            self.digest_leaves.add(off)
            return off
        if 0 <= off < min(len(self.digest_a), len(self.digest_b)):
            self.digest_leaves.add(off)
            return off
        return None

    def resolve_reg(self, r: int, s: int, idx: int,
                    va: int, vb: int, depth: int) -> Optional[Tuple[Any, ...]]:
        if depth > self.max_depth:
            self.other_leaves.add("max_depth@reg%d" % r)
            return None
        d = self.index.reg_def(r, s, idx, va, vb)
        if d is None:
            self.other_leaves.add("no_reg_def@x%d@step%d" % (r, s))
            return None
        return self.resolve_insn(d[0], d[1], depth + 1)

    def resolve_mem(self, addr: int, va: int, vb: int,
                    s: int, idx: int, depth: int) -> Optional[Tuple[Any, ...]]:
        if depth > self.max_depth:
            self.other_leaves.add("max_depth@mem@0x%x" % addr)
            return None
        off = self.digest_offset(addr, va, vb)
        if off is not None:
            return self.add(self.key("digest", off), "digest", offset=off)
        hit = self.index.store_before(va, vb, s, idx, addr=addr)
        if hit is None and 0x40bee2a0 <= addr < 0x40bee3a0:
            hit = self.index.store_before(va, vb, s, idx, x25_only=True)
        if hit is None:
            self.other_leaves.add("no_store@0x%x@step%d" % (addr, s))
            return None
        st, ix, _ = hit
        a = self.ra.step(st)[ix]
        k = self.key("store", st, ix)
        if k in self.active:
            self.other_leaves.add("cycle@step%d" % st)
            return self.add(self.key("cycle", k), "leaf",
                            label="cycle@step%d" % st)
        if k in self.nodes:
            return k
        self.add(k, "insn", step=st, idx=ix, pc=hex(a.get("pc", 0)),
                 m=a.get("m"), o=a.get("o"), deps=[], depth=depth)
        if self.mode == "reg":
            m = re.match(r"^\s*([xwbqhsd])(\d+)\b", a.get("o", ""))
            if not m:
                self.other_leaves.add("store_no_src@step%d" % st)
                return k
            deps = [self.resolve_reg(int(m.group(2)), st, ix, va, vb, depth + 1)]
            self.nodes[k]["deps"] = [d for d in deps if d is not None]
            return k
        # memory-only：设备每步 GPR 由快照重置，w 不是设备真值；只沿
        # 同一步 store 之前的 A/B 差异 load 传播依赖（x25/栈/摘要输入）。
        self.active.add(k)
        deps: List[Tuple[Any, ...]] = []
        try:
            recs_a = self.ra.step(st)[:ix]
            recs_b = self.rb.step(st)[:ix]
            seen_loads: Set[Tuple[int, int, int]] = set()
            for j, (ra_, rb_) in enumerate(zip(recs_a, recs_b)):
                for la, lb in zip(ra_.get("l") or [], rb_.get("l") or []):
                    laddr, size, lva = la
                    lvb = lb[2]
                    if lva == lvb or size not in (1, 2, 4, 8):
                        continue
                    sig = (laddr, lva, lvb)
                    if sig in seen_loads:
                        continue
                    seen_loads.add(sig)
                    od = self.digest_offset(laddr, lva, lvb)
                    if od is not None:
                        deps.append(self.add(self.key("digest", od), "digest",
                                             offset=od))
                    elif (0x40bee2a0 <= laddr < 0x40bee3a0
                          or 0xbffff000 <= laddr < 0xc0000000):
                        dep = self.resolve_mem(laddr, lva, lvb, st, j, depth + 1)
                        if dep is not None:
                            deps.append(dep)
        finally:
            self.active.discard(k)
        if not deps:
            # 源寄存器由更早一步的 x25 值经 GPR 快照携带而来：按值回连到
            # 最近一次写出同 (val_a, val_b) 的 x25 store。
            prev = self.index.store_before(va, vb, st, ix, x25_only=True)
            if prev is not None:
                dep = self.resolve_mem(prev[2], va, vb, st, ix, depth + 1)
                if dep is not None:
                    deps.append(dep)
        self.nodes[k]["deps"] = deps
        return k

    def resolve_insn(self, s: int, idx: int, depth: int) -> Optional[Tuple[Any, ...]]:
        if depth > self.max_depth:
            self.other_leaves.add("max_depth@insn@step%d" % s)
            return None
        a = self.ra.step(s)[idx]
        b = self.rb.step(s)[idx]
        m = (a.get("m") or "").lower()
        o = a.get("o") or ""
        key = self.key("insn", s, idx)
        if key in self.active:
            self.other_leaves.add("cycle@step%d" % s)
            return self.add(self.key("cycle", key), "leaf",
                            label="cycle@step%d" % s)
        if key in self.nodes:
            return key
        self.add(key, "insn", step=s, idx=idx, pc=hex(a.get("pc", 0)),
                 m=m, o=o, deps=[], depth=depth)
        deps: List[Tuple[Any, ...]] = []
        self.active.add(key)
        try:
            if m in LOAD_OPS:
                for la, lb in zip(a.get("l") or [], b.get("l") or []):
                    addr, size, va = la
                    vb = lb[2]
                    if va == vb:
                        continue
                    d = self.digest_offset(addr, va, vb)
                    if d is not None:
                        deps.append(self.add(self.key("digest", d), "digest",
                                             offset=d))
                    elif lb[0] == addr:
                        dep = self.resolve_mem(addr, va, vb, s, idx, depth + 1)
                        if dep is not None:
                            deps.append(dep)
                    else:
                        self.other_leaves.add("addr_diff@0x%x/0x%x@step%d" %
                                              (addr, lb[0], s))
            elif m in ALU_OPS:
                dests = {int(w[0]) for w in (a.get("w") or [])}
                pre_a = self.ra.reg_state(s)[idx]
                pre_b = self.rb.reg_state(s)[idx]
                for r in sorted({int(x.group(2)) for x in REG_RE.finditer(o)
                                 if int(x.group(2)) <= 30} - dests):
                    va, vb = pre_a[r], pre_b[r]
                    if va == vb:
                        continue
                    dep = self.resolve_reg(r, s, idx, va, vb, depth + 1)
                    if dep is not None:
                        deps.append(dep)
            else:
                self.other_leaves.add("unmodeled:%s@step%d" % (m, s))
        finally:
            self.active.discard(key)
        self.nodes[key]["deps"] = deps
        return key


def main() -> int:
    sys.setrecursionlimit(30000)
    args = parse_args()
    sa = json.loads(pathlib.Path(args.sample_a).read_text(encoding="utf-8"))
    sb = json.loads(pathlib.Path(args.sample_b).read_text(encoding="utf-8"))
    sys.path.insert(0, str(pathlib.Path(__file__).parent))
    import avmp_prog_extract as ex
    nodes_all = json.loads(pathlib.Path(args.nodes).read_text(encoding="utf-8"))
    outs = ex.find_outputs(nodes_all, [sa["x-sign"], sb["x-sign"]])
    ids = ex.collect(nodes_all, [o["id"] for o in outs])

    idx = DeviceValueIndex(args.trace_a, args.trace_b, args.index,
                           args.rebuild_index)
    ra = TraceReader(args.trace_a,
                     str(pathlib.Path(args.trace_a).parent / "steps.bin"))
    rb = TraceReader(args.trace_b,
                     str(pathlib.Path(args.trace_b).parent / "steps.bin"))
    try:
        red = Reducer(ra, rb, idx, sa["a1"] + sa["appended"],
                      sb["a1"] + sb["appended"],
                      int(sa["digestInputAddr"], 0),
                      int(sa["digestInputLen"]), args.max_depth)
        red.mode = args.mode
        targets = [nodes_all[i] for i in sorted(ids)
                   if nodes_all[i].get("op") == "sym"
                   and not str(nodes_all[i].get("addr", "")).startswith("0x41fd40")]
        results = []
        seen = set()
        for n in targets:
            addr = int(n["addr"], 0)
            va, vb = int(n["val_a"], 16), int(n["val_b"], 16)
            if (addr, va, vb) in seen:
                continue
            seen.add((addr, va, vb))
            first_user = min((nodes_all[i]["step"] for i in ids
                              if any(isinstance(a, dict)
                                     and a.get("v") == n["id"]
                                     for a in nodes_all[i].get("args", []))
                              and nodes_all[i].get("step", -1) >= 0),
                             default=55401)
            off = red.digest_offset(addr, va, vb)
            k = (red.add(red.key("digest", off), "digest", offset=off)
                 if off is not None else
                 red.resolve_mem(addr, va, vb, first_user + 1, 0, 0))
            dig, oth = set(), set()

            def collect_leaves(node, seen_nodes=None):
                if seen_nodes is None:
                    seen_nodes = set()
                if node in seen_nodes:
                    return
                seen_nodes.add(node)
                rec = red.nodes.get(node)
                if not rec:
                    return
                if rec["kind"] == "digest":
                    dig.add(rec["offset"])
                elif rec["kind"] == "insn":
                    for d in rec.get("deps", []):
                        collect_leaves(d, seen_nodes)
                elif rec["kind"] == "leaf":
                    oth.add(rec["label"])

            collect_leaves(k)
            results.append({"addr": hex(addr), "val_a": hex(va),
                            "val_b": hex(vb), "digest_offsets": sorted(dig),
                            "other_leaves": sorted(oth),
                            "root": list(k) if k else None})
        res = {
            "targets": results,
            "digest_leaves": sorted(red.digest_leaves),
            "other_leaves": sorted(red.other_leaves)[:200],
            "other_leaf_count": len(red.other_leaves),
            "graph_nodes": len(red.nodes),
        }
        pathlib.Path(args.out).write_text(
            json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
        print("[REDUCE] targets=%d graph_nodes=%d digest_leaves=%d other=%d" %
              (len(results), len(red.nodes),
               len(red.digest_leaves), len(red.other_leaves)))
        for r in results:
            print("  %s A=%s B=%s digest_offsets=%s other=%s" %
                  (r["addr"], r["val_a"], r["val_b"],
                   r["digest_offsets"][:12], r["other_leaves"][:4]))
    finally:
        ra.close()
        rb.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

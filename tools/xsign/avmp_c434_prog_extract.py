#!/usr/bin/env python3
"""从 AVMP 内 MD5 输出点（c434 16B）开始做三路符号切片，抽取文章式 c434→x-sign PROG。

看雪 292631 的模型是 `in` 只读 c434 的 16 字节（算法唯一输入）。
此前本项目的 PROG 是 `input_mode=digest_input`，从 a1||APPENDED 的 734B 摘要输入
开始切片，MD5 与固定 APPENDED 被常量折叠进 PROG，因而不能对任意 c434 出签。

本工具在 finalT A/B/C 对齐指令 trace 中定位到 MD5 输出点：
  step 27329/27332/27335/27338 把 c434 的 4 个小端字写入 0x40cbee80..0x40cbee8f，
  之后到 step 55357 仅由这 16B 驱动白盒变换并写出 13 个动态 x-sign 字符。
因此从 step 27339 起重新做三路值流切片，并把 c434 缓冲区预置为 4 个 `in` 叶节点，
即可得到只依赖 c434 16B 的直线 PROG（与文章模型严格同构）。

用法：
  python tools/avmp_c434_prog_extract.py \
      --trace-a target/avmp-miku-finalT-A/insn-trace-aligned.jsonl \
      --trace-b target/avmp-miku-finalT-B/insn-trace-aligned.jsonl \
      --trace-c target/avmp-miku-finalT-C/insn-trace-aligned3.jsonl \
      --sample-a target/finalT-A/sign-input.json \
      --sample-b target/finalT-B/sign-input.json \
      --sample-c target/finalT-C/sign-input.json \
      --out target/xsign-prog-c434-finalT.json
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import pathlib
import re
import sys
from typing import Any, Dict, List, Optional, Set, Tuple

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import avmp_prog_extract as ape
import avmp_symbolic_slice3 as sl
import pure_xsign_generator as pxg

MASK64 = (1 << 64) - 1
C434_ADDR = 1087106528          # 0x40cbee80
START_STEP = 27339              # c434 4 个小端字全部写完后的第一条指令
SKIP_LINES = 14999700           # 直接跳过 MD5 段（三路 trace 行号一致）


def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser()
    ap.add_argument("--trace-a", default="target/avmp-miku-finalT-A/insn-trace-aligned.jsonl")
    ap.add_argument("--trace-b", default="target/avmp-miku-finalT-B/insn-trace-aligned.jsonl")
    ap.add_argument("--trace-c", default="target/avmp-miku-finalT-C/insn-trace-aligned3.jsonl")
    ap.add_argument("--sample-a", default="target/finalT-A/sign-input.json")
    ap.add_argument("--sample-b", default="target/finalT-B/sign-input.json")
    ap.add_argument("--sample-c", default="target/finalT-C/sign-input.json")
    ap.add_argument("--c434-addr", type=lambda s: int(s, 0), default=C434_ADDR)
    ap.add_argument("--start-step", type=int, default=START_STEP)
    ap.add_argument("--skip-lines", type=int, default=SKIP_LINES)
    ap.add_argument("--max-records", type=int, default=0)
    ap.add_argument("--max-nodes", type=int, default=300000)
    ap.add_argument("--progress", type=int, default=1000000)
    ap.add_argument("--out", default="target/xsign-prog-c434-finalT.json")
    return ap.parse_args()


class C434SliceBuilder(sl.SliceBuilder3):
    """以 c434 16B 为唯一外部输入的三路切片器。"""

    def __init__(self, cs: List[bytes], tbl_base: int, tbl_size: int, max_nodes: int):
        super().__init__([""] * 3, max_nodes)
        self.cs = cs
        self.tbl_base = tbl_base
        self.tbl_size = tbl_size
        self.c434_nodes: Dict[Tuple[int, int], int] = {}
        self.external_leaves: collections.Counter = collections.Counter()
        self.c434_leaf_reuse = 0

    def c434_index(self) -> Dict[Tuple[int, int, int], Tuple[int, int]]:
        idx: Dict[Tuple[int, int, int], Tuple[int, int]] = {}
        for size in (4, 2, 1, 8):
            for off in range(0, 16 - size + 1):
                key = tuple(int.from_bytes(c[off:off + size], "little") for c in self.cs)
                if len(set(key)) == 1:
                    continue
                if key not in idx or size > idx[key][1]:
                    idx[key] = (off, size)
        return idx

    def c434_node(self, off: int, size: int, vals: Tuple[int, int, int],
                  pc: int, step: int, insn: str) -> int:
        key = (off, size)
        if key in self.c434_nodes:
            self.c434_leaf_reuse += 1
            return self.c434_nodes[key]
        node = self.add_node(
            "sym", ["c434[%d:%d]" % (off, size), {"in": off, "size": size}],
            vals, pc, step, insn, kind="c434_input",
            extra={"symbol": "c434[%d:%d]" % (off, size),
                   "digest_offset": off, "digest_size": size,
                   "c434_off": off, "c434_size": size})
        self.c434_nodes[key] = node
        return node

    def sym_leaf(self, addrs, pc, vals, insn, addr_expr=None) -> int:
        t = tuple(v & MASK64 for v in vals)
        addr = int(addrs[0])
        # 1) c434 缓冲区内的直接读取：按地址偏移定位，避免同值碰撞
        if self.c434_addr <= addr < self.c434_addr + 16:
            return self.c434_node(addr - self.c434_addr, 1, vals, pc, -1, insn)
        # 2) 已物化的 c434 拷贝：按三路值唯一匹配 c434[off:off+size]
        hit = self.c434_idx.get(t)
        if hit is not None and addr_expr is None:
            return self.c434_node(hit[0], hit[1], vals, pc, -1, insn)
        # 3) TBL 间接查表：保留原 sym 叶（PROG 抽取器会转成 memld）
        if addr_expr is not None and self.tbl_base <= addr < self.tbl_base + self.tbl_size:
            return super().sym_leaf(addrs, pc, vals, insn, addr_expr)
        # 4) 其它非 c434 差异：记录后按原逻辑建叶，便于审计是否还有外部输入
        self.external_leaves["%s@0x%x" % (insn.split()[0] if insn else "?", pc)] += 1
        return super().sym_leaf(addrs, pc, vals, insn, addr_expr)

    def seed_c434(self, c434_addr: int) -> None:
        self.c434_addr = c434_addr
        self.c434_idx = self.c434_index()
        for off in range(0, 16, 4):
            vals = tuple(int.from_bytes(c[off:off + 4], "little") for c in self.cs)
            node = self.c434_node(off, 4, vals, 0, -1, "seed c434[%d:4]" % off)
            for i in range(4):
                b3 = tuple((c[off + i]) for c in self.cs)
                self.mem_byte[c434_addr + off + i] = (node, i, b3)


def main() -> int:
    args = parse_args()
    samples = [json.loads(pathlib.Path(getattr(args, "sample_" + t)).read_text(encoding="utf-8"))
               for t in "abc"]
    cs = [bytes.fromhex(s["c434"]) for s in samples]
    signs = [s["x-sign"] for s in samples]
    tbl_path = pathlib.Path(args.sample_a).parent / "signtab.bin"
    tbl = tbl_path.read_bytes()
    tbl_base = 0x41fd4000

    builder = C434SliceBuilder(cs, tbl_base, len(tbl), args.max_nodes)
    builder.seed_c434(args.c434_addr)

    with pathlib.Path(args.trace_a).open(encoding="utf-8") as fa, \
            pathlib.Path(args.trace_b).open(encoding="utf-8") as fb, \
            pathlib.Path(args.trace_c).open(encoding="utf-8") as fc:
        for _ in range(args.skip_lines):
            for f in (fa, fb, fc):
                if not f.readline():
                    break
        print("[C434] skipped %d lines" % args.skip_lines, flush=True)
        for i, (la, lb, lc) in enumerate(zip(fa, fb, fc)):
            if args.max_records and i >= args.max_records:
                break
            try:
                a, b, c = json.loads(la), json.loads(lb), json.loads(lc)
            except Exception:
                continue
            if int(a.get("step", -1) or -1) < args.start_step:
                continue
            builder.process(a, b, c)
            builder.records = i + 1
            if args.progress and (i + 1) % args.progress == 0:
                print("[C434] records=%d step=%s nodes=%d tainted=%d ext=%d" %
                      (i + 1, a.get("step"), len(builder.nodes),
                       len(builder.tainted), sum(builder.external_leaves.values())),
                      flush=True)

    print("[C434] done records=%d align_errors=%d nodes=%d tainted=%d c434_leaves=%d reuse=%d ext=%s" %
          (builder.records, builder.align_errors, len(builder.nodes),
           len(builder.tainted), len(builder.c434_nodes), builder.c434_leaf_reuse,
           dict(builder.external_leaves.most_common(20))), flush=True)

    # OUT 节点识别：复用 extractor 的 find_outputs
    outs = ape.find_outputs(builder.nodes, signs)
    extra_out = []
    for n in builder.nodes:
        if n.get("op") != "sym" or n.get("kind") != "c434_input":
            continue
        extra_out.append(n["id"])
    print("[C434] outputs=%d %s" %
          (len(outs), [(o["sign_index"],) + tuple(o["val_" + t] for t in "abc")
                       for o in outs[:20]]), flush=True)
    if not outs:
        return 2

    # 先把 c434 叶子转换成 `in` 节点（文章模型），再后向切片并转为直线 PROG
    for n in builder.nodes:
        if n.get("op") == "sym" and n.get("kind") == "c434_input":
            off, size = int(n["c434_off"]), int(n["c434_size"])
            n["op"] = "in"
            n["args"] = [{"in": off, "size": size}]

    roots = [o["id"] for o in outs]
    ids = ape.collect(builder.nodes, roots)
    ordered = sorted(ids)
    by_id = {n["id"]: n for n in builder.nodes}
    prog: List[dict] = []
    id_map: Dict[int, int] = {}
    unsupported: List[dict] = []
    for old in ordered:
        n = by_id[old]
        op = n.get("op")
        addr = ape.parse_int(n["addr"]) if n.get("addr") else None
        is_tbl = (op == "sym" and n.get("addr_expr") is not None
                  and addr is not None and tbl_base <= addr < tbl_base + len(tbl))
        if op == "in":
            step = {"op": "in",
                    "args": [{"in": int(n["args"][0]["in"]),
                              "size": int(n["args"][0]["size"])}],
                    "old_id": old, "pc": n.get("pc"), "step": n.get("step"),
                    "insn": n.get("insn"), "kind": "c434_input",
                    "symbol": n.get("symbol")}
        elif is_tbl:
            ae = id_map.get(int(n["addr_expr"]))
            if ae is None:
                unsupported.append({"id": old, "op": "sym", "reason": "addr_expr_not_in_slice"})
                continue
            step = {"op": "memld", "args": [{"v": ae}, 1],
                    "old_id": old, "pc": n.get("pc"), "step": n.get("step"),
                    "insn": n.get("insn"), "kind": "tbl_lookup",
                    "tbl_addr": n.get("addr")}
        elif op in ("mem", "extract", "combine") or op in ape.ALU_MAP:
            step_args = []
            missing = False
            for a in n.get("args", []):
                if isinstance(a, dict) and isinstance(a.get("v"), int):
                    if a["v"] not in id_map:
                        missing = True
                        break
                    step_args.append({"v": id_map[a["v"]]})
                else:
                    step_args.append(a)
            if missing:
                unsupported.append({"id": old, "op": op, "reason": "missing_dep"})
                continue
            insn = n.get("insn", "")
            width = 32 if re.match(r"^\s*w\d+", insn or "") else 64
            if op == "mem":
                step = {"op": "orr", "args": [step_args[0] if step_args else 0, 0],
                        "width": width, "old_id": old, "pc": n.get("pc"),
                        "step": n.get("step"), "insn": insn, "kind": "move"}
            else:
                step = {"op": ape.ALU_MAP.get(op, op), "args": step_args,
                        "width": width, "old_id": old, "pc": n.get("pc"),
                        "step": n.get("step"), "insn": insn}
        else:
            unsupported.append({"id": old, "op": op, "kind": n.get("kind")})
            continue
        id_map[old] = len(prog)
        prog.append(step)

    in_nodes = [st["args"][0] for st in prog if st["op"] == "in"]
    print("[C434] prog_nodes=%d unsupported=%d in=%s" %
          (len(prog), len(unsupported), json.dumps(in_nodes, ensure_ascii=False)), flush=True)
    all_vals = [ape.evaluate(prog, c, tbl, tbl_base) for c in cs]
    matches = [0] * 3
    out_entries = []
    for o in outs:
        idx = id_map.get(o["id"])
        if idx is None:
            continue
        for j in range(3):
            matches[j] += int(chr(all_vals[j][idx] & 0xFF) == o["val_" + "abc"[j]])
        out_entries.append([idx, o["sign_index"]])
    print("[C434] matches A=%d/%d B=%d/%d C=%d/%d" %
          (matches[0], len(outs), matches[1], len(outs), matches[2], len(outs)), flush=True)

    xtmpl = list(signs[0])
    for o in outs:
        xtmpl[o["sign_index"]] = "."
    ready = bool(outs) and all(m == len(outs) for m in matches) and not unsupported
    asset = {
        "version": "SG-6.8.260901-taobao-10.69.10-c434",
        "signature_ready": ready,
        "reason": ("A/B/C 三路 c434→x-sign 逐字节匹配" if ready
                   else "c434 符号切片尚未闭环"),
        "c434_base": hex(args.c434_addr),
        "input_mode": "c434",
        "input_len": 16,
        "expected_appended_sha256": hashlib.sha256(samples[0]["appended"].encode("utf-8")).hexdigest(),
        "expected_t": int(samples[0]["t"]),
        "tbl_base": hex(tbl_base),
        "tbl": tbl.hex(),
        "prog": prog,
        "out": out_entries,
        "xtmpl": "".join(xtmpl),
        "validation": {
            "sample_" + t: {"c434": cs[j].hex(), "x_sign": signs[j],
                            "matched": matches[j], "total": len(outs)}
            for j, t in enumerate("abc")
        },
        "slice_stats": {
            "start_step": args.start_step, "records": builder.records,
            "align_errors": builder.align_errors, "slice_nodes": len(ids),
            "external_leaves": dict(builder.external_leaves.most_common(20)),
        },
        "unsupported": unsupported[:50],
    }
    p = pathlib.Path(args.out)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(asset, ensure_ascii=False), encoding="utf-8")
    nodes_path = p.with_suffix(".nodes.json")
    nodes_path.write_text(json.dumps(builder.nodes, ensure_ascii=False), encoding="utf-8")
    print("[C434] wrote %s signature_ready=%s" % (p, ready), flush=True)
    return 0 if ready else 2


if __name__ == "__main__":
    raise SystemExit(main())

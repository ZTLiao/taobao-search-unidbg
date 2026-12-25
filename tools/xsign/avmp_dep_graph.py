"""从 AVMP 指令级 trace 构建依赖图并输出 PROG/TBL 候选。

当前 c434 在 native 内被立即变换，dump 中找不到连续字节。因此本工具支持两种种子：
  1) --seed-c434：按 c434 字节/字匹配 trace 中的 load/store 值（当前版本命中 0）。
  2) --state-a/--state-b：按同进程 A/B 首帧状态差分，把差异槽作为符号种子。

输出是“依赖传播后的 PROG 候选”，不是最终可签名资产；PROG 节点保留原始 ARM64
mnemonic，后续需要折叠到 pure_xsign_generator 支持的 op 集合。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
from collections import Counter
from typing import Dict, List, Optional, Set, Tuple

REG_RE = re.compile(r"\b([xwbqhsd])(\d+)\b")


def parse_args():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trace", default="target/avmp-miku-A/insn-trace-full.jsonl")
    ap.add_argument("--trace-b", default=None)
    ap.add_argument("--vminit", default="target/avmp-miku-A/vminit.txt")
    ap.add_argument("--state-a", default=None)
    ap.add_argument("--state-b", default=None)
    ap.add_argument("--seed-c434", default=None)
    ap.add_argument("--seed-addr", nargs="*", type=lambda s: int(s, 0), default=[],
                    help="显式符号源地址（A/B trace 首差 load 的地址）")
    ap.add_argument("--digest-symbols", default=None,
                    help="摘要输入元数据(sign-input.json 或 md5-input-symbols.json)")
    ap.add_argument("--digest-input-addr", default=None,
                    help="摘要输入首地址；直接读取该窗口的访存会被标成 digest")
    ap.add_argument("--digest-input-len", type=int, default=0)
    ap.add_argument("--tbl-base", default="0x40301cbc")
    ap.add_argument("--tbl-size", type=int, default=0x400)
    ap.add_argument("--steps", type=int, default=0, help="0=全部")
    ap.add_argument("--max-prog", type=int, default=50000)
    ap.add_argument("--out", default="target/avmp-dep-prog.json")
    return ap.parse_args()


def load_vminit(path: pathlib.Path) -> Dict[str, int]:
    out = {}
    if not path.exists():
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("ENTRY "):
            e = json.loads(line.split(" ", 1)[1])
            for k in ("x21", "x23", "x25", "x27"):
                out[k] = int(e[k], 16)
    return out


def load_digest_symbols(path: Optional[str]) -> Optional[dict]:
    """把摘要输入元数据转换成可审计的符号起点。

    sign-input.json 含 a1/appended/c434；md5-input-symbols.json 含逐字节 symbols。
    两者都先用标准 MD5 复核 c434，避免把未经校验的输入接进依赖图。
    """
    if not path:
        return None
    p = pathlib.Path(path)
    if not p.exists():
        return None
    data = json.loads(p.read_text(encoding="utf-8"))
    a1 = data.get("a1") or ""
    appended = data.get("appended") or ""
    c434 = data.get("c434") or ""
    if not (a1 and appended and c434):
        return None
    raw = (a1 + appended).encode("utf-8")
    actual = hashlib.md5(raw).hexdigest()
    if actual != c434:
        print(f"[DIGEST] c434 mismatch: meta={c434} computed={actual}")
        return None
    regions = []
    pos = 0
    for name, text in (("a1", a1), ("sep1", "&"),
                       ("mini", None), ("sep2", "&&"), ("sgext", None)):
        if name == "mini":
            text = appended[1:appended.find("&&", 1)] if "&&" in appended[1:] else ""
        elif name == "sgext":
            idx = appended.find("&&", 1)
            text = appended[idx + 2:] if idx >= 0 else ""
        regions.append((name, pos, len(text)))
        pos += len(text)
    symbols = []
    for name, start, count in regions:
        for i in range(count):
            off = start + i
            symbols.append({"off": off, "region": name, "index": i,
                            "val": raw[off] if off < len(raw) else 0})
    return {
        "source": str(path),
        "c434": c434,
        "digestInputAddr": data.get("digestInputAddr"),
        "digestInputLen": len(raw),
        "verified": True,
        "regions": [{"region": n, "start": s, "len": l} for n, s, l in regions],
        "symbols": symbols,
    }


def state_diff_seeds(path_a: Optional[str], path_b: Optional[str],
                     vm: Dict[str, int]) -> Tuple[Set[int], List[dict]]:
    if not path_a or not path_b:
        return set(), []
    a = pathlib.Path(path_a).read_bytes()
    b = pathlib.Path(path_b).read_bytes()
    x25, x27 = vm.get("x25", 0), vm.get("x27", 0)
    seeds: Set[int] = set()
    info = []
    for base, name in ((x25, "x25"), (x27, "x27")):
        if not base:
            continue
        for off in range(0, 0x1000, 8):
            va = int.from_bytes(a[off:off + 8], "little")
            vb = int.from_bytes(b[off:off + 8], "little")
            if va != vb:
                addr = base + off
                seeds.add(addr)
                info.append({"region": name, "off": hex(off), "addr": hex(addr),
                             "a": hex(va), "b": hex(vb)})
    return seeds, info


def c434_seeds(c434: Optional[str], trace: pathlib.Path) -> Set[int]:
    if not c434:
        return set()
    raw = bytes.fromhex(c434)
    words = set()
    for i in range(0, len(raw) - 3, 4):
        words.add(int.from_bytes(raw[i:i + 4], "little"))
        words.add(int.from_bytes(raw[i:i + 4], "big"))
    out: Set[int] = set()
    for line in trace.open(encoding="utf-8"):
        r = json.loads(line)
        for kind in ("l", "s"):
            for addr, size, val in r.get(kind, []):
                if any((val & 0xffffffff) == w or ((val >> 32) & 0xffffffff) == w
                       for w in words):
                    out.add(addr)
    return out


def operand_regs(op_str: str) -> List[int]:
    out = []
    for m in REG_RE.finditer(op_str or ""):
        width, idx = m.group(1), int(m.group(2))
        if idx > 30:
            continue
        out.append(idx)
    return out


def parse_int(value) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, int):
        return value
    try:
        return int(str(value), 0)
    except (TypeError, ValueError):
        return None


def build(trace: pathlib.Path, seeds: Set[int], args) -> dict:
    tbl_base = parse_int(args.tbl_base) or 0
    tbl_hi = tbl_base + max(0, int(args.tbl_size or 0))
    digest_base = parse_int(args.digest_input_addr)
    digest_hi = None
    if digest_base is not None and int(args.digest_input_len or 0) > 0:
        digest_hi = digest_base + int(args.digest_input_len)

    reg_node: Dict[int, int] = {}
    mem_node: Dict[int, int] = {}
    tainted: Set[int] = set()
    prog_index: Dict[int, int] = {}
    prog: List[dict] = []
    const_counter: Counter = Counter()
    op_counter: Counter = Counter()
    seed_hits: Counter = Counter()
    mem_classes: Counter = Counter()
    tbl_offset_hits: Counter = Counter()
    digest_hits: Counter = Counter()
    step_seen = set()

    def mem_class(addr: int) -> str:
        if addr in seeds:
            return "seed"
        if tbl_base and tbl_base <= addr < tbl_hi:
            return "tbl"
        if digest_hi is not None and digest_base is not None and digest_base <= addr < digest_hi:
            return "digest"
        return "state"

    for line_no, line in enumerate(trace.open(encoding="utf-8"), 1):
        if line_no % 100000 == 0:
            print(f"[DEP] lines={line_no} prog={len(prog)}")
        try:
            r = json.loads(line)
        except Exception:
            continue
        step = int(r.get("step", -1))
        if args.steps and step >= args.steps:
            break
        step_seen.add(step)

        deps: List[int] = []
        deps.extend(reg_node.get(i, -1) for i in operand_regs(r.get("o", "")))
        deps = [d for d in deps if d != -1]
        load_meta: List[dict] = []

        # 读访存：种子 / 摘要输入 / TBL 常量 / 普通状态四类分开标记。
        for addr, size, val in r.get("l", []):
            cls = mem_class(addr)
            mem_classes[cls] += 1
            meta = {"addr": hex(addr), "size": int(size), "val": hex(val),
                    "class": cls}
            if cls == "tbl":
                meta["tbl_offset"] = hex(addr - tbl_base)
                tbl_offset_hits[hex(addr - tbl_base)] += 1
            elif cls == "digest":
                digest_hits[hex(addr - digest_base)] += 1
            elif cls == "seed":
                seed_hits[hex(addr)] += 1
            load_meta.append(meta)
            if cls == "seed":
                deps.append(-100)
            elif cls == "digest":
                deps.append(-101)
            else:
                deps.append(mem_node.get(addr, -1))
        deps = [d for d in deps if d != -1]

        def arg_of(d: int) -> dict:
            if d == -100:
                return {"in": "c434"}
            if d == -101:
                return {"in": "digest"}
            if d in prog_index:
                return {"v": prog_index[d]}
            return {"v": d}

        # 写寄存器：deps 决定新节点是否受符号影响。
        for idx, before, after in r.get("w", []):
            hit = (-100 in deps) or (-101 in deps) or any(d in tainted for d in deps)
            node = -(line_no * 100 + int(idx) + 1)
            if hit:
                tainted.add(node)
                if len(prog) < args.max_prog:
                    prog_index[node] = len(prog)
                    prog.append({
                        "op": r.get("m"),
                        "args": [arg_of(d) for d in deps],
                        "loads": load_meta,
                        "pc": hex(r.get("pc", 0)),
                        "step": step,
                        "insn": r.get("o", ""),
                        "reg": int(idx),
                        "val": hex(after),
                        "seed": -100 in deps,
                        "digest": -101 in deps,
                    })
            else:
                const_counter[r.get("m", "?")] += 1
            reg_node[int(idx)] = node

        # 写内存：把表达式版本挂到地址上。
        for addr, size, val in r.get("s", []):
            hit = (-100 in deps) or (-101 in deps) or any(d in tainted for d in deps) or addr in seeds
            node = -(line_no * 100 + 50 + int(addr) % 100)
            if hit:
                tainted.add(node)
                if len(prog) < args.max_prog:
                    prog_index[node] = len(prog)
                    prog.append({
                        "op": "mem",
                        "args": [arg_of(d) for d in deps],
                        "loads": load_meta,
                        "pc": hex(r.get("pc", 0)),
                        "step": step,
                        "insn": r.get("o", ""),
                        "addr": hex(addr),
                        "size": int(size),
                        "val": hex(val),
                        "mem_class": mem_class(addr),
                    })
            mem_node[addr] = node
            op_counter[r.get("m", "?")] += 1

    return {
        "trace": str(trace),
        "steps": len(step_seen),
        "seed_count": len(seeds),
        "seed_hits": dict(seed_hits),
        "mem_classes": dict(mem_classes),
        "tbl_offset_hits": dict(tbl_offset_hits.most_common(2000)),
        "digest_hits": dict(digest_hits.most_common(2000)),
        "prog_nodes": len(prog),
        "prog_truncated": len(prog) >= args.max_prog,
        "op_counter": dict(op_counter.most_common(30)),
        "const_counter": dict(const_counter.most_common(30)),
        "prog": prog,
    }


def main() -> int:
    args = parse_args()
    trace = pathlib.Path(args.trace)
    vm = load_vminit(pathlib.Path(args.vminit))
    seeds, seed_info = state_diff_seeds(args.state_a, args.state_b, vm)
    seeds |= c434_seeds(args.seed_c434, trace)
    seeds |= set(args.seed_addr)
    digest = load_digest_symbols(args.digest_symbols)
    print(f"[DEP] seeds={len(seeds)} c434_seed={args.seed_c434} "
          f"digest_verified={bool(digest and digest.get('verified'))}")
    out = build(trace, seeds, args)
    out["seed_slots"] = seed_info[:2000]
    out["digest"] = digest
    # 诚实标注：当前版本没有在 AVMP trace 中直接读到摘要输入明文，
    # 入口差分槽只是“摘要输入造成的下游状态差异”，不能直接叫作 digest_input_ab_diff。
    out["seed_origin"] = ("avmp_entry_ab_diff" if seed_info
                          else ("c434_memory" if args.seed_c434 else "none"))
    out["digest_link"] = ("metadata_only" if digest and not out["digest_hits"]
                          else ("direct_read" if out["digest_hits"] else "none"))
    pathlib.Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    pathlib.Path(args.out).write_text(
        json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print(f"[DEP] steps={out['steps']} prog_nodes={out['prog_nodes']} "
          f"truncated={out['prog_truncated']} wrote={args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

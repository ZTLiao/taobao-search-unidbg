"""从 avmp_symbolic_slice 的符号切片里抽取可执行 PROG 候选。

关键校正：AVMP dispatch trace 中看不到 nonce/payload 明文，也看不到最终
x-sign 字符串的写入；真正可观测的 AVMP 输出是写到 0x40cbd0e4.. 的一串
base64 字符。c434 的 16 字节以每 4 字节一个 word 存入 0x40cbdafc..，
随后 AVMP 指令把这 16 字节压成 12 个动态 sign 字符。

本工具：
  1) 从 A/B 样本 sign 与符号切片自动识别 12 个动态字符输出节点；
  2) 从 c434 样本反推 c434 内存基址，把相关 sym/mem 节点改成 in(idx,size)；
  3) 对输出节点做后向切片，按 id 顺序折叠成直线 PROG；
  4) 用 pure_xsign_generator.eval_step 在 A/B 样本上逐字节验证。

只有 A/B 都逐字符匹配时才写 signature_ready=true；否则保持候选状态。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import sys
from typing import Any, Dict, List, Optional, Set, Tuple

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import pure_xsign_generator as pxg

MASK64 = (1 << 64) - 1

ALU_MAP = {
    "orr": "orr", "and": "and", "eor": "eor", "add": "add",
    "sub": "sub", "lsl": "lsl", "lsr": "lsr", "asr": "asr",
    "ror": "ror", "mul": "mul", "udiv": "udiv", "sdiv": "sdiv",
    "sxtw": "sxtw", "sxtb": "sxtb", "sxth": "sxth",
    "uxtb": "uxtb", "uxth": "uxth", "mvn": "mvn", "neg": "neg",
    "eon": "eon", "bic": "bic", "orn": "orn", "ubfx": "extract",
    "ubfiz": "lsl", "madd": "madd", "msub": "msub",
    "extract": "extract", "combine": "combine",
}


def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser()
    ap.add_argument("--slice", default="target/avmp-symbolic-slice-wide6.json")
    ap.add_argument("--nodes", default=None, help="默认由 --slice 推导 .nodes.json")
    ap.add_argument("--sample-a", default="target/avmp-dump-wide-A/sign-input.json")
    ap.add_argument("--sample-b", default="target/avmp-dump-wide-B/sign-input.json")
    ap.add_argument("--sample-c", default="",
                    help="第三路样本：启用 A/B/C 三路碰撞校验（推荐）")
    ap.add_argument("--out", default="target/xsign-prog-symbolic.json")
    ap.add_argument("--tbl", default=None, help="signtab.bin；默认取 sample-a 同目录")
    ap.add_argument("--tbl-base", default="0x41fd4000")
    ap.add_argument("--input-mode", choices=["digest_input", "c434"],
                    default="digest_input")
    return ap.parse_args()


def parse_int(v: Any) -> int:
    if isinstance(v, int):
        return v
    return int(str(v), 0)


def load_json(path: str) -> Dict[str, Any]:
    return json.loads(pathlib.Path(path).read_text(encoding="utf-8"))


def node_vals(n: dict) -> List[int]:
    """兼容二路 (val_a/val_b) 与三路 (vals) 节点格式。"""
    if isinstance(n.get("vals"), list) and n["vals"]:
        return [parse_int(v) for v in n["vals"]]
    return [parse_int(n["val_a"]), parse_int(n["val_b"])]


def find_c434_base(nodes: List[dict], cs: List[bytes]) -> Optional[int]:
    chunks = []
    for i in range(0, 16, 4):
        chunks.append((i, tuple(int.from_bytes(c[i:i + 4], "little")
                                for c in cs)))
    found = []
    for n in nodes:
        if n.get("op") != "mem" or int(n.get("size", 0)) != 4:
            continue
        vals = tuple(v & MASK64 for v in node_vals(n))
        for idx, expect in chunks:
            if vals == expect:
                found.append((parse_int(n["addr"]) - idx, idx))
    if not found:
        return None
    return min(x[0] for x in found)


def find_outputs(nodes: List[dict], signs: List[str]) -> List[dict]:
    # 动态字符位置由所有样本的直接差分并集给出；同名字符在字符串里重复出现，
    # 不能用 str.find() 定位。按地址顺序把相邻 store 映射到相邻差分位即可。
    nlen = min(len(s) for s in signs)
    diff_idx = [i for i in range(nlen)
                if len({s[i] for s in signs}) > 1]
    cand = []
    for n in nodes:
        if n.get("op") != "mem" or int(n.get("size", 0)) != 1:
            continue
        vals = node_vals(n)
        if len(set(vals)) == 1 or not all(32 <= v < 127 for v in vals):
            continue
        cand.append(n)
    cand.sort(key=lambda n: parse_int(n["addr"]))
    # 取最长的一段连续地址：真正的输出是 0x40cbd0e4.. 附近的连续 store，
    # 其它零散差异（0x40cbcdxx / 0x40cbcfe3）不是 sign 输出。
    groups: List[List[dict]] = []
    for n in cand:
        a = parse_int(n["addr"])
        if groups and 0 < a - parse_int(groups[-1][-1]["addr"]) <= 3:
            groups[-1].append(n)
        else:
            groups.append([n])
    group = max(groups, key=len) if groups else []
    out = []
    for n, idx in zip(group, diff_idx):
        vals = node_vals(n)
        if any(s[idx] != chr(v) for s, v in zip(signs, vals)):
            continue
        entry = {"id": n["id"], "sign_index": idx, "addr": n["addr"],
                 "step": n["step"], "vals": vals}
        for j, v in enumerate(vals):
            entry["val_" + "abc"[j]] = chr(v)
        out.append(entry)
    return out


def collect(nodes: List[dict], roots: List[int]) -> Set[int]:
    by_id = {n["id"]: n for n in nodes}
    seen: Set[int] = set()
    stack = list(roots)
    while stack:
        i = stack.pop()
        if i in seen or i not in by_id:
            continue
        seen.add(i)
        n = by_id[i]
        for a in n.get("args", []):
            if isinstance(a, dict) and isinstance(a.get("v"), int):
                stack.append(a["v"])
    return seen


def c434_slice_index(cs: List[bytes]) -> Dict[Tuple[int, ...], Tuple[int, int]]:
    """按 (val_a, val_b[, val_c]) 反查 c434 的 (offset, size)。

    c434 在 AVMP 时间线上会被复制到多个栈/堆地址，且以 1/4/8 字节等不同
    宽度物化；固定 c434_base 只能覆盖其中一个拷贝。所有样本同时匹配
    c434[off:off+size] 的小端值，即可无歧义地定位它是 c434 的哪一段。
    三路索引能排除 A/B 碰撞：只有 A==B==C 的外部常量不会被误标为输入。
    """
    idx: Dict[Tuple[int, ...], Tuple[int, int]] = {}
    for size in (1, 2, 4, 8, 16):
        for off in range(0, 16 - size + 1):
            key = tuple(int.from_bytes(c[off:off + size], "little") for c in cs)
            if len(set(key)) == 1:
                continue
            if key not in idx or size > idx[key][1]:
                idx[key] = (off, size)
    return idx


def extract(nodes: List[dict], ids: Set[int], c434_base: Optional[int],
            tbl_base: int, tbl_size: int,
            input_mode: str = "digest_input",
            c434_idx: Optional[Dict[Tuple[int, ...], Tuple[int, int]]] = None
            ) -> Tuple[List[dict], Dict[int, int], List[dict]]:
    by_id = {n["id"]: n for n in nodes}
    ordered = sorted(ids)
    prog: List[dict] = []
    id_map: Dict[int, int] = {}
    unsupported: List[dict] = []

    for old in ordered:
        n = by_id[old]
        op = n.get("op")
        addr = parse_int(n["addr"]) if n.get("addr") else None
        in_c434 = (input_mode != "digest_input" and c434_base is not None
                   and addr is not None
                   and c434_base <= addr < c434_base + 16)
        is_tbl = (op == "sym" and n.get("addr_expr") is not None
                  and addr is not None and tbl_base <= addr < tbl_base + tbl_size)
        c434_hit = None
        if input_mode == "c434" and op == "sym" and not is_tbl:
            # 只有无来源的 sym 叶才是外部输入；c434 缓冲区会在 AVMP 执行中
            # 被计算值覆写，tainted_store 落在 c434 地址范围内也不能当输入。
            if in_c434:
                c434_hit = (addr - c434_base, int(n.get("size", 1)))
            elif c434_idx and n.get("vals"):
                c434_hit = c434_idx.get(tuple(v & MASK64 for v in node_vals(n)))
            elif c434_idx and n.get("val_a") and n.get("val_b"):
                c434_hit = c434_idx.get((parse_int(n["val_a"]),
                                         parse_int(n["val_b"])))
        if (op == "sym" and input_mode == "digest_input"
                and n.get("digest_offset") is not None):
            # 摘要输入 a1 || appended 的 ASCII 字节：AVMP 白盒链直接消费
            # md5(data) 的 32 个 ASCII 字符（a1 偏移 36..67），
            # 每个 4B 小端 word 对应 digest[off:off+4]。
            step = {"op": "in",
                    "args": [{"in": int(n["digest_offset"]),
                              "size": int(n["digest_size"])}],
                    "old_id": old, "pc": n.get("pc"), "step": n.get("step"),
                    "insn": n.get("insn"), "kind": "digest_input",
                    "symbol": n.get("symbol")}
        elif c434_hit is not None:
            # c434 16B 以 word/byte/dword 形式散落在多个地址：先判定 c434，
            # 否则带地址表达式的 c434 byte load 会被误当成 TBL 查表。
            step = {"op": "in", "args": [{"in": c434_hit[0],
                                          "size": c434_hit[1]}],
                    "old_id": old, "pc": n.get("pc"), "step": n.get("step"),
                    "insn": n.get("insn"), "kind": "c434_input"}
        elif is_tbl:
            # TBL 查表：A/B 字符不同是因为 c434 派生索引不同，不是表内容不同。
            ae = id_map.get(int(n["addr_expr"]))
            if ae is None:
                unsupported.append({"id": old, "op": "sym",
                                    "reason": "addr_expr_not_in_slice",
                                    "pc": n.get("pc")})
                continue
            step = {"op": "memld", "args": [{"v": ae}, 1],
                    "old_id": old, "pc": n.get("pc"), "step": n.get("step"),
                    "insn": n.get("insn"), "kind": "tbl_lookup",
                    "tbl_addr": n.get("addr")}
        elif op == "mem":
            # 纯搬运节点：用 orr(x,0) 保持 SSA 链不断。
            args = []
            missing = False
            for a in n.get("args", []):
                if isinstance(a, dict) and isinstance(a.get("v"), int):
                    if a["v"] not in id_map:
                        missing = True
                        break
                    args.append({"v": id_map[a["v"]]})
                else:
                    args.append(a)
            if missing:
                unsupported.append({"id": old, "op": "mem",
                                    "reason": "missing_dep",
                                    "pc": n.get("pc"), "insn": n.get("insn")})
                continue
            insn = n.get("insn", "")
            step = {"op": "orr", "args": [args[0] if args else 0, 0],
                    "width": 32 if re.match(r"^\s*w\d+", insn or "") else 64,
                    "old_id": old, "pc": n.get("pc"), "step": n.get("step"),
                    "insn": insn, "kind": "move"}
        elif op in ALU_MAP:
            args = []
            missing = False
            for a in n.get("args", []):
                if isinstance(a, dict) and isinstance(a.get("v"), int):
                    v = a["v"]
                    if v in id_map:
                        args.append({"v": id_map[v]})
                    else:
                        missing = True
                        break
                else:
                    args.append(a)
            if missing:
                unsupported.append({"id": old, "op": op,
                                    "reason": "missing_dep",
                                    "pc": n.get("pc"), "insn": n.get("insn")})
                continue
            insn = n.get("insn", "")
            width = 32 if re.match(r"^\s*w\d+", insn or "") else 64
            step = {"op": ALU_MAP[op], "args": args, "width": width,
                    "old_id": old, "pc": n.get("pc"), "step": n.get("step"),
                    "insn": insn}
        else:
            unsupported.append({"id": old, "op": op, "pc": n.get("pc"),
                                "insn": n.get("insn")})
            continue
        id_map[old] = len(prog)
        prog.append(step)
    return prog, id_map, unsupported


def evaluate(prog: List[dict], inp: bytes, tbl: bytes, tbl_base: int) -> List[int]:
    vals: List[int] = []
    for st in prog:
        vals.append(pxg.eval_step(st["op"], st["args"], vals, inp, tbl,
                                  tbl_base, width=st.get("width", 64)))
    return vals


def main() -> int:
    args = parse_args()
    slice_path = pathlib.Path(args.slice)
    nodes_path = pathlib.Path(args.nodes or str(slice_path.with_suffix(".nodes.json")))
    nodes = json.loads(nodes_path.read_text(encoding="utf-8"))
    sample_paths = [args.sample_a, args.sample_b]
    if args.sample_c:
        sample_paths.append(args.sample_c)
    samples = [load_json(p) for p in sample_paths]
    tags = "abc"[:len(samples)]
    signs = [s["x-sign"] for s in samples]
    cs = [bytes.fromhex(s["c434"]) for s in samples]

    base = find_c434_base(nodes, cs)
    tbl_base = parse_int(args.tbl_base)
    tbl_path = pathlib.Path(args.tbl or str(pathlib.Path(args.sample_a).parent / "signtab.bin"))
    tbl_bytes = tbl_path.read_bytes() if tbl_path.exists() else b""
    outs = find_outputs(nodes, signs)
    print("[EXTRACT] samples=%s c434_base=%s outputs=%d %s" %
          ("".join(t.upper() for t in tags),
           hex(base) if base is not None else "None", len(outs),
           [(o["sign_index"],) + tuple(o["val_" + t] for t in tags)
            for o in outs[:20]]))

    roots = [o["id"] for o in outs]
    ids = collect(nodes, roots)
    c434_idx = c434_slice_index(cs)
    prog, id_map, unsupported = extract(nodes, ids, base, tbl_base,
                                       len(tbl_bytes), args.input_mode, c434_idx)
    print("[EXTRACT] slice_nodes=%d prog_nodes=%d unsupported=%d" %
          (len(ids), len(prog), len(unsupported)))
    if unsupported:
        print("[EXTRACT] unsupported=%s" % json.dumps(unsupported[:20], ensure_ascii=False))
    if args.input_mode == "c434":
        in_nodes = [st["args"][0] for st in prog if st["op"] == "in"]
        print("[EXTRACT] c434 inputs=%s" % json.dumps(
            [{"in": x["in"], "size": x.get("size", 1)} for x in in_nodes],
            ensure_ascii=False))

    if args.input_mode == "digest_input":
        inps = [(s["a1"] + s.get("appended", "")).encode("utf-8")
                for s in samples]
        if len({len(x) for x in inps}) > 1:
            print("[EXTRACT] digest input length mismatch: %s" %
                  [len(x) for x in inps])
        in_nodes = [st["args"][0] for st in prog if st["op"] == "in"]
        print("[EXTRACT] digest inputs=%s" %
              json.dumps([{"in": x["in"], "size": x.get("size", 1),
                           **{t.upper(): inps[j][x["in"]:x["in"] + x.get("size", 1)]
                              .decode("ascii", "replace")
                              for j, t in enumerate(tags)}}
                          for x in in_nodes], ensure_ascii=False))
    else:
        inps = cs
    all_vals = [evaluate(prog, inp, tbl_bytes, tbl_base) for inp in inps]
    matches = [0] * len(samples)
    out_entries = []
    for o in outs:
        idx = id_map.get(o["id"])
        if idx is None:
            continue
        for j in range(len(samples)):
            got = chr(all_vals[j][idx] & 0xFF)
            matches[j] += int(got == o["val_" + tags[j]])
        out_entries.append([idx, o["sign_index"]])
    print("[EXTRACT] matches %s" %
          " ".join("%s=%d/%d" % (t.upper(), matches[j], len(outs))
                   for j, t in enumerate(tags)))

    xtmpl = list(signs[0])
    for o in outs:
        xtmpl[o["sign_index"]] = "."
    ready = (bool(outs) and all(m == len(outs) for m in matches)
             and not unsupported)
    asset = {
        "version": "SG-6.8.260901-taobao-10.69.10-symbolic",
        "signature_ready": ready,
        "reason": ("%s 动态 sign 字符逐字节匹配" %
                   "/".join(t.upper() for t in tags) if ready
                   else "符号切片尚未在所有样本上逐字节闭环"),
        "c434_base": hex(base) if base is not None else None,
        "input_mode": args.input_mode,
        "input_len": len(inps[0]),
        # 文章同源约束：APPENDED 决定 c434 与静态模板，t 必须与 x-sgext 内时间戳同源。
        "expected_appended_sha256": hashlib.sha256(
            samples[0]["appended"].encode("utf-8")).hexdigest(),
        "expected_t": int(samples[0]["t"]),
        "tbl_base": hex(tbl_base),
        "tbl": tbl_bytes.hex(),
        "prog": prog,
        "out": out_entries,
        "xtmpl": "".join(xtmpl),
        "validation": {
            "sample_" + t: {"c434": cs[j].hex(), "x_sign": signs[j],
                            "matched": matches[j], "total": len(outs)}
            for j, t in enumerate(tags)
        },
        "unsupported": unsupported,
        "source": {"slice": str(slice_path), "nodes": str(nodes_path),
                   "samples": sample_paths},
    }
    p = pathlib.Path(args.out)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(asset, ensure_ascii=False), encoding="utf-8")
    print("[EXTRACT] wrote %s signature_ready=%s" % (p, ready))
    return 0 if ready else 2


if __name__ == "__main__":
    raise SystemExit(main())

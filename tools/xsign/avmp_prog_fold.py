"""把 AVMP 指令级依赖图折叠成 x-sign PROG 候选资产。

依据看雪《AI手撕AVMP，实现四神脱机python纯算》的思路：
  - c434 是唯一输入；
  - 白盒 VM 程序最终要压成 SSA 风格的直线 PROG；
  - memld 的节点必须从 TBL_BASE + offset 读取；
  - OUT 把 PROG 节点映射到 x-sign 字符位，XTMPL 是固定模板。

本工具只做“可验证的折叠”，不会伪造 OUT：
  - 从 avmp_dep_graph.py 的 JSON 读取依赖关系；
  - 把 ARM64 mnemonic 折叠到 pure_xsign_generator.py 的 op 集合；
  - 把 TBL 区间访存改写为 memld(TBL_BASE + offset, size)；
  - 从 A/B 样本推导可确定的 XTMPL 前缀、payload 位映射和可变字符位；
  - 最终 OUT 仍为空，除非能和 PROG 节点逐字节校验。

输出是候选资产，不是可签名资产；signature_ready 明确保持 false。
"""

from __future__ import annotations

import argparse
import base64
import collections
import json
import pathlib
import re
import sys
from typing import Any, Dict, List, Optional, Tuple

IMM_RE = re.compile(r"#(-?(?:0x[0-9a-fA-F]+|\d+))")
SUPPORTED_OPS = {
    "in", "memld", "extract", "add", "sub", "and", "orr", "eor",
    "lsl", "lsr", "ror", "mul", "mvn", "sxtb", "asr", "eon",
    "bic", "orn", "neg", "uxtb", "uxth", "sxtw", "sxth",
}

# ARM64 mnemonic -> (PROG op, 是否需要两个源操作数)
ALU_MAP = {
    "add": ("add", 2), "adds": ("add", 2), "sub": ("sub", 2),
    "subs": ("sub", 2), "neg": ("neg", 1), "negs": ("neg", 1),
    "and": ("and", 2), "ands": ("and", 2), "orr": ("orr", 2),
    "orrs": ("orr", 2), "eor": ("eor", 2), "eors": ("eor", 2),
    "eon": ("eon", 2), "bic": ("bic", 2), "bics": ("bic", 2),
    "orn": ("orn", 2), "lsl": ("lsl", 2), "lsr": ("lsr", 2),
    "asr": ("asr", 2), "ror": ("ror", 2), "mul": ("mul", 2),
    "mneg": ("mul", 2), "mvn": ("mvn", 1), "sxtb": ("sxtb", 1),
    "sxth": ("sxth", 1), "sxtw": ("sxtw", 1),
    "uxtb": ("uxtb", 1), "uxth": ("uxth", 1),
}

LOAD_OPS = {"ldr", "ldrb", "ldrh", "ldrsw", "ldp", "ldur", "ldurb", "ldurh"}
CONST_OPS = {"adr", "adrp", "movz", "movn", "movk"}
SKIP_OPS = {"nop", "dmb", "dsb", "isb", "svc", "br", "blr", "ret", "cbz",
            "cbnz", "tbz", "tbnz", "b", "b.eq", "b.ne", "b.gt", "b.ge",
            "b.lt", "b.le", "b.hi", "b.hs", "b.lo", "b.ls", "b.mi", "b.pl",
            "b.vc", "b.vs", "csel", "csinc", "csinv", "csneg", "cinc",
            "cinv", "cneg", "ccmp", "ccmn", "mrs", "msr", "ldar", "stlr"}


def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dep", default="target/avmp-dep-prog-digest.json")
    ap.add_argument("--dep-b", default=None,
                    help="B 组依赖图，用于交叉校验折叠常量是否 A 样本专用")
    ap.add_argument("--tbl", default="target/xsign-tbl.json")
    ap.add_argument("--sample-a", default="target/avmp-miku-A/sign-input.json")
    ap.add_argument("--sample-b", default="target/avmp-miku-B/sign-input.json")
    ap.add_argument("--out", default="target/xsign-prog-candidate.json")
    ap.add_argument("--max-prog", type=int, default=20000)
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


def load_json(path: str) -> Dict[str, Any]:
    p = pathlib.Path(path)
    if not p.exists():
        return {}
    return json.loads(p.read_text(encoding="utf-8"))


def value_key(node: dict) -> Tuple[Any, ...]:
    # 不用 step：A/B 输入不同会让同一 handler 的调度步数漂移，
    # 但 (pc, insn, reg) 仍指向同一条语义指令，适合判断常量是否跨样本稳定。
    return (node.get("pc"), node.get("insn"), node.get("reg"))


def value_index(dep: Dict[str, Any]) -> Dict[Tuple[Any, ...], List[int]]:
    """按 (pc, insn, reg) 建 B 组值索引，用来识别 A 专用常量。"""
    out: Dict[Tuple[Any, ...], List[int]] = {}
    for node in dep.get("prog", []):
        val = parse_int(node.get("val"))
        if val is None:
            continue
        out.setdefault(value_key(node), []).append(val)
    return out


def imm_from_insn(insn: str) -> Optional[int]:
    for m in IMM_RE.finditer(insn or ""):
        return parse_int(m.group(1))
    return None


def dep_arg(arg: Any, node_map: Dict[int, int], raw_nodes: List[dict] = None,
            folded: List[dict] = None, approx: List[dict] = None,
            b_index: Dict[Tuple[Any, ...], List[int]] = None,
            unstable: List[dict] = None) -> Tuple[Any, bool]:
    """把依赖图参数转成 PROG 参数；返回 (参数, 是否可解析)。

    对已经跳过的前序节点，用现场值折叠成常量，避免依赖链整段断裂。
    这会引入 A 样本专用常量，必须计入 approx 并在资产中保留审计记录。
    """
    if isinstance(arg, dict):
        if arg.get("in") == "c434":
            return {"in": "c434"}, True
        if arg.get("in") == "digest":
            return {"in": "digest"}, False  # PROG 只接受 c434，摘要输入必须已在入口前变换
        if "v" in arg:
            d = int(arg["v"])
            if d >= 0 and d in node_map:
                return {"v": node_map[d]}, True
            if (d >= 0 and raw_nodes is not None and folded is not None
                    and d < len(raw_nodes)):
                src = raw_nodes[d]
                val = parse_int(src.get("val")) or 0
                idx = len(folded)
                folded.append({
                    "op": "orr",
                    "args": [val, 0],
                    "kind": "approximated_constant",
                    "dep_index": d,
                    "pc": src.get("pc"),
                    "step": src.get("step"),
                    "insn": src.get("insn"),
                })
                node_map[d] = idx
                b_vals = [] if b_index is None else b_index.get(value_key(src), [])
                stable = bool(b_vals) and any(v == val for v in b_vals)
                if not stable and unstable is not None:
                    unstable.append({"dep_index": d, "a_val": hex(val),
                                     "b_vals": [hex(v) for v in b_vals[:8]],
                                     "pc": src.get("pc"), "insn": src.get("insn")})
                if approx is not None:
                    approx.append({"dep_index": d, "val": hex(val),
                                   "stable_ab": stable,
                                   "pc": src.get("pc"), "insn": src.get("insn")})
                return {"v": idx}, True
            return {"v": d}, False
    if isinstance(arg, int):
        return arg, True
    return arg, False


def make_memld(off: int, size: int, tbl_base: int, folded: List[dict],
               cache: Dict[Tuple[int, int], int]) -> int:
    key = (off, size)
    if key in cache:
        return cache[key]
    idx = len(folded)
    folded.append({
        "op": "memld",
        "args": [tbl_base + off, size],
        "kind": "tbl_constant",
        "tbl_offset": hex(off),
        "size": size,
    })
    cache[key] = idx
    return idx


def fold_prog(dep: Dict[str, Any], tbl: Dict[str, Any], max_prog: int,
              dep_b: Dict[str, Any] = None) -> Dict[str, Any]:
    tbl_base = parse_int(tbl.get("tbl_base")) or 0
    tbl_hex = tbl.get("tbl_hex", "")
    tbl_bytes = bytes.fromhex(tbl_hex) if tbl_hex else b""
    raw_nodes = dep.get("prog", [])[:max_prog]
    folded: List[dict] = []
    node_map: Dict[int, int] = {}
    tbl_cache: Dict[Tuple[int, int], int] = {}
    unsupported = collections.Counter()
    skipped = collections.Counter()
    reasons: List[dict] = []
    approx: List[dict] = []
    unstable: List[dict] = []
    b_index = value_index(dep_b or {})

    for dep_idx, node in enumerate(raw_nodes):
        m = str(node.get("op") or "").lower()
        args_raw = node.get("args", [])
        loads = node.get("loads", []) or []

        # TBL 常量节点：看雪文章里的 memld 就是这类节点。
        tbl_refs: List[int] = []
        for ld in loads:
            if ld.get("class") == "tbl":
                off = parse_int(ld.get("tbl_offset")) or 0
                size = max(1, int(ld.get("size") or 4))
                if tbl_bytes and off + size > len(tbl_bytes):
                    unsupported["tbl_oob"] += 1
                    continue
                tbl_refs.append(make_memld(off, size, tbl_base, folded, tbl_cache))

        ok = True
        args: List[Any] = []
        if m in ALU_MAP:
            op, arity = ALU_MAP[m]
            for a in args_raw:
                v, aok = dep_arg(a, node_map, raw_nodes, folded, approx, b_index, unstable)
                args.append(v)
                ok = ok and aok
            # 缺失的常量操作数尽量从指令立即数补齐；补不齐就不接入 PROG。
            while len(args) < arity:
                imm = imm_from_insn(node.get("insn", ""))
                if imm is None:
                    ok = False
                    break
                args.append(imm)
            if len(args) > arity:
                args = args[:arity]
        elif m in LOAD_OPS:
            if node.get("seed") or node.get("digest"):
                # 这是入口差分/摘要符号的直接 load，保留为 in。
                op = "in"
                args = [{"in": "c434"}]
            elif tbl_refs:
                op = "memld"
                args = [{"v": tbl_refs[0]}, int(node.get("size") or 4)]
                if len(tbl_refs) > 1:
                    reasons.append({"dep_index": dep_idx, "reason": "multiple_tbl_loads",
                                    "pc": node.get("pc")})
            else:
                op = "memld"
                args = [parse_int(node.get("addr")) or 0, max(1, int(node.get("size") or 4))]
                ok = False  # 非 TBL 地址不是可移植 PROG 输入
        elif m == "mem":
            op = "eor"
            args = []
            for a in args_raw:
                v, aok = dep_arg(a, node_map, raw_nodes, folded, approx, b_index, unstable)
                args.append(v)
                ok = ok and aok
            args = args[:2] if len(args) >= 2 else [args[0] if args else 0, 0]
        elif m in CONST_OPS:
            op = "mvn" if m == "movn" else "orr"
            val = parse_int(node.get("val")) or 0
            args = [val, 0] if op == "orr" else [val]
        elif m == "mov":
            op = "orr"
            if args_raw:
                v, aok = dep_arg(args_raw[0], node_map, raw_nodes, folded, approx, b_index, unstable)
                args = [v, 0]
                ok = ok and aok
            else:
                args = [parse_int(node.get("val")) or 0, 0]
        elif m in ("ubfx", "ubfiz"):
            op = "extract" if m == "ubfx" else "lsl"
            insn = node.get("insn", "")
            imms = [parse_int(x.group(1)) for x in IMM_RE.finditer(insn)]
            src = None
            for a in args_raw:
                v, aok = dep_arg(a, node_map, raw_nodes, folded, approx, b_index, unstable)
                if aok:
                    src = v
                    break
            if src is None or len(imms) < 2:
                ok = False
                args = [src or 0, 0, 8]
            elif op == "extract":
                args = [src, imms[0], imms[1]]
            else:
                args = [src, imms[0]]
        elif m in SKIP_OPS:
            skipped[m] += 1
            continue
        else:
            unsupported[m] += 1
            continue

        if not ok or op not in SUPPORTED_OPS:
            skipped[m] += 1
            if len(reasons) < 200:
                reasons.append({"dep_index": dep_idx, "op": op, "reason": "unresolved_args",
                                "pc": node.get("pc"), "insn": node.get("insn")})
            continue

        entry = {
            "op": op,
            "args": args,
            "dep_index": dep_idx,
            "pc": node.get("pc"),
            "step": node.get("step"),
            "insn": node.get("insn"),
        }
        node_map[dep_idx] = len(folded)
        folded.append(entry)

    return {
        "prog": folded,
        "folded_nodes": len(folded),
        "source_nodes": len(raw_nodes),
        "unsupported": dict(unsupported.most_common()),
        "skipped": dict(skipped.most_common()),
        "approximated_constants": len(approx),
        "stable_ab_constants": len(approx) - len(unstable),
        "unstable_ab_constants": len(unstable),
        "approximation_samples": approx[:500],
        "unstable_samples": unstable[:500],
        "reasons": reasons,
        "tbl_base": tbl_base,
        "tbl_size": len(tbl_bytes),
    }


def b64_source_bits(char_index: int) -> Dict[str, Any]:
    """标准 Base64 字符到原始 76B payload 的位映射。"""
    grp = char_index // 4
    pos = char_index % 4
    byte_base = grp * 3
    lo = pos * 6
    hi = lo + 5
    out = []
    for bit in range(lo, hi + 1):
        raw_idx = byte_base + bit // 8
        bit_in_byte = bit % 8
        out.append({"byte": raw_idx, "bit": bit_in_byte})
    return {
        "char_index": char_index,
        "byte_base": byte_base,
        "bit_lo": lo,
        "bit_hi": hi,
        "bits": out,
    }


def common_prefix(values: List[str]) -> str:
    if not values:
        return ""
    n = min(len(v) for v in values)
    out = []
    for i in range(n):
        chars = {v[i] for v in values}
        if len(chars) != 1:
            break
        out.append(values[0][i])
    return "".join(out)


def decode_xsign(xsign: str) -> Tuple[bytes, bytes]:
    raw = base64.b64decode(xsign.rstrip("=") + "=" * (-len(xsign.rstrip("=")) % 4))
    k0, k1 = raw[74], raw[75]
    norm = bytearray(raw)
    for i in range(10, len(raw)):
        norm[i] ^= k0 if i % 2 == 0 else k1
    return raw, bytes(norm)


def build_out_candidates(paths: List[str]) -> Dict[str, Any]:
    signs: List[str] = []
    metas: List[dict] = []
    for path in paths:
        meta = load_json(path)
        xsign = meta.get("x-sign", "")
        if not xsign:
            continue
        metas.append(meta)
        signs.append(xsign)
    if len(signs) < 2:
        return {"xtmpl": "", "out": [], "note": "需要至少两个 x-sign 样本"}

    prefix = common_prefix(signs)
    length = min(len(s) for s in signs)
    fixed_chars = [i for i in range(length) if len({s[i] for s in signs}) == 1]
    variable_chars = [i for i in range(length) if len({s[i] for s in signs}) > 1]

    raw_a, norm_a = decode_xsign(signs[0])
    raw_b, norm_b = decode_xsign(signs[1])
    raw_diff = [i for i in range(min(len(raw_a), len(raw_b))) if raw_a[i] != raw_b[i]]
    norm_diff = [i for i in range(min(len(norm_a), len(norm_b))) if norm_a[i] != norm_b[i]]

    char_map = []
    for i in range(length):
        info = b64_source_bits(i)
        src_bytes = sorted({b["byte"] for b in info["bits"]})
        info["raw_bytes"] = src_bytes
        info["raw_variable_bytes"] = [b for b in src_bytes if b in raw_diff]
        info["normalized_variable_bytes"] = [b for b in src_bytes if b in norm_diff]
        char_map.append(info)

    return {
        "xtmpl": prefix,
        "xtmpl_len": len(prefix),
        "fixed_char_indices": fixed_chars,
        "variable_char_indices": variable_chars,
        "raw_payload_diff_bytes": raw_diff,
        "normalized_payload_diff_bytes": norm_diff,
        "base64_bit_map": char_map,
        "out": [],
        "note": ("OUT 只确定到 payload 位映射；最终 OUT 必须把 PROG 节点对齐到这些位，"
                 "当前没有逐字节校验，不能签名使用。"),
        "samples": [{"c434": m.get("c434"), "x-sign": m.get("x-sign")} for m in metas],
    }


def main() -> int:
    args = parse_args()
    dep = load_json(args.dep)
    tbl = load_json(args.tbl)
    if not dep:
        print("[FOLD] dep graph missing: " + args.dep)
        return 2
    if not tbl.get("tbl_hex"):
        print("[FOLD] TBL missing: " + args.tbl)
        return 2

    dep_b = load_json(args.dep_b) if args.dep_b else {}
    folded = fold_prog(dep, tbl, args.max_prog, dep_b)
    out_meta = build_out_candidates([args.sample_a, args.sample_b])
    asset = {
        "version": "SG-6.8.260901-taobao-10.69.10-candidate",
        "signature_ready": False,
        "reason": ("PROG 已折叠为候选，但 OUT 尚未把节点映射到 x-sign 字符位；"
                   "digest_link=%s" % dep.get("digest_link", "none")),
        "tbl_base": hex(folded["tbl_base"]),
        "tbl": tbl.get("tbl_hex"),
        "tbl_regions": tbl.get("regions", []),
        "prog": folded["prog"],
        "out": out_meta.get("out", []),
        "xtmpl": out_meta.get("xtmpl", ""),
        "fold": {
            "folded_nodes": folded["folded_nodes"],
            "source_nodes": folded["source_nodes"],
            "unsupported": folded["unsupported"],
            "skipped": folded["skipped"],
            "approximated_constants": folded["approximated_constants"],
            "stable_ab_constants": folded["stable_ab_constants"],
            "unstable_ab_constants": folded["unstable_ab_constants"],
            "approximation_samples": folded["approximation_samples"],
            "unstable_samples": folded["unstable_samples"],
            "reasons": folded["reasons"],
            "tbl_size": folded["tbl_size"],
        },
        "out_candidates": out_meta,
        "dep_meta": {
            "trace": dep.get("trace"),
            "steps": dep.get("steps"),
            "seed_count": dep.get("seed_count"),
            "seed_origin": dep.get("seed_origin"),
            "digest_link": dep.get("digest_link"),
            "mem_classes": dep.get("mem_classes", {}),
            "tbl_offset_hits": dep.get("tbl_offset_hits", {}),
            "digest_hits": dep.get("digest_hits", {}),
        },
    }
    p = pathlib.Path(args.out)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(asset, indent=2, ensure_ascii=False), encoding="utf-8")

    print("[FOLD] source_nodes=%d folded_nodes=%d wrote=%s" %
          (folded["source_nodes"], folded["folded_nodes"], args.out))
    print("[FOLD] unsupported=%s" % json.dumps(folded["unsupported"], ensure_ascii=False))
    print("[FOLD] skipped=%s" % json.dumps(folded["skipped"], ensure_ascii=False))
    print("[FOLD] xtmpl=%s out_entries=%d signature_ready=False" %
          (out_meta.get("xtmpl", ""), len(out_meta.get("out", []))))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

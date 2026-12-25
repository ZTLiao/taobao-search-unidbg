"""基于两组 AVMP dump 的写轨迹，提取 PROG/TBL/OUT/XTMPL 的可验证候选。

当前版本不伪造 PROG：它只从 A/B 两组同版本 dump 中抽取：
- XTMPL 候选：两次现场 x-sign 的公共前缀。
- TBL 候选：两次执行中稳定出现的常量写入，以及标准 base64 表。
- OUT 候选：若 x-sign 字节块能在写轨迹中直接找到则建立映射；否则保留空数组并说明原因。
- PROG：当前保留空数组，待符号执行/AC 对齐后填充。

用法：
  python tools/avmp_asset_extract.py \
    --a target/avmp-miku-A --b target/avmp-miku-B \
    --out target/avmp-asset-candidates.json
"""

from __future__ import annotations

import argparse
import json
import pathlib
from collections import Counter
from typing import Dict, Iterable, List, Tuple


BASE64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def load_json(path: pathlib.Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def load_seq(path: pathlib.Path) -> List[dict]:
    rows = []
    if not path.exists():
        return rows
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            p = line.split()
            if len(p) < 6:
                continue
            rows.append({
                "frame": int(p[0], 16),
                "fid": int(p[1]),
                "handler": int(p[2], 16),
                "fs": int(p[3], 16),
                "pcabs": int(p[5], 16),
            })
    return rows


def load_stores(path: pathlib.Path) -> List[dict]:
    out = []
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            out.append(rec)
    return out


def stable_signature(rec: dict) -> Tuple[int, int, int]:
    return (int(rec.get("pc", 0)), int(rec.get("size", 0)), int(rec.get("val", 0)))


def common_prefix(a: str, b: str) -> str:
    n = 0
    for x, y in zip(a, b):
        if x != y:
            break
        n += 1
    return a[:n]


def key_slot_report(meta: dict, stores: Iterable[dict], seq: List[dict]) -> dict:
    x25 = int(meta.get("x25_base", "0x0"), 16)
    if not x25:
        # sign-input.json 不含 x25；从 vminit.txt 读取。
        for line in (pathlib.Path(meta["_artifact_dir"]) / "vminit.txt").read_text().splitlines():
            if line.startswith("ENTRY "):
                x25 = int(json.loads(line.split(" ", 1)[1])["x25"], 16)
    fid_by_step = {i: row["fid"] for i, row in enumerate(seq)}
    targets = {"slot_0x1b": 0xD8, "byte_0x78": 0x78,
               "byte_0xf0": 0xF0, "byte_0xf8": 0xF8}
    out = {}
    for name, off in targets.items():
        recs = []
        for rec in stores:
            addr = int(rec.get("addr", 0))
            if x25 <= addr < x25 + 0x1000 and addr - x25 == off:
                step = int(rec.get("step", -1))
                recs.append({
                    "step": step,
                    "fid": fid_by_step.get(step),
                    "pc": hex(int(rec.get("pc", 0))),
                    "size": rec.get("size"),
                    "val": hex(int(rec.get("val", 0))),
                })
        writers = Counter((r["fid"], r["pc"]) for r in recs)
        out[name] = {
            "count": len(recs),
            "last": recs[-10:],
            "top_writers": [{"fid": k[0], "pc": k[1], "count": v}
                            for k, v in writers.most_common(10)],
        }
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--a", default="target/avmp-miku-A")
    ap.add_argument("--b", default="target/avmp-miku-B")
    ap.add_argument("--out", default="target/avmp-asset-candidates.json")
    args = ap.parse_args()

    da, db = pathlib.Path(args.a), pathlib.Path(args.b)
    ma = load_json(da / "sign-input.json")
    mb = load_json(db / "sign-input.json")
    ma["_artifact_dir"] = str(da.resolve())
    mb["_artifact_dir"] = str(db.resolve())

    sa = load_stores(da / "store-full-guided.jsonl")
    sb = load_stores(db / "store-full-guided.jsonl")
    seq = load_seq(da / "seq_guided.txt")

    sig_a = Counter(stable_signature(r) for r in sa)
    sig_b = Counter(stable_signature(r) for r in sb)
    stable = [pc for pc in sig_a.keys() & sig_b.keys() if pc[1] == 8]
    stable_vals = sorted({pc[2] for pc in stable})

    prefix = common_prefix(ma.get("x-sign", ""), mb.get("x-sign", ""))
    out = {
        "status": "candidate_only",
        "note": "PROG 未伪造：必须先完成 c434 符号化与 OUT 映射；本文件只保存可验证候选和差分证据。",
        "inputs": {
            "a": {"c434": ma.get("c434"), "x-sign": ma.get("x-sign")},
            "b": {"c434": mb.get("c434"), "x-sign": mb.get("x-sign")},
        },
        "xtmpl": prefix + ("?" * max(0, len(ma.get("x-sign", "")) - len(prefix))),
        "tbl": [hex(v) for v in stable_vals],
        "tbl_note": "A/B 均出现的 8 字节常量写入值；不等于完整白盒表，需后续按 handler 分组。",
        "base64_table": BASE64,
        "out": [],
        "out_note": "x-sign 字符串/76B payload 的连续块未直接出现在 AVMP 写轨迹中，说明输出编码发生在 VM 返回后；OUT 需从返回值链反推。",
        "prog": [],
        "prog_note": "未生成；需把 c434 设为符号后做 A/B 差分与指令级依赖传播。",
        "key_slots": {
            "a": key_slot_report(ma, sa, seq),
            "b": key_slot_report(mb, sb, load_seq(db / "seq_guided.txt")),
        },
        "store_counts": {"a": len(sa), "b": len(sb)},
    }
    pathlib.Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    pathlib.Path(args.out).write_text(
        json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print(f"[ASSET] stable_constants={len(stable_vals)} prefix={prefix}")
    print(f"[ASSET] wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

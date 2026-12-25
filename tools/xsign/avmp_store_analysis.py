"""分析 AVMP 引导重放写轨迹，定位 x25/x27 关键槽的写入源。

用法：
  python tools/avmp_store_analysis.py \
    --store target/avmp-miku/store-full-guided.jsonl \
    --vminit target/avmp-miku/vminit.txt \
    --slots 0x1b,0x78,0xf0,0xf8

  python tools/avmp_store_analysis.py --c434 fa64e89805f8b21eef13aff932c1c93d
"""

from __future__ import annotations

import argparse
import json
import pathlib
from collections import defaultdict
from typing import Dict, List, Optional


def parse_vminit(path: pathlib.Path) -> Dict[str, int]:
    out: Dict[str, int] = {}
    if not path.exists():
        return out
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("ENTRY "):
            try:
                entry = json.loads(line.split(" ", 1)[1])
            except Exception:
                continue
            for k in ("x21", "x23", "x25", "x27"):
                if k in entry:
                    out[k] = int(entry[k], 16)
    return out


def parse_slots(text: str) -> List[int]:
    out: List[int] = []
    for tok in (text or "").split(","):
        tok = tok.strip()
        if not tok:
            continue
        out.append(int(tok, 0))
    return out


def parse_seq(path: pathlib.Path) -> Dict[int, dict]:
    """seq_guided.txt: step -> (frame, fid, handler_addr, fs, dispatch_pc, ...)。"""
    out: Dict[int, dict] = {}
    if not path.exists():
        return out
    with path.open(encoding="utf-8", errors="replace") as fh:
        for step, line in enumerate(fh):
            parts = line.split()
            if len(parts) < 6:
                continue
            try:
                out[step] = {
                    "frame": int(parts[0], 16),
                    "fid": int(parts[1], 10),
                    "handler": int(parts[2], 16),
                    "fs": int(parts[3], 16),
                    "dispatch": int(parts[5], 16),
                }
            except ValueError:
                continue
    return out


def store_bytes(rec: dict) -> bytes:
    size = int(rec.get("size", 0))
    val = int(rec.get("val", 0)) & ((1 << (size * 8)) - 1) if size else 0
    return val.to_bytes(size, "little")


def annotate(rec: dict, seq: Dict[int, dict]) -> dict:
    step = int(rec.get("step", -1))
    meta = seq.get(step)
    if not meta:
        return rec
    out = dict(rec)
    out["fid"] = meta["fid"]
    out["handler"] = hex(meta["handler"])
    out["fs"] = hex(meta["fs"])
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--store", default="target/avmp-miku/store-full-guided.jsonl")
    ap.add_argument("--vminit", default="target/avmp-miku/vminit.txt")
    ap.add_argument("--seq", default="target/avmp-miku/seq_guided.txt")
    ap.add_argument("--slots", default="0x1b,0x78,0xf0,0xf8")
    ap.add_argument("--offsets", default="", help="x25 字节偏移列表，如 0x78,0xf0,0xf8")
    ap.add_argument("--c434", default="")
    ap.add_argument("--top", type=int, default=20)
    ap.add_argument("--out", default="target/avmp-miku/x25-write-map.json")
    a = ap.parse_args()

    vm = parse_vminit(pathlib.Path(a.vminit))
    x25 = vm.get("x25", 0)
    x27 = vm.get("x27", 0)
    slots = parse_slots(a.slots)
    offsets = parse_slots(a.offsets)
    seq = parse_seq(pathlib.Path(a.seq))

    writes: Dict[int, List[dict]] = defaultdict(list)
    x27_writes: Dict[int, List[dict]] = defaultdict(list)
    c434_hits: List[dict] = []

    targets: List[tuple[str, bytes]] = []
    if a.c434:
        raw = bytes.fromhex(a.c434.strip())
        targets.append(("c434-bytes-16", raw))
        targets.append(("c434-ascii-32", raw.hex().encode("ascii")))
        for name, blob in tuple(targets):
            for i in range(0, len(blob) - 3, 4):
                targets.append((f"{name}+{i}", blob[i:i + 4]))

    total = 0
    with pathlib.Path(a.store).open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except Exception:
                continue
            total += 1
            addr = int(rec.get("addr", 0))
            data = store_bytes(rec)
            if targets:
                for name, needle in targets:
                    if needle and needle in data:
                        hit = {
                            "match": name,
                            "step": rec.get("step"),
                            "pc": hex(int(rec.get("pc", 0))),
                            "addr": hex(addr),
                            "size": rec.get("size"),
                            "val": hex(int(rec.get("val", 0))),
                        }
                        c434_hits.append(annotate(hit, seq))
                        break
            if x25 and x25 <= addr < x25 + 0x1000:
                off = addr - x25
                writes[off // 8].append(annotate({
                    "step": rec.get("step"),
                    "pc": hex(int(rec.get("pc", 0))),
                    "off": hex(off),
                    "size": rec.get("size"),
                    "val": hex(int(rec.get("val", 0))),
                }, seq))
            if x27 and x27 <= addr < x27 + 0x1000:
                off = addr - x27
                x27_writes[off // 8].append(annotate({
                    "step": rec.get("step"),
                    "pc": hex(int(rec.get("pc", 0))),
                    "off": hex(off),
                    "size": rec.get("size"),
                    "val": hex(int(rec.get("val", 0))),
                }, seq))

    out = pathlib.Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({
        "store": str(a.store),
        "total": total,
        "x25_base": hex(x25),
        "x27_base": hex(x27),
        "x25_writes": {str(k): v for k, v in sorted(writes.items())},
        "x27_writes": {str(k): v for k, v in sorted(x27_writes.items())},
        "c434_hits": c434_hits,
    }, indent=2), encoding="utf-8")

    print(f"[STORE] total={total} x25_base={x25:#x} x27_base={x27:#x}")
    print(f"[STORE] x25 slots={len(writes)} x27 slots={len(x27_writes)}")
    ranked = sorted(writes.items(), key=lambda kv: len(kv[1]), reverse=True)[:a.top]
    print("[STORE] top x25 slots by write count:")
    for slot, recs in ranked:
        print(f"  x25[0x{slot:x}] count={len(recs)} last={recs[-1]}")

    for slot in slots:
        recs = writes.get(slot, [])
        print(f"[STORE] x25[0x{slot:x}] count={len(recs)}")
        for rec in recs[-20:]:
            print("  " + json.dumps(rec, ensure_ascii=False))

    for off in offsets:
        slot, byte = divmod(off, 8)
        recs = [r for r in writes.get(slot, []) if int(r.get("off", "0x0"), 16) == off]
        print(f"[STORE] x25 byte offset 0x{off:x} (slot 0x{slot:x}) count={len(recs)}")
        for rec in recs[-20:]:
            print("  " + json.dumps(rec, ensure_ascii=False))

    if targets:
        print(f"[STORE] c434-related store hits={len(c434_hits)}")
        for rec in c434_hits[:a.top]:
            print("  " + json.dumps(rec, ensure_ascii=False))
    print(f"[STORE] wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

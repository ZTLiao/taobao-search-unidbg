#!/usr/bin/env python3
"""离线解析 SG x-sgext 二进制（仅用于诊断）。

格式（实测 libsgmainso 6.8.260901）：
  byte 0      magic 0x24
  byte 1      field count（真机 0x13/0x14）
  byte 2..29  非ce 头部；byte2..17 的 XOR 校验恒为 0xcc
  byte 2..3   用于派生 2 字节 XOR key：key = (b2 ^ 0x23, b3 ^ 0x31)
  byte 30..   后续数据从 byte 31 起按 key 交替 XOR
  明文记录    以 1e 6e 开头：`1e 6e <type> <id> 7c <value>`
  字段        设备 id / 分辨率 / 传感器 / 网络 / 时间戳 / nonce

用法：
  python tools/decode_sgext.py target/real-sgext.bin
  python tools/decode_sgext.py --b64 JBO...
"""

import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path


def decode(raw: bytes):
    if len(raw) < 32 or raw[0] != 0x24:
        raise ValueError("not an x-sgext blob (len=%d)" % len(raw))
    # 记录标记确定两个 key 字节；扫描统计候选，只有唯一多标记支持才解码。
    candidates = {}
    for at in range(31, len(raw) - 4):
        a, b = raw[at] ^ 0x1e, raw[at + 1] ^ 0x6e
        if raw[at + 4] ^ a != 0x7c:
            continue
        pair = (a, b) if (at - 31) % 2 == 0 else (b, a)
        candidates[pair] = candidates.get(pair, 0) + 1
    if not candidates:
        raise ValueError("no recognizable record markers")
    score = max(candidates.values())
    winners = [pair for pair, count in candidates.items() if count == score]
    if score < 2 or len(winners) != 1:
        raise ValueError("inconclusive XOR key (score=%d ties=%d)" % (score, len(winners)))
    k0, k1 = winners[0]
    key = bytes((k0, k1))
    body = bytes(b ^ key[i % 2] for i, b in enumerate(raw[31:]))
    records = []
    markers = [i for i in range(len(body) - 4)
               if body[i:i + 2] == b"\x1e\x6e" and body[i + 4] == 0x7c]
    # Samples end with a bare 1e 6e terminator, not an additional record.
    data_end = len(body) - 2 if body.endswith(b"\x1e\x6e") else len(body)
    for i, at in enumerate(markers):
        end = markers[i + 1] if i + 1 < len(markers) else data_end
        records.append((body[at + 2], body[at + 3], body[at + 5:end]))
    return key, body, records


def summarize(raw):
    """Redacted offline report; structural matches are not provenance verification."""
    _, _, records = decode(raw)
    fields = [{"type": "%02x" % t, "id": "%02x" % i, "length": len(v),
               "sha256": hashlib.sha256(v).hexdigest()} for t, i, v in records]
    by_id = {(t, i): v for t, i, v in records}
    a, b = by_id.get((0x10, 0)), by_id.get((0x12, 7))
    return {"byteLength": len(raw), "headerCount": raw[1], "records": fields,
            "sourceVerified": False,
            "id00ShapeMatches": a is not None and len(a) == 11 and a[0] == a[4] == 0x70,
            "id07ShapeMatches": b is not None and len(b) >= 135
            and b"\x6e" in b and b"\x7c" in b and raw[1] == 0x14,
            "missingObservedRecords": [name for ident, name in
                                       [((0x10, 0), "10/00"), ((0x12, 7), "12/07 (conditional)")]
                                       if ident not in by_id]}


def compare(reference, actual):
    """Compare recognized records only, never equate header count with decoded count."""
    observed = {(r["type"], r["id"]): r for r in actual["records"]}
    return [{"type": r["type"], "id": r["id"], "referenceLength": r["length"],
             "actualLength": observed.get((r["type"], r["id"]), {}).get("length", 0),
             "missingBytes": r["length"] if (r["type"], r["id"]) not in observed else 0}
            for r in reference["records"]]


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", nargs="?", help="binary file or legacy base64 argument")
    parser.add_argument("--b64", help="base64 blob (offline only)")
    parser.add_argument("--json", action="store_true", help="redacted structural report")
    parser.add_argument("--compare", help="reference metadata JSON, no replayable signatures")
    args = parser.parse_args(argv[1:])
    source = args.b64 or args.source
    if not source or (args.b64 and args.source):
        parser.error("provide one file or --b64")
    if args.b64 or (source.startswith("J") and "/" not in source and "\\" not in source and "." not in source):
        raw = base64.b64decode(source + "=" * (-len(source) % 4), validate=True)
    else:
        raw = Path(source).read_bytes()
    if args.json or args.compare:
        report = summarize(raw)
        if args.compare:
            reference = json.loads(Path(args.compare).read_text(encoding="utf-8"))
            report["comparison"] = compare(reference, report)
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0
    key, body, records = decode(raw)
    print("len=%d fields=%d key=%s" % (len(raw), raw[1], key.hex()))
    print("plain hex: " + body.hex(" "))
    print("plain latin1: " + repr(body))
    for typ, fid, value in records:
        print("record type=%02x id=%02x len=%d value=%s" % (typ, fid, len(value), value.hex(" ")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

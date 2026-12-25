#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""对 PROG 资产做留出样本审计：同一份 PROG 在任意 sign-input.json 上是否仍逐字符命中。

背景（docs/research/XSIGN_PURE_SOURCE_TRIAGE.md · quad4 泛化边界）：
  - full16 的 digest_input PROG 只对同静态态有效；
  - c434-finalT 的 c434 模式 PROG 在 A/B/C 13/13，但从未跨静态态验证。
本脚本把「PROG 是否泛化」变成可复算的量化指标：

  python tools/xsign/prog_holdout_audit.py --prog target/xsign-prog-c434-finalT.json
  python tools/xsign/prog_holdout_audit.py --prog target/xsign-prog-quad4.json \
      --out target/prog-holdout-audit.json

判据：
  - 仅统计 PROG 资产 OUT 声明的动态字符下标（默认 15..27）；
  - 样本签名前缀/静态 89 字符由 XTMPL 决定，不在本审计范围（另由 expected_appended_sha256 守卫）；
  - match == total 才算该样本通过。
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import pure_xsign_generator as px  # noqa: E402


def load_samples(pattern: str):
    for path in sorted(glob.glob(pattern)):
        with open(path, encoding="utf-8") as f:
            bundle = json.load(f)
        yield path, bundle


def audit_one(asset, bundle):
    out_idx = [int(e[-1]) for e in asset.get("out", [])]
    expected = str(bundle.get("x-sign", ""))
    c434 = bytes.fromhex(bundle["c434"])
    digest_input = None
    if asset.get("input_mode") == "digest_input":
        digest_input = (str(bundle.get("a1", "")) + "&" + str(bundle.get("x-mini-wua", ""))
                        + "&&" + str(bundle.get("x-sgext", ""))).encode("utf-8")
    got = px.transform(c434, asset, digest_input)
    total = len(out_idx)
    matched = 0
    mismatch = []
    for i in out_idx:
        if i < len(expected) and got[i] == expected[i]:
            matched += 1
        else:
            mismatch.append({"index": i,
                             "got": got[i] if i < len(got) else None,
                             "expected": expected[i] if i < len(expected) else None})
    return {
        "matched": matched,
        "total": total,
        "pass": matched == total and total > 0,
        "got_dynamic": got[min(out_idx):max(out_idx) + 1] if out_idx else "",
        "expected_dynamic": expected[min(out_idx):max(out_idx) + 1] if out_idx else "",
        "mismatch": mismatch,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--prog", required=True)
    ap.add_argument("--samples", default="target/*/sign-input.json")
    ap.add_argument("--out", default="target/prog-holdout-audit.json")
    args = ap.parse_args()

    with open(args.prog, encoding="utf-8") as f:
        asset = json.load(f)
    mode = asset.get("input_mode", "c434")
    expected_t = asset.get("expected_t")
    expected_app = asset.get("expected_appended_sha256")

    print("[AUDIT] prog=%s mode=%s nodes=%d out=%d expected_t=%s"
          % (args.prog, mode, len(asset.get("prog", [])), len(asset.get("out", [])), expected_t))

    rows = []
    for path, b in load_samples(args.samples):
        name = os.path.basename(os.path.dirname(path))
        r = audit_one(asset, b)
        appended = ("&" + str(b.get("x-mini-wua", "")) + "&&" + str(b.get("x-sgext", ""))).encode("utf-8")
        app_sha = hashlib.sha256(appended).hexdigest()
        same_static = (expected_t is None or str(b.get("t")) == str(expected_t))
        if expected_app:
            same_static = same_static and (app_sha == expected_app)
        row = {"sample": name, "t": b.get("t"), "same_static_state": same_static}
        row.update(r)
        rows.append(row)
        print("  %-12s %2d/%2d %-4s static=%s got=%s exp=%s"
              % (name, r["matched"], r["total"], "PASS" if r["pass"] else "FAIL",
                 "Y" if same_static else "N", r["got_dynamic"], r["expected_dynamic"]))

    same = [x for x in rows if x["same_static_state"]]
    diff = [x for x in rows if not x["same_static_state"]]
    summary = {
        "prog": args.prog,
        "mode": mode,
        "samples": len(rows),
        "same_static_pass": sum(1 for x in same if x["pass"]),
        "same_static_total": len(same),
        "cross_static_pass": sum(1 for x in diff if x["pass"]),
        "cross_static_total": len(diff),
        "verdict": ("generalizes" if all(x["pass"] for x in rows) and rows
                    else "bounded_to_static_state_sample_folded"),
        "rows": rows,
    }
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)
    print("[AUDIT] same_static=%d/%d cross_static=%d/%d verdict=%s out=%s"
          % (summary["same_static_pass"], summary["same_static_total"],
             summary["cross_static_pass"], summary["cross_static_total"],
             summary["verdict"], args.out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""验证 avmp_symbolic_slice 产出的符号切片能否精确复现 A/B 动态 sign 字符。

求值规则：
  - 普通 sym 叶子：取 A/B 样本实测值（作为符号输入）；
  - 带 addr_expr 且落在 TBL 区域的 sym 叶子：用精确 ARM64 求值器计算
    addr_expr，然后从 signtab.bin 取字符（真正的 DEREF 换色）；
  - 其余节点：按 id 升序用 avmp_prog_eval.eval_node 精确求值；
  - 最后把 12 个输出节点与现场 x-sign 动态字符逐位比对。

若 A/B 全匹配，说明切片的算术依赖链和 TBL 查表模型完全正确；
之后只需把剩余 sym 叶子继续归约到 c434（或 a1+appended 摘要输入）。
"""

from __future__ import annotations

import argparse
import collections
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import avmp_prog_eval as ape
import avmp_prog_extract as ape_extract


def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser()
    ap.add_argument("--nodes", default="target/avmp-symbolic-slice-full4.nodes.json")
    ap.add_argument("--sample-a", default="target/avmp-dump-full-A/sign-input.json")
    ap.add_argument("--sample-b", default="target/avmp-dump-full-B/sign-input.json")
    ap.add_argument("--tbl", default=None)
    ap.add_argument("--tbl-base", default="0x41fd4000")
    ap.add_argument("--out", default="target/xsign-slice-eval.json")
    return ap.parse_args()


def evaluate(nodes: list, sample: dict, tbl: bytes, tbl_base: int,
             which: str) -> dict:
    key = "val_a" if which == "a" else "val_b"
    vals: list = []
    errs: collections.Counter = collections.Counter()
    examples: list = []
    tbl_hits: list = []
    for n in nodes:
        op = n["op"]
        try:
            if op == "sym" and n.get("addr_expr") is not None:
                addr_expr = int(n["addr_expr"])
                addr = vals[addr_expr] - tbl_base
                if 0 <= addr < len(tbl):
                    v = tbl[addr]
                else:
                    v = 0
                    errs["tbl_oob"] += 1
                tbl_hits.append({"id": n["id"], "addr": hex(addr + tbl_base),
                                 "expect": int(n[key], 16), "got": v})
            elif op == "sym":
                v = int(n[key], 16)
            else:
                v = ape.eval_node(op, n["args"], n.get("insn", ""),
                                  vals, b"", b"", 0)
        except Exception as ex:
            errs["exc:" + type(ex).__name__] += 1
            v = 0
            if len(examples) < 12:
                examples.append("id=%d op=%s pc=%s insn=%s err=%s" %
                                (n["id"], op, n.get("pc"), n.get("insn"), ex))
        exp = int(n[key], 16)
        if v != exp:
            errs["mismatch:" + op] += 1
            if len(examples) < 12:
                examples.append("id=%d step=%d op=%s insn=%s got=0x%x exp=0x%x" %
                                (n["id"], n["step"], op, n.get("insn"), v, exp))
        vals.append(v)
    return {"vals": vals, "errors": dict(errs), "examples": examples,
            "tbl_hits": tbl_hits}


def main() -> int:
    args = parse_args()
    nodes = json.loads(pathlib.Path(args.nodes).read_text(encoding="utf-8"))
    sa = json.loads(pathlib.Path(args.sample_a).read_text(encoding="utf-8"))
    sb = json.loads(pathlib.Path(args.sample_b).read_text(encoding="utf-8"))
    tbl_path = pathlib.Path(args.tbl or str(pathlib.Path(args.sample_a).parent / "signtab.bin"))
    tbl = tbl_path.read_bytes() if tbl_path.exists() else b""
    tbl_base = int(args.tbl_base, 0)

    ra = evaluate(nodes, sa, tbl, tbl_base, "a")
    rb = evaluate(nodes, sb, tbl, tbl_base, "b")

    outs = ape_extract.find_outputs(nodes, [sa["x-sign"], sb["x-sign"]])
    ma = mb = 0
    for o in outs:
        i = o["id"]
        ma += int((ra["vals"][i] & 0xFF) == ord(o["val_a"]))
        mb += int((rb["vals"][i] & 0xFF) == ord(o["val_b"]))
    print("[EVAL] A errors=%s B errors=%s" % (ra["errors"], rb["errors"]))
    print("[EVAL] outputs=%d matches A=%d/%d B=%d/%d" %
          (len(outs), ma, len(outs), mb, len(outs)))
    print("[EVAL] TBL hits A=%d B=%d" % (len(ra["tbl_hits"]), len(rb["tbl_hits"])))
    for x, y in zip(ra["tbl_hits"], rb["tbl_hits"]):
        print("  node=%d addrA=%s addrB=%s charA=%s/%s charB=%s/%s" %
              (x["id"], x["addr"], y["addr"],
               chr(x["got"]), chr(x["expect"]), chr(y["got"]), chr(y["expect"])))
    for e in ra["examples"][:8]:
        print("  A " + e)
    for e in rb["examples"][:8]:
        print("  B " + e)
    ok = bool(outs) and ma == len(outs) and mb == len(outs)
    res = {"ok": ok, "outputs": len(outs), "matches_a": ma, "matches_b": mb,
           "errors_a": ra["errors"], "errors_b": rb["errors"],
           "tbl_hits_a": ra["tbl_hits"], "tbl_hits_b": rb["tbl_hits"],
           "examples_a": ra["examples"], "examples_b": rb["examples"]}
    pathlib.Path(args.out).write_text(json.dumps(res, indent=2), encoding="utf-8")
    return 0 if ok else 2


if __name__ == "__main__":
    raise SystemExit(main())

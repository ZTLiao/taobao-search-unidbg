"""把离线 AVMP 指令 trace 的 GPR 写记录 (w) 对齐到设备 steps.bin 快照。

背景
----
SgAvmpDumpProbe 在每个 dispatch tail 命中时写入一份设备真值快照到 steps.bin：
x25(0x1000) + x27(0x1000) + frame(0x40) + GPR(31*8) + SP(8) + stack(0x3000)。
avmp_guided_replay.py 每步开头把这份快照装进 vm.gprs，因此
`gpr_snap(st)` 精确等于离线 step st 起始时的 GPR（已逐条核对 x0/x3/x8/x30）。

但离线解释器在 dispatch tail 前停步（`stop_at_dispatch_tail`），没有模拟
tail 跳板本身；设备上这段跳板会改写一批 GPR（x21 帧推进、x5/x8/x14/x30 等
辅助寄存器）。于是 56001 步中有 55471 步出现：

    gpr_snap(st) + step st 的 w  !=  gpr_snap(st+1)

本工具以设备 `gpr_snap(st+1)` 为权威，对每条 step 做精确收敛：
  1. 若寄存器 r 在本步有 w 写，且最终写值与设备快照不符，则把最后一次写
     r 的 w.after 校正为设备真值，并把 w.before 校正为前一次写 r 的值；
  2. 若寄存器 r 在本步没有 w 写但设备快照变了（tail 跳板写入），则在步末
     追加一条 `m="dispatch_tail"` 的合成记录，记下 [r, before, after]；
  3. 逐 step 断言：从 gpr_snap(st) 出发按校正后的 w 重放，必然精确得到
     gpr_snap(st+1)（A/B 两侧同时成立）。

输出 A/B 两侧记录数各自可能增加 <= 56001 条，但两侧同 step 一一对应，
可直接喂给 avmp_symbolic_slice.py 做设备真值符号归约。
"""

from __future__ import annotations

import argparse
import json
import pathlib
from typing import Dict, List, Optional, Tuple

GPR_N = 31
GPR_OFF = 0x2040
SP_OFF = GPR_OFF + GPR_N * 8
STEP_REC = 20800


def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser()
    ap.add_argument("--trace-a", default="target/avmp-miku-full-A/insn-trace-full.jsonl")
    ap.add_argument("--trace-b", default="target/avmp-miku-full-B/insn-trace-full.jsonl")
    ap.add_argument("--steps-a", default="target/avmp-miku-full-A/steps.bin")
    ap.add_argument("--steps-b", default="target/avmp-miku-full-B/steps.bin")
    ap.add_argument("--out-a", default="target/avmp-miku-full-A/insn-trace-aligned.jsonl")
    ap.add_argument("--out-b", default="target/avmp-miku-full-B/insn-trace-aligned.jsonl")
    ap.add_argument("--report", default="target/avmp-gpr-align-report.json")
    return ap.parse_args()


class SnapshotReader:
    def __init__(self, path: str):
        self.fh = open(path, "rb")

    def read(self, step: int) -> List[int]:
        self.fh.seek(step * STEP_REC + GPR_OFF)
        raw = self.fh.read(GPR_N * 8 + 8)
        regs = [int.from_bytes(raw[i * 8:i * 8 + 8], "little")
                for i in range(GPR_N)]
        regs.append(int.from_bytes(raw[GPR_N * 8:GPR_N * 8 + 8], "little"))  # sp
        return regs

    def close(self) -> None:
        self.fh.close()


def align_side(trace_in: str, steps_path: str, trace_out: str) -> dict:
    snap = SnapshotReader(steps_path)
    fin = open(trace_in, "r", encoding="utf-8")
    fout = open(trace_out, "w", encoding="utf-8")

    stats = {
        "records_in": 0, "records_out": 0, "steps": 0,
        "div_steps": 0, "div_regs": 0,
        "patched_last_w": 0, "patched_before": 0,
        "synthetic_tail_regs": 0, "tail_records": 0,
        "assert_failures": 0, "first_failures": [],
    }

    cur_step: Optional[int] = None
    truth: List[int] = []
    sim: List[int] = []
    recs: List[dict] = []
    last_write: Dict[int, Tuple[int, int]] = {}  # reg -> (rec_idx, w_idx)

    def flush():
        if cur_step is None:
            return
        target = snap.read(cur_step + 1)
        stats["steps"] += 1
        diffs = [r for r in range(GPR_N + 1) if sim[r] != target[r]]
        if diffs:
            stats["div_steps"] += 1
            stats["div_regs"] += len(diffs)
        synth: List[List[int]] = []
        for r in diffs:
            want = target[r]
            if r in last_write:
                ri, wi = last_write[r]
                w = recs[ri]["w"][wi]
                if w[2] != want:
                    w[2] = want
                    stats["patched_last_w"] += 1
                # 修正 before 链：前一次写 r 的值（或本步起始快照）
                prev = truth[r]
                # 找本步最后一次写 r 之前的值（用 unpatched 的起点即可）
                for k in range(ri):
                    for wk in recs[k]["w"]:
                        if wk[0] == r:
                            prev = wk[2]
                if w[1] != prev:
                    w[1] = prev
                    stats["patched_before"] += 1
            else:
                synth.append([r, truth[r], want])
        if synth:
            tail_pc = recs[-1].get("pc", 0) if recs else 0
            recs.append({
                "step": cur_step, "pc": tail_pc, "m": "dispatch_tail",
                "o": "(device GPR snapshot delta)", "w": synth,
                "l": [], "s": [],
            })
            stats["tail_records"] += 1
            stats["synthetic_tail_regs"] += len(synth)
        # 断言：校正后从 truth 重放 w 必须精确等于 target
        chk = list(truth)
        for rec in recs:
            for wa in rec.get("w") or []:
                chk[wa[0]] = wa[2]
        if chk != target:
            stats["assert_failures"] += 1
            if len(stats["first_failures"]) < 5:
                bad = [(r, hex(chk[r]), hex(target[r]))
                       for r in range(GPR_N + 1) if chk[r] != target[r]]
                stats["first_failures"].append({"step": cur_step, "bad": bad[:5]})
        for rec in recs:
            fout.write(json.dumps(rec, separators=(",", ":")) + "\n")
            stats["records_out"] += 1

    for line in fin:
        rec = json.loads(line)
        st = rec["step"]
        if st != cur_step:
            flush()
            cur_step = st
            truth = snap.read(st)
            sim = list(truth)
            recs = []
            last_write = {}
        for wi, wa in enumerate(rec.get("w") or []):
            if wa[0] <= GPR_N:
                sim[wa[0]] = wa[2]
                last_write[wa[0]] = (len(recs), wi)
        recs.append(rec)
        stats["records_in"] += 1
    flush()
    fin.close()
    fout.close()
    snap.close()
    return stats


def main() -> int:
    args = parse_args()
    sa = align_side(args.trace_a, args.steps_a, args.out_a)
    sb = align_side(args.trace_b, args.steps_b, args.out_b)
    res = {"a": sa, "b": sb}
    pathlib.Path(args.report).write_text(
        json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
    print("[ALIGN] A in=%d out=%d steps=%d div_steps=%d div_regs=%d "
          "patched_last_w=%d synthetic_regs=%d assert_fail=%d" %
          (sa["records_in"], sa["records_out"], sa["steps"],
           sa["div_steps"], sa["div_regs"], sa["patched_last_w"],
           sa["synthetic_tail_regs"], sa["assert_failures"]))
    print("[ALIGN] B in=%d out=%d steps=%d div_steps=%d div_regs=%d "
          "patched_last_w=%d synthetic_regs=%d assert_fail=%d" %
          (sb["records_in"], sb["records_out"], sb["steps"],
           sb["div_steps"], sb["div_regs"], sb["patched_last_w"],
           sb["synthetic_tail_regs"], sb["assert_failures"]))
    return 0 if sa["assert_failures"] == 0 and sb["assert_failures"] == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())

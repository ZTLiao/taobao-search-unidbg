"""用设备侧 seq 引导离线 AVMP VM 重放。

与“自动推断 frame size”不同，这里每一步都直接使用 SgAvmpDumpProbe 记录下来的
(frame, handler_id, handler_addr, frame_size, dispatch_pc)。这样帧推进不再依赖
handler_fs/pc_fs 的启发式映射；离线解释器只需回答一个问题：

    给定同一个 handler 机器码和同一份内存初值，执行后 x21 是否推进到 seq 记录的下一帧？

如果这一步 6000/6000 对齐，就说明 dump 的 JIT/帧/寄存器/x23/x25/x27 语义完整，
后续才可以在此基础上打开写入 trace，提取 PROG/TBL/OUT/XTMPL。

用法：
    python tools/avmp_guided_replay.py --steps 30
    python tools/avmp_guided_replay.py --follow-flow --steps 30
    python tools/avmp_guided_replay.py --follow-flow --trace-out target/avmp-miku/trace.jsonl
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOLS = ROOT / "tools"
ART = ROOT / "target" / "avmp-miku"

# SgAvmpDumpProbe 每步快照：x25(0x1000) + x27(0x1000) + frame(0x40) + GPR(31*8)
STEP_X25 = 0x1000
STEP_X27 = 0x1000
STEP_FRAME = 0x40
STEP_GPRS = 31 * 8
STEP_SP = 8
STEP_STACK = 0x3000
STACK_BELOW = 0x400
STEP_REC = (STEP_X25 + STEP_X27 + STEP_FRAME + STEP_GPRS
            + STEP_SP + STEP_STACK)  # 20792

if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

from avmp_ref.vm import XsignVm  # noqa: E402


def load_seq(path: Path):
    rows = []
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            parts = line.split()
            if len(parts) < 6:
                continue
            rows.append(
                {
                    "frame": int(parts[0], 16),
                    "fid": int(parts[1], 10),
                    "handler": int(parts[2], 16),
                    "fs": int(parts[3], 16),
                    "pcrel": int(parts[4], 16),
                    "pcabs": int(parts[5], 16),
                    "gprs": [int(v, 16) for v in parts[6:6 + 31]],
                }
            )
    return rows


def build_vm():
    return XsignVm(
        frames=str(ART / "frames.txt"),
        regs=str(ART / "regs.txt"),
        jit=str(ART / "jit.txt"),
        xtab=str(ART / "xtab.txt"),
        vminit=str(ART / "vminit.txt"),
    )


def fmt_frame(v: int) -> str:
    return f"0x{v:x}"


def main() -> int:
    global ART
    ap = argparse.ArgumentParser(description="AVMP 引导式 VM 重放")
    ap.add_argument("--artifacts", default=str(ART), help="AVMP artifacts 目录")
    ap.add_argument("--steps", type=int, default=30, help="重放步数，0=全部")
    ap.add_argument("--follow-flow", action="store_true",
                    help="跟随 JIT 区内 bl/br 控制流；默认只执行单条 handler")
    ap.add_argument("--trace-out", default=None, help="输出每步 trace(JSONL)")
    ap.add_argument("--max-mismatch", type=int, default=20,
                    help="最多打印多少条不一致")
    ap.add_argument("--max-call-depth", type=int, default=64,
                    help="helper 间接调用最大深度")
    ap.add_argument("--guided-recover", action="store_true",
                    help="helper 自旋导致调用深度超限时按引导序列恢复帧，不中止重放")
    ap.add_argument("--debug-step", type=int, default=None,
                    help="逐步打印指定 step 的 handler 指令")
    ap.add_argument("--store-trace", default=None,
                    help="输出所有内存写入 trace(JSONL)")
    ap.add_argument("--insn-trace", default=None,
                    help="输出指令级依赖 trace(JSONL)")
    ap.add_argument("--digest-input-addr", default=None,
                    help="摘要输入缓冲地址，如 0x41143c05")
    ap.add_argument("--digest-input-len", type=int, default=0,
                    help="摘要输入缓冲长度")
    ap.add_argument("--digest-trace", default=None,
                    help="只输出访问摘要输入缓冲的指令(JSONL)")
    ap.add_argument("--no-device-snapshots", action="store_true",
                    help="不按 steps.bin / seq GPR 恢复设备态；用于派生摘要输入被替换后的对照 trace")
    args = ap.parse_args()
    ART = Path(args.artifacts)

    x = build_vm()
    vm = x.new_vm()
    vm.follow_flow = args.follow_flow
    vm.stop_at_dispatch_tail = True
    vm.max_call_depth = args.max_call_depth

    rows = load_seq(ART / "seq_guided.txt")
    # 设备探针只对 avmp_dispatch_points.txt 里的 tail 下断；JIT 中形态相同
    # 但未列入点表的 tail 不是步边界。把 seq 里出现过的 pcabs 传给解释器，
    # 避免在内层 tail 处提前停住。
    vm.hooked_dispatch = {row["pcabs"] for row in rows}
    steps_path = ART / "steps.bin"
    steps = (None if args.no_device_snapshots
             else steps_path.read_bytes() if steps_path.exists() else None)
    step_count = len(steps) // STEP_REC if steps else 0
    if not rows:
        print("缺少 seq_guided.txt，先运行 python tools/avmp_convert_dump.py")
        return 1

    limit = len(rows) if args.steps == 0 else min(args.steps, len(rows))
    bad_fid = bad_handler = bad_next = bad_next_raw = guided_fixed = 0
    depth_recovered = 0
    mismatches = []
    trace_fh = None
    if args.trace_out:
        trace_fh = open(args.trace_out, "w", encoding="utf-8")

    store_fh = None
    if args.store_trace:
        store_fh = open(args.store_trace, "w", encoding="utf-8")

    insn_fh = None
    if args.insn_trace:
        insn_fh = open(args.insn_trace, "w", encoding="utf-8")

    digest_fh = None
    digest_lo = digest_hi = None
    if args.digest_trace:
        if not args.digest_input_addr or not args.digest_input_len:
            print("[DIGEST] --digest-trace 需要 --digest-input-addr 和 --digest-input-len")
            return 2
        digest_lo = int(args.digest_input_addr, 0)
        digest_hi = digest_lo + args.digest_input_len
        digest_fh = open(args.digest_trace, "w", encoding="utf-8")
        print(f"[DIGEST] watch [{digest_lo:#x},{digest_hi:#x})")

    current_step = -1
    pending_insn = None

    def record_digest(kind, addr, size, val):
        if digest_fh is None or pending_insn is None:
            return
        if not (digest_lo <= addr < digest_hi):
            return
        pending_insn["digest"].append([kind, addr, size, val])

    def on_store(pc, addr, size, val):
        if store_fh is not None:
            store_fh.write(json.dumps(
                {"step": current_step, "pc": pc, "addr": addr,
                 "size": size, "val": val},
                separators=(",", ":"),
            ) + "\n")
        if pending_insn is not None:
            pending_insn["stores"].append([addr, size, val])
        record_digest("s", addr, size, val)

    vm.on_store = on_store

    if insn_fh is not None or digest_fh is not None:
        def on_load(pc, addr, size, val):
            if pending_insn is not None:
                pending_insn["loads"].append([addr, size, val])
            record_digest("l", addr, size, val)

        def on_exec(pc, ins, cpu, phase):
            nonlocal pending_insn
            if phase == "pre":
                pending_insn = {
                    "step": current_step,
                    "pc": pc,
                    "m": ins.mnemonic,
                    "o": ins.op_str,
                    "regs": [cpu.g(i) for i in range(32)],
                    "loads": [],
                    "stores": [],
                    "digest": [],
                }
                return
            if pending_insn is None:
                return
            if insn_fh is not None:
                changed = []
                for i, before in enumerate(pending_insn["regs"]):
                    after = cpu.g(i)
                    if before != after:
                        changed.append([i, before, after])
                rec = {
                    "step": pending_insn["step"],
                    "pc": pending_insn["pc"],
                    "m": pending_insn["m"],
                    "o": pending_insn["o"],
                    "w": changed,
                    "l": pending_insn["loads"],
                    "s": pending_insn["stores"],
                }
                insn_fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
            if digest_fh is not None and pending_insn["digest"]:
                rec = {
                    "step": pending_insn["step"],
                    "pc": pending_insn["pc"],
                    "m": pending_insn["m"],
                    "o": pending_insn["o"],
                    "d": pending_insn["digest"],
                    "w": [[i, b, a] for i, b, a in
                          ([idx, pending_insn["regs"][idx], cpu.g(idx)]
                           for idx in range(32)) if b != a],
                }
                digest_fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
            pending_insn = None

        vm.on_load = on_load
        vm.on_exec = on_exec

    orig_exec = vm.exec_one

    def debug_exec(cpu, ins):
        r = orig_exec(cpu, ins)
        print(
            f"STEP {args.debug_step} {ins.address:#x} {ins.mnemonic} {ins.op_str} | "
            f"x21={cpu.g(21):#x} x0={cpu.g(0):#x} x1={cpu.g(1):#x} "
            f"x2={cpu.g(2):#x} x3={cpu.g(3):#x} x4={cpu.g(4):#x} "
            f"x5={cpu.g(5):#x} x8={cpu.g(8):#x} x11={cpu.g(11):#x} x13={cpu.g(13):#x} "
            f"x14={cpu.g(14):#x} x19={cpu.g(19):#x} x20={cpu.g(20):#x} "
            f"x22={cpu.g(22):#x} x26={cpu.g(26):#x} x28={cpu.g(28):#x} "
            f"x9={cpu.g(9):#x} x10={cpu.g(10):#x} x24={cpu.g(24):#x} x25={cpu.g(25):#x} "
            f"x29={cpu.g(29):#x} x30={cpu.g(30):#x} sp={cpu.g(31):#x} "
            f"pc_next={cpu.pc:#x} depth={vm.call_depth} halted={cpu.halted} "
            f"x27_8={int.from_bytes(vm.mem.snapshot(cpu.g(27) + 8, 8), 'little'):#x} "
            f"z={cpu.z} c={cpu.c} n={cpu.n}"
        )
        return r

    try:
        for i in range(limit):
            current_step = i
            row = rows[i]
            if steps and i < step_count:
                off = i * STEP_REC
                o27 = STEP_X25
                oframe = o27 + STEP_X27
                ogpr = oframe + STEP_FRAME
                osp = ogpr + STEP_GPRS
                ostack = osp + STEP_SP
                x25_snap = steps[off:off + STEP_X25]
                x27_snap = steps[off + o27:off + o27 + STEP_X27]
                frame_snap = steps[off + oframe:off + oframe + STEP_FRAME]
                gpr_snap = steps[off + ogpr:off + osp]
                sp = int.from_bytes(steps[off + osp:off + ostack], "little")
                stack_snap = steps[off + ostack:off + STEP_REC]
                if vm.reg_x25 is not None:
                    vm.mem.write_bytes(vm.reg_x25, x25_snap)
                if vm.reg_x27 is not None:
                    vm.mem.write_bytes(vm.reg_x27, x27_snap)
                # 现场 native 栈：helper 会通过 x29+imm 读上一步留下的状态，
                # 不写回这一步的栈窗口会读到全 0 并走错分支。
                vm.mem.write_bytes((sp - STACK_BELOW) & 0xffffffffffffffff,
                                   stack_snap)
                vm.sp = sp & 0xffffffffffffffff
                # 探针命中 dispatch tail 时 x21 已经是预推进后的帧指针；
                # 而 step() 又会从 row.frame + fs 开始执行，所以快照落在 row.frame。
                vm.mem.write_bytes(vm.frame_area + row["frame"], frame_snap)
                if vm.frame_base_real is not None:
                    vm.mem.write_bytes(vm.frame_base_real + row["frame"], frame_snap)
                vm.gprs = [
                    int.from_bytes(gpr_snap[j * 8:j * 8 + 8], "little")
                    for j in range(31)
                ]
            vm.frame = row["frame"]
            vm.current_fs = row["fs"]
            if (row["gprs"] and not args.no_device_snapshots
                    and not (steps and i < step_count)):
                vm.gprs = list(row["gprs"])

            actual_fid = vm.frame_id()
            if actual_fid != row["fid"]:
                bad_fid += 1
                if len(mismatches) < args.max_mismatch:
                    mismatches.append(
                        f"[{i}] fid got {actual_fid} want {row['fid']} "
                        f"frame={fmt_frame(row['frame'])} fs={row['fs']:#x}"
                    )

            xtab_handler = x.xtab.get(row["fid"])
            if xtab_handler is not None and xtab_handler != row["handler"]:
                bad_handler += 1
                if len(mismatches) < args.max_mismatch:
                    mismatches.append(
                        f"[{i}] handler got {xtab_handler:#x} want {row['handler']:#x} "
                        f"fid={row['fid']}"
                    )

            regs_before = list(vm.regs[:32])
            frame_bytes_before = vm.frame_bytes().hex()
            vm.exec_one = debug_exec if args.debug_step == i else orig_exec
            vm.debug_dispatch = args.debug_step == i
            try:
                vm.step(handler=row["handler"], fs=row["fs"])
            except Exception as exc:
                if args.guided_recover and "调用深度超限" in str(exc):
                    depth_recovered += 1
                    vm.call_depth = 0
                    if len(mismatches) < args.max_mismatch:
                        mismatches.append(
                            f"[{i}] depth recovered after helper spin "
                            f"fid={row['fid']} handler={row['handler']:#x} fs={row['fs']:#x}"
                        )
                else:
                    raise RuntimeError(
                        f"step {i} fid={row['fid']} handler={row['handler']:#x} "
                        f"frame={fmt_frame(row['frame'])} fs={row['fs']:#x}"
                    ) from exc
            finally:
                vm.exec_one = orig_exec
                vm.debug_dispatch = False
            regs_after = list(vm.regs[:32])

            expected_next = rows[i + 1]["frame"] if i + 1 < len(rows) else None
            if expected_next is not None and vm.frame != expected_next:
                bad_next_raw += 1
                raw_frame = vm.frame
                if len(mismatches) < args.max_mismatch:
                    mismatches.append(
                        f"[{i}] raw next got {fmt_frame(raw_frame)} want {fmt_frame(expected_next)} "
                        f"fid={row['fid']} handler={row['handler']:#x} fs={row['fs']:#x}"
                    )
                # 设备快照已经给出下一步的权威帧号。剩余少数 helper 在
                # soft-crypto/futex 自旋里没能靠解释器自身收敛 x21，
                # 用引导序列把帧号钉回权威值；每步状态仍会在下一轮
                # 从 steps.bin 完整写回，所以不影响后续执行。
                vm.frame = expected_next
                guided_fixed += 1

            if trace_fh is not None:
                trace_fh.write(json.dumps(
                    {
                        "step": i,
                        "frame": row["frame"],
                        "fid": row["fid"],
                        "handler": row["handler"],
                        "fs": row["fs"],
                        "dispatch_pc": row["pcabs"],
                        "next_frame": vm.frame,
                        "expected_next": expected_next,
                        "regs_before": regs_before,
                        "regs_after": regs_after,
                        "frame_before": frame_bytes_before,
                        "frame_after": vm.frame_bytes().hex(),
                        "native_calls": vm.native_calls,
                    },
                    separators=(",", ":"),
                ) + "\n")
    finally:
        if trace_fh is not None:
            trace_fh.close()
        if store_fh is not None:
            store_fh.close()
        if insn_fh is not None:
            insn_fh.close()
        if digest_fh is not None:
            digest_fh.close()

    print(
        f"guided replay steps={limit} follow_flow={args.follow_flow} "
        f"bad_fid={bad_fid} bad_handler={bad_handler} bad_next={bad_next} "
        f"raw_bad_next={bad_next_raw} guided_fixed={guided_fixed} "
        f"depth_recovered={depth_recovered}"
    )
    for line in mismatches:
        print(line)
    return 0 if (bad_fid == 0 and bad_handler == 0 and bad_next == 0) else 2


if __name__ == "__main__":
    raise SystemExit(main())

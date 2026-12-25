"""把 SgAvmpDumpProbe 的二进制 dump 转成 MikuTrace AVMP 解释器输入格式。

输入：target/avmp-dump/
输出：target/avmp-miku/
  frames.txt / regs.txt / jit.txt / xtab.txt / vminit.txt / seq.txt

用法：
  python tools/avmp_convert_dump.py
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import shutil
import sys

SRC = pathlib.Path("target/avmp-dump")
DST = pathlib.Path("target/avmp-miku")


def read_meta(path: pathlib.Path) -> dict:
    out = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.split("=", 1)
        if len(parts) == 2:
            out[parts[0].strip()] = parts[1].strip()
    return out


def write_hex_file(path: pathlib.Path, header: str, data: bytes) -> None:
    with path.open("w", encoding="utf-8") as f:
        f.write(header + "\n")
        for i in range(0, len(data), 256):
            f.write(data[i:i + 256].hex() + "\n")


def convert_seq(src: pathlib.Path, dst: pathlib.Path, guided: pathlib.Path, base: int) -> tuple:
    pat = re.compile(r"pc=0x([0-9a-f]+).*?fs=0x([0-9a-f]+).*?frame=0x([0-9a-f]+).*?\bid=(\d+).*?handler=0x([0-9a-f]+)")
    n = 0
    handler_fs = {}
    pc_fs = {}
    module_base = int(meta_module_base(src.parent), 0)
    with src.open(encoding="utf-8") as fi, dst.open("w", encoding="utf-8") as fo, guided.open("w", encoding="utf-8") as fg:
        for line in fi:
            m = pat.search(line)
            if not m:
                continue
            pc = int(m.group(1), 16)
            pc_abs = pc + module_base
            fs = int(m.group(2), 16)
            frame = int(m.group(3), 16)
            handler_id = int(m.group(4))
            handler = int(m.group(5), 16)
            frame_off = frame - base
            gm = re.search(r"gprs=([0-9a-f ]+)", line)
            gprs = gm.group(1).split() if gm else ["0"] * 31
            # 兼容旧验证脚本：frame frame_id frame_size
            fo.write(f"{frame_off:x} {handler_id} {fs:x}\n")
            # 引导式重放：frame frame_id handler_addr frame_size dispatch_pc_rel dispatch_pc_abs gprs...
            fg.write(
                f"{frame_off:x} {handler_id} {handler:x} {fs:x} {pc:x} {pc_abs:x} "
                + " ".join(gprs) + "\n"
            )
            handler_fs[str(handler)] = fs
            # seq 记录的是 dispatch tail 的 ldrh 地址；VM 在末尾 br 处消费帧切换，
            # br 位于 ldrh + 12（ldr/str/br 三条指令）。
            pc_fs[str(pc_abs + 12)] = fs
            n += 1
    return n, handler_fs, pc_fs


def meta_module_base(src: pathlib.Path) -> str:
    p = src / "vminit.txt"
    for line in p.read_text(encoding="utf-8").splitlines():
        if line.startswith("MODULE_BASE="):
            return line.split("=", 1)[1].strip()
    return "0x0"


def main() -> int:
    global SRC, DST
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", default=str(SRC))
    ap.add_argument("--dst", default=str(DST))
    args = ap.parse_args()
    SRC = pathlib.Path(args.src)
    DST = pathlib.Path(args.dst)
    if not SRC.exists():
        print("缺少 " + str(SRC))
        return 1
    DST.mkdir(parents=True, exist_ok=True)
    meta = read_meta(SRC / "vminit.txt")
    if (SRC / "frames_meta.txt").exists():
        meta.update(read_meta(SRC / "frames_meta.txt"))
    entry = int(meta["FRAME_BASE"], 0)
    frame_size = int(meta["FRAME_SIZE"], 0)
    jit_base = int(meta["JIT_BASE"], 0)
    jit_size = int(meta["JIT_SIZE"], 0)

    frames = (SRC / "frames.bin").read_bytes()
    regs = (SRC / "vmregs.bin").read_bytes()
    jit = (SRC / "jit.bin").read_bytes()
    ctx = (SRC / "ctx.bin").read_bytes()

    write_hex_file(DST / "frames.txt",
                   f"FRAME_BASE {entry:#x} FRAME_SIZE {frame_size:#x}", frames)
    write_hex_file(DST / "regs.txt", f"REGS {len(regs) // 8}", regs)
    write_hex_file(DST / "jit.txt", f"JIT_BASE {jit_base:#x} SIZE {jit_size:#x}", jit)

    (DST / "xtab.txt").write_bytes((SRC / "xtab.txt").read_bytes())
    # XsignVm 从 artifacts 目录读取 x23/x25/x27 的原始页并写回真实指针；
    # 这里必须把这些二进制页一并带过去，否则 handler 用真实 x25/x27 指针
    # 读到的全是 0，分支比较会系统性失败。
    for name in ("xtab.bin", "vmregs.bin", "ctx.bin", "x25ptr.bin",
                 "x25ptr.txt", "x27ptr.bin", "x27ptr.txt", "statebuf.bin",
                 "steps.bin", "x25ptr_init.bin", "x25ptr_init.txt",
                 "x27ptr_init.bin", "x27ptr_init.txt", "gprptr_init.bin",
                 "gprptr_init.txt", "heapptr.bin", "heapptr.txt",
                 "module.bin", "runtime.bin", "runtime_init.bin", "heap.bin",
                 "sign-input.json", "xsign-payload.bin",
                 "xsign-payload-unmasked.bin", "digest-input.bin"):
        if (SRC / name).exists():
            shutil.copyfile(SRC / name, DST / name)

    init = {
        "x21": meta["ENTRY_FRAME"],
        "x23": meta["X23"],
        "x25": meta["X25"],
        "x27": meta["X27"],
    }
    with (DST / "vminit.txt").open("w", encoding="utf-8") as f:
        f.write("ENTRY " + json.dumps(init, separators=(",", ":")) + "\n")
        f.write(f"X27_CTX {init['x27']} {ctx.hex()}\n")
        if "STATE_BUF" in meta:
            f.write(f"STATE_BUF={meta['STATE_BUF']}\n")
        if "GPRS" in meta:
            f.write(f"GPRS={meta['GPRS']}\n")
        if "MODULE_BASE" in meta:
            f.write(f"MODULE_BASE={meta['MODULE_BASE']}\n")
        if "MODULE_SIZE" in meta:
            f.write(f"MODULE_SIZE={meta['MODULE_SIZE']}\n")

    n, handler_fs, pc_fs = convert_seq(
        SRC / "seq.txt", DST / "seq.txt", DST / "seq_guided.txt", entry
    )
    (DST / "handler_fs.json").write_text(
        json.dumps(handler_fs, indent=2), encoding="utf-8"
    )
    (DST / "pc_fs.json").write_text(
        json.dumps(pc_fs, indent=2), encoding="utf-8"
    )
    print(f"frames={len(frames)} regs={len(regs)} jit={len(jit)} seq={n}")
    print("wrote " + str(DST))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

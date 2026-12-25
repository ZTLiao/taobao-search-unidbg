"""从当前 SG SO module dump 中提取 x-sign 白盒常量表 TBL。

看雪两篇文章给出的共同结论：
  - x-sign 的白盒变换不是纯 ALU，必须依赖一张内嵌常量表 TBL；
  - TBL 里同时包含标准 base64 字母表、位掩码、AES S-box/T-table 等白盒常量；
  - PROG 的 memld 节点用 TBL_BASE + 偏移访问这张表。

当前版本已定位到 module.bin 内连续区域：
  module VA 0x40301cbc = module.bin offset 0x2fdcbc（module base 0x40004000）
  TBL[0x00..0x3f]  = 标准 base64 字母表
  TBL[0x40..0x7b]  = 位掩码/常量（u32）
  TBL[0x7c..0x17b] = AES S-box（u32，每 4 字节低 1 字节有效）
  后续区域为白盒 T-table/逆表等，按 u32 读取。

用法：
  python tools/xsign_tbl_extract.py
  python tools/xsign_tbl_extract.py --module target/avmp-miku-digest/module.bin \
      --module-base 0x40004000 --tbl-va 0x40301cbc --size 0x400
"""

from __future__ import annotations

import argparse
import json
import pathlib

AES_SBOX_HEAD = [0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5]


def parse_args():
    ap = argparse.ArgumentParser()
    ap.add_argument("--module", default="target/avmp-miku-digest/module.bin")
    ap.add_argument("--module-base", default="0x40004000")
    ap.add_argument("--tbl-va", default="0x40301cbc")
    ap.add_argument("--size", type=lambda s: int(s, 0), default=0x400)
    ap.add_argument("--out-bin", default="target/xsign-tbl.bin")
    ap.add_argument("--out-json", default="target/xsign-tbl.json")
    return ap.parse_args()


def main() -> int:
    args = parse_args()
    module = pathlib.Path(args.module)
    if not module.exists():
        print(f"[TBL] module missing: {module}")
        return 2
    base = int(args.module_base, 0)
    tbl_va = int(args.tbl_va, 0)
    off = tbl_va - base
    if off < 0:
        print("[TBL] tbl_va < module_base")
        return 2
    data = module.read_bytes()
    if off + args.size > len(data):
        print(f"[TBL] range out of module: off={off:#x} size={args.size:#x}")
        return 2
    tbl = data[off:off + args.size]

    # 校验 TBL 的两个锚点，避免把错误偏移当资产。
    b64 = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    if tbl[:64] != b64:
        print("[TBL] base64 anchor mismatch")
        return 2
    sbox = [tbl[0x7C + 4 * i] for i in range(8)]
    if sbox != AES_SBOX_HEAD:
        print(f"[TBL] AES S-box anchor mismatch: {[hex(x) for x in sbox]}")
        return 2

    out_bin = pathlib.Path(args.out_bin)
    out_json = pathlib.Path(args.out_json)
    out_bin.parent.mkdir(parents=True, exist_ok=True)
    out_bin.write_bytes(tbl)

    meta = {
        "tbl_base": hex(tbl_va),
        "module_base": hex(base),
        "module_offset": hex(off),
        "size": args.size,
        "regions": [
            {"name": "base64", "start": 0x00, "size": 0x40},
            {"name": "masks", "start": 0x40, "size": 0x3C},
            {"name": "aes_sbox_u32", "start": 0x7C, "size": 0x100},
            {"name": "whitecode_tables", "start": 0x17C, "size": args.size - 0x17C},
        ],
        "tbl_hex": tbl.hex(),
        "verified": True,
    }
    out_json.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"[TBL] wrote {out_bin} ({len(tbl)} bytes)")
    print(f"[TBL] wrote {out_json} base={hex(tbl_va)} verified=base64+aes_sbox")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
